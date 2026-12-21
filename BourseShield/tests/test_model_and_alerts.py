import pandas as pd
import pytest

from bourseshield.alerts import ALERT_COLUMNS, SIGNATURES, generate_alerts, match_signature
from bourseshield.features import FEATURES
from bourseshield.model import AnomalyDetector
from bourseshield.pipeline import detect, evaluate, load_events


def _row(**overrides):
    base = dict.fromkeys(FEATURES, 0)
    base.update(events=1, window_start=pd.Timestamp("2026-12-21 09:00"), entity="10.0.0.1")
    base.update(overrides)
    return pd.Series(base)


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({"port_security": 1}, "port_security"),
        ({"login_failed": 12}, "ssh_bruteforce"),
        ({"icmp_count": 40, "unique_dst_ips": 40}, "icmp_scan"),
        ({"deny_count": 80, "intervlan_deny": 80}, "acl_flood"),
        ({"intervlan_deny": 5, "deny_count": 5}, "intervlan_violation"),
    ],
)
def test_signatures(overrides, expected):
    assert match_signature(_row(**overrides)).attack_type == expected


def test_no_signature_on_benign_row():
    assert match_signature(_row(permit_count=3, events=3)) is None
    assert len({s.attack_type for s in SIGNATURES}) == len(SIGNATURES)


def test_untrained_detector_raises():
    with pytest.raises(RuntimeError):
        AnomalyDetector().predict(pd.DataFrame([_row()]))


def test_save_load_roundtrip(detector, sample_logs, tmp_path):
    path = detector.save(tmp_path / "m.pkl")
    loaded = AnomalyDetector.load(path)
    events = load_events(sample_logs["attacks"])
    a = detect(events, detector).scored["anomaly_score"]
    b = detect(events, loaded).scored["anomaly_score"]
    pd.testing.assert_series_equal(a, b)
    assert loaded.metadata["features"] == FEATURES


def test_normal_traffic_is_mostly_quiet(detector, sample_logs):
    result = detect(load_events(sample_logs["normal"]), detector)
    assert result.scored["is_anomaly"].mean() < 0.01


def test_every_attack_type_is_detected(detector, sample_logs):
    result = detect(load_events(sample_logs["attacks"]), detector)
    report = evaluate(result)
    assert report["hybrid"]["recall"] >= 0.95
    assert report["hybrid"]["false_positive_rate"] < 0.01
    assert set(report["per_attack_type"]) == {a for a, _ in sample_logs["plan"]}
    detected = set(result.alerts["attack_type"])
    assert {a for a, _ in sample_logs["plan"]} <= detected


def test_alert_table_shape(detector, sample_logs):
    alerts = detect(load_events(sample_logs["attacks"]), detector).alerts
    assert list(alerts.columns) == ALERT_COLUMNS
    assert alerts.iloc[0]["severity"] == "CRITICAL"  # sorted by severity
    assert generate_alerts(alerts.iloc[0:0].assign(is_anomaly=[])).empty


def test_evaluate_requires_labels(detector, sample_logs, tmp_path):
    copy = tmp_path / "nolabels.txt"
    copy.write_text(sample_logs["attacks"].read_text())
    with pytest.raises(ValueError):
        evaluate(detect(load_events(copy), detector))
