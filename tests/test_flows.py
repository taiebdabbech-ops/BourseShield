import numpy as np
import pandas as pd

from bourseshield.flows import FLOW_FEATURES, build_flow_features, load_cic_csv
from bourseshield.model import PerEntityDetector

HEADER = (
    "Dst Port,Protocol,Timestamp,Flow Duration,Tot Fwd Pkts,Tot Bwd Pkts,"
    "TotLen Fwd Pkts,TotLen Bwd Pkts,SYN Flag Cnt,RST Flag Cnt,Extra,Label\n"
)


def _write_csv(path, rows):
    path.write_text(HEADER + "".join(",".join(map(str, r)) + "\n" for r in rows))
    return path


def test_load_cic_csv_cleans_rows(tmp_path):
    rows = [
        (22, 6, "14/02/2018 10:00:01", 500, 3, 2, 120, 80, 0, 0, 9, "Benign"),
        ("Dst Port", "Protocol", "Timestamp", "x", "x", "x", "x", "x", "x", "x", "x", "Label"),
        (22, 6, "05/01/1970 03:01:17", 500, 3, 2, 120, 80, 0, 0, 9, "Benign"),
        (53, 17, "14/02/2018 10:00:30", 40, 1, 1, 60, 90, 0, 0, 9, "Benign"),
    ]
    df = load_cic_csv(_write_csv(tmp_path / "day.csv", rows))
    assert len(df) == 2
    assert "Extra" not in df.columns
    assert df["Timestamp"].dt.year.eq(2018).all()


def test_build_flow_features_per_service_window(tmp_path):
    rows = [
        (22, 6, "14/02/2018 10:00:01", 2_000_000, 3, 0, 120, 0, 1, 0, 0, "SSH-Bruteforce"),
        (22, 6, "14/02/2018 10:00:05", 500_000, 3, 2, 120, 80, 0, 0, 0, "Benign"),
        (53, 17, "14/02/2018 10:00:30", 40, 1, 1, 60, 90, 0, 0, 0, "Benign"),
        (31337, 6, "14/02/2018 10:01:00", 40, 1, 0, 0, 0, 1, 1, 0, "Benign"),
        (31338, 6, "14/02/2018 10:01:10", 40, 1, 0, 0, 0, 1, 1, 0, "Benign"),
    ]
    feats = build_flow_features(load_cic_csv(_write_csv(tmp_path / "d.csv", rows)))
    by = feats.set_index("entity")
    ssh = by.loc["port:22"]
    assert ssh["flows"] == 2
    assert ssh["is_attack"] == 1 and ssh["attack_type"] == "SSH-Bruteforce"
    assert ssh["no_reply_ratio"] == 0.5
    assert ssh["short_flow_ratio"] == 0.5
    assert by.loc["port:53", "udp_ratio"] == 1.0
    assert by.loc["port:53", "attack_type"] == "normal"
    assert by.loc["other", "unique_dst_ports"] == 2
    assert set(FLOW_FEATURES) <= set(feats.columns)


def test_per_entity_detector_uses_each_entity_baseline():
    rng = np.random.default_rng(0)
    n = 200
    base = {f: rng.uniform(0.9, 1.1, n) for f in FLOW_FEATURES}
    quiet = pd.DataFrame({**base, "flows": rng.integers(1, 4, n), "entity": "port:22"})
    busy = pd.DataFrame({**base, "flows": rng.integers(1800, 2200, n), "entity": "port:53"})
    train = pd.concat([quiet, busy], ignore_index=True)
    det = PerEntityDetector(features=FLOW_FEATURES).fit(train)
    test = pd.DataFrame(
        [
            {**{f: 1.0 for f in FLOW_FEATURES}, "flows": 2000, "entity": "port:22"},
            {**{f: 1.0 for f in FLOW_FEATURES}, "flows": 2000, "entity": "port:53"},
            {**{f: 1.0 for f in FLOW_FEATURES}, "flows": 2, "entity": "port:9999"},
        ]
    )
    out = det.predict(test)
    assert out["is_anomaly"].tolist() == [1, 0, 0]
    assert set(det.models) == {"port:22", "port:53"}
