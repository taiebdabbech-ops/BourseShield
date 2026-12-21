import pandas as pd

from bourseshield.features import FEATURES, build_features
from bourseshield.parser import parse_lines

LINES = [
    "2026-12-21 09:00:05 SW-CORE 192.168.99.3 %SEC-6-IPACCESSLOGP: list 110 denied tcp "
    "192.168.10.5(1000) -> 192.168.20.10(22), 1 packet",
    "2026-12-21 09:00:15 SW-CORE 192.168.99.3 %SEC-6-IPACCESSLOGP: list 110 denied tcp "
    "192.168.10.5(1001) -> 192.168.20.11(3389), 1 packet",
    "2026-12-21 09:00:25 SW-CORE 192.168.99.3 %SEC-6-IPACCESSLOGP: list 110 permitted tcp "
    "192.168.10.5(1002) -> 192.168.30.10(443), 1 packet",
    "2026-12-21 09:01:01 SW-TRADING 192.168.99.11 %PORT_SECURITY-2-PSECURE_VIOLATION: "
    "Security violation occurred, caused by MAC address aaaa.bbbb.cccc on port "
    "FastEthernet0/7.",
]


def test_aggregation_per_entity_and_window():
    feats = build_features(parse_lines(LINES))
    assert list(feats.columns[:2]) == ["window_start", "entity"]
    assert set(FEATURES) <= set(feats.columns)
    host = feats[feats["entity"] == "192.168.10.5"].iloc[0]
    assert host["window_start"] == pd.Timestamp("2026-12-21 09:00")
    assert host["events"] == 3
    assert host["deny_count"] == 2
    assert host["permit_count"] == 1
    assert host["intervlan_deny"] == 2
    assert host["unique_dst_ips"] == 3
    assert host["unique_dst_ports"] == 3
    assert abs(host["deny_ratio"] - 2 / 3) < 1e-3
    switch = feats[feats["entity"] == "device:SW-TRADING"].iloc[0]
    assert switch["port_security"] == 1
    assert switch["high_severity"] == 1


def test_labels_propagate_to_windows():
    events = parse_lines(LINES)
    events["label"] = ["intervlan_violation", "intervlan_violation", "normal", "normal"]
    feats = build_features(events).set_index("entity")
    assert feats.loc["192.168.10.5", "is_attack"] == 1
    assert feats.loc["192.168.10.5", "attack_type"] == "intervlan_violation"
    assert feats.loc["device:SW-TRADING", "is_attack"] == 0


def test_empty_input():
    assert build_features(parse_lines(["not a log"])).empty
