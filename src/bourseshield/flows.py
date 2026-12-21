"""Flow-data adapter: apply the BourseShield method to CICFlowMeter datasets.

Public intrusion-detection datasets such as CIC-IDS2017 and CSE-CIC-IDS2018
publish network *flows* (one row per connection) rather than Cisco Syslog. This
module turns those flows into the same kind of behavioural windows as
:mod:`bourseshield.features`, so that the unchanged
:class:`~bourseshield.model.AnomalyDetector` can be evaluated on real traffic.

The processed CSE-CIC-IDS2018 files carry no source IP, so the entity is the
**targeted service** (destination port, rare ports grouped as ``other``) and
the window is one minute, as for the Syslog pipeline.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

#: Columns read from a CICFlowMeter CSV.
CIC_COLUMNS = [
    "Dst Port",
    "Protocol",
    "Timestamp",
    "Flow Duration",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
    "SYN Flag Cnt",
    "RST Flag Cnt",
    "Label",
]

#: Destination ports kept as their own entity; every other port is "other".
SERVICE_PORTS = (21, 22, 23, 25, 53, 80, 88, 123, 135, 139, 389, 443, 445, 3389, 8080)

FLOW_FEATURES: list[str] = [
    "flows",
    "mean_duration_ms",
    "mean_fwd_pkts",
    "mean_bwd_pkts",
    "mean_fwd_bytes",
    "mean_bwd_bytes",
    "no_reply_ratio",
    "short_flow_ratio",
    "syn_ratio",
    "rst_ratio",
    "udp_ratio",
    "unique_dst_ports",
]

KEY_COLUMNS = ["window_start", "entity"]


def load_cic_csv(path: str | Path) -> pd.DataFrame:
    """Read a CICFlowMeter CSV (CIC-IDS2017/2018 layout) into typed columns.

    Repeated header rows, which some CSE-CIC-IDS2018 files contain, are dropped.
    Rows with an unreadable timestamp are discarded.
    """
    df = pd.read_csv(path, usecols=lambda c: c.strip() in CIC_COLUMNS, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    df = df[df["Label"] != "Label"]
    for col in CIC_COLUMNS:
        if col not in ("Timestamp", "Label"):
            df[col] = pd.to_numeric(df[col], errors="coerce")
    df["Timestamp"] = pd.to_datetime(df["Timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce")
    df = df.dropna(subset=["Timestamp", "Dst Port"])
    # A few rows carry a 1970 epoch timestamp: they cannot be placed in time.
    return df[df["Timestamp"].dt.year >= 2000].reset_index(drop=True)


def build_flow_features(flows: pd.DataFrame, window: str = "1min") -> pd.DataFrame:
    """Aggregate flows into one row per ``(window, service)``.

    The output has :data:`KEY_COLUMNS`, :data:`FLOW_FEATURES` and the ground
    truth ``is_attack`` / ``attack_type`` (taken from the ``Label`` column).
    """
    port = flows["Dst Port"].astype(int)
    entity = np.where(port.isin(SERVICE_PORTS), "port:" + port.astype(str), "other")
    is_attack = flows["Label"] != "Benign"
    df = pd.DataFrame(
        {
            "window_start": flows["Timestamp"].dt.floor(window),
            "entity": entity,
            "flows": 1,
            "duration_ms": flows["Flow Duration"].clip(lower=0) / 1000.0,
            "fwd_pkts": flows["Tot Fwd Pkts"],
            "bwd_pkts": flows["Tot Bwd Pkts"],
            "fwd_bytes": flows["TotLen Fwd Pkts"],
            "bwd_bytes": flows["TotLen Bwd Pkts"],
            "no_reply": (flows["Tot Bwd Pkts"] == 0).astype(int),
            "short": (flows["Flow Duration"] < 1_000_000).astype(int),
            "syn": (flows["SYN Flag Cnt"] > 0).astype(int),
            "rst": (flows["RST Flag Cnt"] > 0).astype(int),
            "udp": (flows["Protocol"] == 17).astype(int),
            "dst_port": port,
            "is_attack": is_attack.astype(int),
            "label": flows["Label"].where(is_attack, "normal"),
        }
    )
    g = df.groupby(KEY_COLUMNS, sort=True)
    out = g.agg(
        flows=("flows", "sum"),
        mean_duration_ms=("duration_ms", "mean"),
        mean_fwd_pkts=("fwd_pkts", "mean"),
        mean_bwd_pkts=("bwd_pkts", "mean"),
        mean_fwd_bytes=("fwd_bytes", "mean"),
        mean_bwd_bytes=("bwd_bytes", "mean"),
        no_reply_ratio=("no_reply", "mean"),
        short_flow_ratio=("short", "mean"),
        syn_ratio=("syn", "mean"),
        rst_ratio=("rst", "mean"),
        udp_ratio=("udp", "mean"),
        unique_dst_ports=("dst_port", "nunique"),
        is_attack=("is_attack", "max"),
        attack_flows=("is_attack", "sum"),
    ).reset_index()
    attack_type = (
        df[df["is_attack"] == 1].groupby(KEY_COLUMNS)["label"].agg(lambda s: s.mode().iat[0])
    )
    out = out.merge(attack_type.rename("attack_type").reset_index(), on=KEY_COLUMNS, how="left")
    out["attack_type"] = out["attack_type"].fillna("normal")
    out[FLOW_FEATURES] = out[FLOW_FEATURES].astype(float).fillna(0.0)
    return out
