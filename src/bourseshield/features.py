"""Turn parsed log events into behavioural feature vectors.

Events are grouped by *entity* and fixed time *window*:

* the entity is the source IP of the event when the log carries one (the
  machine that generated the traffic, the login attempt, ...);
* otherwise it is the reporting device (``device:SW-TRADING``), which is how
  Port-Security violations or link flaps are attributed.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from .topology import zone_of

#: Feature columns fed to the model, in a fixed order.
FEATURES: list[str] = [
    "events",
    "deny_count",
    "permit_count",
    "deny_ratio",
    "login_failed",
    "login_success",
    "port_security",
    "icmp_count",
    "unique_dst_ips",
    "unique_dst_ports",
    "intervlan_deny",
    "config_changes",
    "link_changes",
    "high_severity",
    "external_src",
]

KEY_COLUMNS = ["window_start", "entity"]


def add_entity(events: pd.DataFrame) -> pd.DataFrame:
    """Return a copy of ``events`` with an ``entity`` column."""
    out = events.copy()
    device_entity = "device:" + out["device"].fillna("unknown").astype(str)
    out["entity"] = out["src_ip"].where(out["src_ip"].notna(), device_entity)
    return out


def build_features(events: pd.DataFrame, window: str = "1min") -> pd.DataFrame:
    """Aggregate parsed events into one feature row per ``(window, entity)``.

    The returned frame contains :data:`KEY_COLUMNS`, :data:`FEATURES` and, when
    the input has a ``label`` column (ground truth), ``is_attack`` and
    ``attack_type``.
    """
    ev = events[events["timestamp"].notna() & (events["event_type"] != "unparsed")]
    if ev.empty:
        return pd.DataFrame(columns=KEY_COLUMNS + FEATURES)
    ev = add_entity(ev)
    ev["window_start"] = ev["timestamp"].dt.floor(window)

    et = ev["event_type"]
    src_zone = ev["src_ip"].map(zone_of)
    dst_zone = ev["dst_ip"].map(zone_of)
    is_deny = et.isin(["acl_deny"])
    cols = pd.DataFrame(
        {
            "window_start": ev["window_start"],
            "entity": ev["entity"],
            "events": 1,
            "deny_count": is_deny.astype(int),
            "permit_count": et.isin(["acl_permit", "conn_built"]).astype(int),
            "login_failed": (et == "login_failed").astype(int),
            "login_success": (et == "login_success").astype(int),
            "port_security": (et == "port_security").astype(int),
            "icmp_count": (ev["protocol"] == "icmp").astype(int),
            "intervlan_deny": (
                is_deny
                & (src_zone == "Trading")
                & dst_zone.isin(["Administration", "Servers", "Management"])
            ).astype(int),
            "config_changes": (et == "config_change").astype(int),
            "link_changes": (et == "link_change").astype(int),
            "high_severity": (ev["severity"].fillna(7) <= 3).astype(int),
            "external_src": (src_zone == "External").astype(int),
            "dst_ip": ev["dst_ip"],
            "dst_port": ev["dst_port"],
        },
        index=ev.index,
    )
    grouped = cols.groupby(KEY_COLUMNS, sort=True)
    feats = grouped[
        [
            "events",
            "deny_count",
            "permit_count",
            "login_failed",
            "login_success",
            "port_security",
            "icmp_count",
            "intervlan_deny",
            "config_changes",
            "link_changes",
            "high_severity",
        ]
    ].sum()
    feats["external_src"] = grouped["external_src"].max()
    feats["unique_dst_ips"] = grouped["dst_ip"].nunique()
    feats["unique_dst_ports"] = grouped["dst_port"].nunique()
    feats["deny_ratio"] = (feats["deny_count"] / feats["events"]).round(4)
    feats = feats.reset_index()

    if "label" in ev.columns:
        ev_lab = ev.assign(_attack=ev["label"].astype(str) != "normal")
        lab = ev_lab.groupby(KEY_COLUMNS).agg(
            is_attack=("_attack", "max"),
            attack_type=(
                "label",
                lambda s: next((x for x in s if x != "normal"), "normal"),
            ),
        )
        feats = feats.merge(lab.reset_index(), on=KEY_COLUMNS, how="left")
        feats["is_attack"] = feats["is_attack"].astype(int)

    ordered = KEY_COLUMNS + FEATURES + [c for c in ("is_attack", "attack_type") if c in feats]
    return feats[ordered]


def feature_matrix(feats: pd.DataFrame, features: list[str] = FEATURES) -> np.ndarray:
    """Return the numeric matrix, in ``features`` order, used by the model."""
    return feats[features].astype(float).to_numpy()
