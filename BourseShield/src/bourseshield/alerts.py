"""Alert engine: turn scored windows into explained, prioritised alerts.

Detection is *hybrid*:

* the Isolation Forest finds windows that do not look like normal traffic
  (catches unknown behaviour, gives an anomaly score);
* deterministic signatures, based on the security policy of the exchange,
  name the attack, give it a severity and map it to MITRE ATT&CK.

A window raises an alert when the model flags it **or** when a signature of
severity HIGH or above matches it.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import pandas as pd

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass(frozen=True)
class Signature:
    attack_type: str
    title: str
    severity: str
    mitre: str
    condition: Callable[[pd.Series], bool]
    describe: Callable[[pd.Series], str]


SIGNATURES: tuple[Signature, ...] = (
    Signature(
        "port_security",
        "Port-Security violation",
        "CRITICAL",
        "T1200 Hardware Additions",
        lambda r: r["port_security"] > 0,
        lambda r: (
            f"{int(r['port_security'])} Port-Security event(s): unknown MAC on a "
            "Trading access port, port put in err-disable."
        ),
    ),
    Signature(
        "ssh_bruteforce",
        "SSH brute force",
        "HIGH",
        "T1110 Brute Force",
        lambda r: r["login_failed"] >= 5,
        lambda r: (
            f"{int(r['login_failed'])} failed SSH logins in one window "
            f"({int(r['login_success'])} success)."
        ),
    ),
    Signature(
        "icmp_scan",
        "ICMP network scan",
        "HIGH",
        "T1018 Remote System Discovery",
        lambda r: r["icmp_count"] >= 10 and r["unique_dst_ips"] >= 10,
        lambda r: (
            f"ICMP echo sent to {int(r['unique_dst_ips'])} distinct hosts "
            f"({int(r['icmp_count'])} packets)."
        ),
    ),
    Signature(
        "acl_flood",
        "ACL violation flood",
        "HIGH",
        "T1046 Network Service Discovery",
        lambda r: r["deny_count"] >= 30,
        lambda r: (
            f"{int(r['deny_count'])} packets denied by ACL "
            f"on {int(r['unique_dst_ports'])} destination ports."
        ),
    ),
    Signature(
        "intervlan_violation",
        "Unauthorized inter-VLAN access",
        "MEDIUM",
        "T1021 Remote Services (lateral movement)",
        lambda r: r["intervlan_deny"] >= 3,
        lambda r: (
            f"{int(r['intervlan_deny'])} blocked attempts from the Trading VLAN "
            "towards Administration/Servers."
        ),
    ),
)

ALERT_COLUMNS = [
    "window_start",
    "entity",
    "attack_type",
    "title",
    "severity",
    "mitre",
    "anomaly_score",
    "profile_score",
    "detected_by",
    "description",
]


def match_signature(row: pd.Series) -> Signature | None:
    """Return the most severe signature matching a feature row, if any."""
    hits = [s for s in SIGNATURES if s.condition(row)]
    if not hits:
        return None
    return max(hits, key=lambda s: SEVERITY_RANK[s.severity])


def _severity_from_scores(forest_score: float, profile_score: float) -> str:
    if forest_score >= 0.05 or profile_score >= 10:
        return "HIGH"
    if forest_score >= 0.02 or profile_score >= 3:
        return "MEDIUM"
    return "LOW"


def generate_alerts(scored: pd.DataFrame, rule_min_severity: str = "HIGH") -> pd.DataFrame:
    """Build the alert table from the output of :meth:`AnomalyDetector.predict`."""
    min_rank = SEVERITY_RANK[rule_min_severity]
    rows = []
    for _, r in scored.iterrows():
        sig = match_signature(r)
        ml_hit = bool(r["is_anomaly"])
        rule_hit = sig is not None and SEVERITY_RANK[sig.severity] >= min_rank
        if not (ml_hit or rule_hit):
            continue
        detected_by = "ml+rules" if ml_hit and sig else ("ml" if ml_hit else "rules")
        if sig:
            attack_type, title = sig.attack_type, sig.title
            severity, mitre = sig.severity, sig.mitre
            description = sig.describe(r)
        else:
            attack_type, title, mitre = "unknown_anomaly", "Abnormal behaviour", "-"
            severity = _severity_from_scores(
                float(r["anomaly_score"]), float(r.get("profile_score", 0.0))
            )
            description = (
                f"Unusual activity: {int(r['events'])} events, {int(r['deny_count'])} denied, "
                f"{int(r['unique_dst_ips'])} destinations."
            )
        rows.append(
            {
                "window_start": r["window_start"],
                "entity": r["entity"],
                "attack_type": attack_type,
                "title": title,
                "severity": severity,
                "mitre": mitre,
                "anomaly_score": float(r["anomaly_score"]),
                "profile_score": float(r.get("profile_score", 0.0)),
                "detected_by": detected_by,
                "description": description,
            }
        )
    alerts = pd.DataFrame(rows, columns=ALERT_COLUMNS)
    if alerts.empty:
        return alerts
    alerts["_rank"] = alerts["severity"].map(SEVERITY_RANK)
    alerts = alerts.sort_values(["_rank", "anomaly_score"], ascending=[False, False])
    return alerts.drop(columns="_rank").reset_index(drop=True)


def flag_windows(scored: pd.DataFrame, alerts: pd.DataFrame) -> pd.Series:
    """Boolean series, aligned with ``scored``: does the window carry an alert?"""
    if alerts.empty:
        return pd.Series(False, index=scored.index)
    keys = set(zip(alerts["window_start"], alerts["entity"], strict=True))
    return pd.Series(
        [k in keys for k in zip(scored["window_start"], scored["entity"], strict=True)],
        index=scored.index,
    )
