"""End-to-end helpers: logs -> events -> features -> scores -> alerts -> metrics."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from .alerts import flag_windows, generate_alerts
from .features import build_features
from .model import AnomalyDetector
from .parser import parse_file, parse_lines
from .simulator import labels_path_for


@dataclass
class DetectionResult:
    events: pd.DataFrame
    scored: pd.DataFrame
    alerts: pd.DataFrame

    @property
    def has_labels(self) -> bool:
        return "is_attack" in self.scored.columns


def attach_labels(events: pd.DataFrame, labels_path: str | Path | None) -> pd.DataFrame:
    """Join a ``line_no,label`` ground-truth file onto parsed events, if it exists."""
    if labels_path is None or not Path(labels_path).exists():
        return events
    labels = pd.read_csv(labels_path)
    return events.merge(labels, on="line_no", how="left").fillna({"label": "normal"})


def load_events(log_path: str | Path, labels_path: str | Path | None = None) -> pd.DataFrame:
    """Parse a log file and attach its ground truth (``<name>.labels.csv``) when present."""
    events = parse_file(log_path)
    return attach_labels(events, labels_path or labels_path_for(log_path))


def train(log_path: str | Path, window: str = "1min", **params) -> AnomalyDetector:
    """Train a detector on a log file of normal traffic.

    Extra keyword arguments are forwarded to :class:`AnomalyDetector`.
    """
    feats = build_features(parse_file(log_path), window=window)
    return AnomalyDetector(window=window, **params).fit(feats)


def detect(events: pd.DataFrame, detector: AnomalyDetector) -> DetectionResult:
    """Run the full detection on already parsed events."""
    feats = build_features(events, window=detector.window)
    scored = detector.predict(feats)
    alerts = generate_alerts(scored)
    scored["alert"] = flag_windows(scored, alerts).astype(int)
    return DetectionResult(events=events, scored=scored, alerts=alerts)


def detect_text(text: str, detector: AnomalyDetector) -> DetectionResult:
    """Convenience wrapper for raw log text (e.g. an uploaded file)."""
    return detect(parse_lines(text.splitlines()), detector)


def evaluate(result: DetectionResult) -> dict:
    """Window-level and incident-level metrics against the ground truth."""
    if not result.has_labels:
        raise ValueError("No ground truth available: provide a *.labels.csv file.")
    s = result.scored
    y = s["is_attack"].astype(int)
    report: dict = {"windows": int(len(s)), "attack_windows": int(y.sum())}
    for name, col in (("ml_only", "is_anomaly"), ("hybrid", "alert")):
        pred = s[col].astype(int)
        tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
        report[name] = {
            "precision": round(float(precision_score(y, pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y, pred, zero_division=0)), 4),
            "f1": round(float(f1_score(y, pred, zero_division=0)), 4),
            "false_positive_rate": round(float(fp / (fp + tn)) if fp + tn else 0.0, 4),
            "tp": int(tp),
            "fp": int(fp),
            "fn": int(fn),
            "tn": int(tn),
        }
    attacks = s[s["is_attack"] == 1]
    per_type = {}
    for attack_type, grp in attacks.groupby("attack_type"):
        per_type[attack_type] = {
            "windows": int(len(grp)),
            "ml_recall": round(float(grp["is_anomaly"].mean()), 4),
            "hybrid_recall": round(float(grp["alert"].mean()), 4),
        }
    report["per_attack_type"] = per_type
    return report
