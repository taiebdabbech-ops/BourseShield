"""Evaluate the BourseShield detector on real traffic from CSE-CIC-IDS2018.

Protocol (leave-one-day-out):
  for each test day D, train the detector on the *benign* windows of the other
  days only, then score every window of D and compare with the ground truth.

Data: the official AWS Open Data mirror of CSE-CIC-IDS2018
(s3://cse-cic-ids2018, "Processed Traffic Data for ML Algorithms").

Usage:
    python experiments/cic_ids2018/run.py --data-dir <dir with the CSV files>
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score

from bourseshield.flows import FLOW_FEATURES, build_flow_features, load_cic_csv
from bourseshield.model import AnomalyDetector, PerEntityDetector

BUCKET = "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/"
PREFIX = "Processed%20Traffic%20Data%20for%20ML%20Algorithms/"
DAYS = {
    "2018-02-14": "Wednesday-14-02-2018",  # FTP / SSH brute force
    "2018-02-15": "Thursday-15-02-2018",  # DoS GoldenEye / Slowloris
    "2018-02-28": "Wednesday-28-02-2018",  # Infiltration (inside scan, exfiltration)
    "2018-03-02": "Friday-02-03-2018",  # Botnet (Ares)
}
HERE = Path(__file__).resolve().parent


def load_day(data_dir: Path, name: str) -> pd.DataFrame:
    cache = data_dir / f"{name}.features.parquet"
    if cache.exists():
        return pd.read_parquet(cache)
    csv = data_dir / f"{name}.csv"
    if not csv.exists():
        csv = data_dir / f"{name}_TrafficForML_CICFlowMeter.csv"
    if not csv.exists():
        raise FileNotFoundError(f"{csv} not found. Download it from {BUCKET}{PREFIX}")
    feats = build_flow_features(load_cic_csv(csv))
    feats.to_parquet(cache)
    return feats


def metrics(y: pd.Series, pred: pd.Series) -> dict:
    tn = int(((pred == 0) & (y == 0)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    return {
        "precision": round(float(precision_score(y, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y, pred, zero_division=0)), 4),
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        "tp": int(((pred == 1) & (y == 1)).sum()),
        "fp": fp,
        "fn": int(((pred == 0) & (y == 1)).sum()),
        "tn": tn,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=HERE / "results.json")
    args = ap.parse_args()

    days = {d: load_day(args.data_dir, n) for d, n in DAYS.items()}
    report: dict = {
        "protocol": "leave-one-day-out, trained on benign windows only",
        "entity": "destination service (port) x 1 minute",
        "days": {},
    }
    for test_day, test in days.items():
        train = pd.concat([f for d, f in days.items() if d != test_day])
        train = train[train["is_attack"] == 0]
        t0 = time.perf_counter()
        # v1: a single, global baseline (the Syslog pipeline's setting).
        glob = AnomalyDetector(features=FLOW_FEATURES).fit(train).predict(test)
        # v2: one baseline per service (contextual detection).
        scored = PerEntityDetector(features=FLOW_FEATURES).fit(train).predict(test)
        y = scored["is_attack"]
        res = {
            "train_windows": int(len(train)),
            "test_windows": int(len(test)),
            "attack_windows": int(y.sum()),
            "v1_global_baseline": metrics(y, glob["is_anomaly"]),
            "v2_per_service": metrics(y, scored["is_anomaly"]),
            "v2_per_service_forest_only": metrics(y, (scored["anomaly_score"] > 0).astype(int)),
            "per_attack_type": {},
            "seconds": round(time.perf_counter() - t0, 1),
        }
        for attack, grp in scored[y == 1].groupby("attack_type"):
            res["per_attack_type"][attack] = {
                "windows": int(len(grp)),
                "window_recall": round(float(grp["is_anomaly"].mean()), 4),
                "attack_flows": int(grp["attack_flows"].sum()),
                "flow_recall": round(
                    float(
                        grp.loc[grp["is_anomaly"] == 1, "attack_flows"].sum()
                        / grp["attack_flows"].sum()
                    ),
                    4,
                ),
            }
        report["days"][test_day] = res
        m = res["v2_per_service"]
        print(
            f"{test_day}: P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f} "
            f"FPR={m['false_positive_rate']:.4f}  "
            + ", ".join(
                f"{a}: {v['flow_recall']:.0%} flows" for a, v in res["per_attack_type"].items()
            )
        )
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Report written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
