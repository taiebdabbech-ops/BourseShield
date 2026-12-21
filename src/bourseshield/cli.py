"""Command-line interface: ``bourseshield {simulate,train,detect,evaluate}``."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd

from . import __version__
from .features import build_features
from .model import AnomalyDetector
from .pipeline import detect, evaluate, load_events, train
from .simulator import SyslogSimulator, labels_path_for

log = logging.getLogger("bourseshield")

DEFAULT_MODEL = Path("models/anomaly_model.pkl")


def _cmd_simulate(args: argparse.Namespace) -> int:
    start = datetime.fromisoformat(args.start)
    out_dir = Path(args.out_dir)
    normal = SyslogSimulator(start, args.minutes, seed=args.seed).generate_normal()
    n = normal.write(out_dir / "logs_normal.txt")
    log.info("Normal session   : %6d lines -> %s", n, out_dir / "logs_normal.txt")

    attack_start = start + timedelta(days=1)
    attacked = SyslogSimulator(attack_start, args.minutes, seed=args.seed + 1).generate_normal()
    plan = attacked.inject_campaign(per_type=args.per_type)
    attacks_path = out_dir / "logs_attacks.txt"
    n = attacked.write(attacks_path, labels_path_for(attacks_path))
    log.info("Attacked session : %6d lines -> %s (%d incidents)", n, attacks_path, len(plan))

    feats = build_features(load_events(attacks_path))
    feats.to_csv(out_dir / "dataset.csv", index=False)
    log.info("Feature dataset  : %6d windows -> %s", len(feats), out_dir / "dataset.csv")
    return 0


def _cmd_train(args: argparse.Namespace) -> int:
    detector = train(
        args.logs,
        window=args.window,
        n_estimators=args.n_estimators,
        quantile=args.quantile,
        profile_margin=args.profile_margin,
        random_state=args.seed,
    )
    path = detector.save(args.model)
    log.info("Model trained on %d windows -> %s", detector.metadata["n_windows"], path)
    return 0


def _print_alerts(alerts: pd.DataFrame, limit: int) -> None:
    if alerts.empty:
        print("No alert. Traffic looks normal.")
        return
    view = alerts.head(limit).copy()
    view["window_start"] = view["window_start"].dt.strftime("%Y-%m-%d %H:%M")
    cols = [
        "window_start",
        "severity",
        "title",
        "entity",
        "anomaly_score",
        "profile_score",
        "detected_by",
    ]
    with pd.option_context("display.width", 200, "display.max_colwidth", 40):
        print(view[cols].to_string(index=False))
    if len(alerts) > limit:
        print(f"... {len(alerts) - limit} more (use --output to export all of them)")


def _cmd_detect(args: argparse.Namespace) -> int:
    detector = AnomalyDetector.load(args.model)
    result = detect(load_events(args.logs), detector)
    counts = result.alerts["severity"].value_counts().to_dict() if not result.alerts.empty else {}
    print(
        f"Parsed {len(result.events)} log lines -> {len(result.scored)} windows -> "
        f"{len(result.alerts)} alerts {counts}\n"
    )
    _print_alerts(result.alerts, args.limit)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        if out.suffix == ".json":
            result.alerts.to_json(out, orient="records", date_format="iso", indent=2)
        else:
            result.alerts.to_csv(out, index=False)
        log.info("Alerts written to %s", out)
    return 1 if args.fail_on_alert and not result.alerts.empty else 0


def _cmd_evaluate(args: argparse.Namespace) -> int:
    detector = AnomalyDetector.load(args.model)
    report = evaluate(detect(load_events(args.logs, args.labels), detector))
    print(json.dumps(report, indent=2))
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bourseshield",
        description="Detect network attacks in the Syslog of the BourseShield exchange.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("simulate", help="generate synthetic normal + attack logs")
    s.add_argument("--out-dir", default="data")
    s.add_argument("--start", default="2026-12-14T09:00:00", help="session start (ISO 8601)")
    s.add_argument("--minutes", type=int, default=240, help="duration of each session")
    s.add_argument("--per-type", type=int, default=3, help="incidents per attack type")
    s.add_argument("--seed", type=int, default=7)
    s.set_defaults(func=_cmd_simulate)

    t = sub.add_parser("train", help="train the Isolation Forest on normal traffic")
    t.add_argument("--logs", default="data/logs_normal.txt")
    t.add_argument("--model", default=str(DEFAULT_MODEL))
    t.add_argument("--window", default="1min", help="aggregation window (pandas offset)")
    t.add_argument(
        "--quantile",
        type=float,
        default=0.999,
        help="share of normal training windows kept below the forest threshold",
    )
    t.add_argument(
        "--profile-margin",
        type=float,
        default=1.0,
        help="std-devs above the normal maximum that flag a feature",
    )
    t.add_argument("--n-estimators", type=int, default=300)
    t.add_argument("--seed", type=int, default=42)
    t.set_defaults(func=_cmd_train)

    d = sub.add_parser("detect", help="scan a log file and print alerts")
    d.add_argument("--logs", required=True)
    d.add_argument("--model", default=str(DEFAULT_MODEL))
    d.add_argument("--output", help="export alerts to .csv or .json")
    d.add_argument("--limit", type=int, default=25, help="alerts shown in the terminal")
    d.add_argument("--fail-on-alert", action="store_true", help="exit code 1 if any alert")
    d.set_defaults(func=_cmd_detect)

    e = sub.add_parser("evaluate", help="measure detection quality against ground truth")
    e.add_argument("--logs", default="data/logs_attacks.txt")
    e.add_argument("--labels", help="ground-truth CSV (default: <logs>.labels.csv)")
    e.add_argument("--model", default=str(DEFAULT_MODEL))
    e.add_argument("--output", help="write the JSON report to this file")
    e.set_defaults(func=_cmd_evaluate)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s %(message)s"
    )
    try:
        return args.func(args)
    except (FileNotFoundError, ValueError) as exc:
        log.error("%s", exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
