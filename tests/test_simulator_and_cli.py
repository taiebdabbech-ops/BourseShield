import json
from datetime import datetime

import pandas as pd
import pytest

from bourseshield.cli import main
from bourseshield.parser import parse_file
from bourseshield.simulator import ATTACK_TYPES, SyslogSimulator


def test_simulator_is_deterministic(tmp_path):
    paths = []
    for i in range(2):
        sim = SyslogSimulator(datetime(2026, 12, 21, 9), 20, seed=5).generate_normal()
        sim.inject("ssh_bruteforce", 10)
        paths.append(tmp_path / f"{i}.txt")
        sim.write(paths[-1])
    assert paths[0].read_text() == paths[1].read_text()


def test_simulated_logs_are_fully_parsable(sample_logs):
    events = parse_file(sample_logs["attacks"])
    assert (events["event_type"] == "unparsed").sum() == 0
    assert events["timestamp"].is_monotonic_increasing


def test_labels_cover_every_line(sample_logs):
    labels = pd.read_csv(sample_logs["attacks"].with_name("attacks.labels.csv"))
    n_lines = len(sample_logs["attacks"].read_text().splitlines())
    assert len(labels) == n_lines
    assert set(labels["label"]) == {"normal", *ATTACK_TYPES}


def test_unknown_attack():
    with pytest.raises(ValueError):
        SyslogSimulator(datetime(2026, 1, 1), 10).inject("teleport", 1)


def test_cli_end_to_end(tmp_path, capsys):
    data, model = tmp_path / "data", tmp_path / "model.pkl"
    assert main(["simulate", "--out-dir", str(data), "--minutes", "60", "--per-type", "1"]) == 0
    assert (
        main(
            [
                "train",
                "--logs",
                str(data / "logs_normal.txt"),
                "--model",
                str(model),
                "--n-estimators",
                "50",
            ]
        )
        == 0
    )
    out = tmp_path / "alerts.json"
    code = main(
        [
            "detect",
            "--logs",
            str(data / "logs_attacks.txt"),
            "--model",
            str(model),
            "--output",
            str(out),
            "--fail-on-alert",
        ]
    )
    assert code == 1
    assert len(json.loads(out.read_text())) >= len(ATTACK_TYPES)
    report = tmp_path / "metrics.json"
    assert (
        main(
            [
                "evaluate",
                "--logs",
                str(data / "logs_attacks.txt"),
                "--model",
                str(model),
                "--output",
                str(report),
            ]
        )
        == 0
    )
    assert json.loads(report.read_text())["hybrid"]["recall"] > 0.9
    capsys.readouterr()


def test_cli_missing_model(tmp_path):
    assert main(["detect", "--logs", "nope.txt", "--model", str(tmp_path / "x.pkl")]) == 2
