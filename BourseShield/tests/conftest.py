from __future__ import annotations

from datetime import datetime

import pytest

from bourseshield.pipeline import train
from bourseshield.simulator import SyslogSimulator, labels_path_for


@pytest.fixture(scope="session")
def sample_logs(tmp_path_factory):
    """A short normal session and an attacked session with ground truth."""
    d = tmp_path_factory.mktemp("logs")
    normal = d / "normal.txt"
    SyslogSimulator(datetime(2026, 12, 14, 9), 120, seed=1).generate_normal().write(normal)
    attacked = d / "attacks.txt"
    sim = SyslogSimulator(datetime(2026, 12, 15, 9), 120, seed=2).generate_normal()
    plan = sim.inject_campaign(per_type=2)
    sim.write(attacked, labels_path_for(attacked))
    return {"normal": normal, "attacks": attacked, "plan": plan}


@pytest.fixture(scope="session")
def detector(sample_logs):
    return train(sample_logs["normal"], n_estimators=100)
