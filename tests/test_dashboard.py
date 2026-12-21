from pathlib import Path

import pytest

pytest.importorskip("streamlit")
pytest.importorskip("plotly")
from streamlit.testing.v1 import AppTest  # noqa: E402

APP = Path(__file__).resolve().parents[1] / "src" / "bourseshield" / "dashboard.py"
DATA = APP.parents[2] / "data" / "logs_attacks.txt"


@pytest.mark.skipif(not DATA.exists(), reason="sample data not generated")
def test_dashboard_renders_without_exception():
    at = AppTest.from_file(str(APP), default_timeout=120).run()
    assert not at.exception
    assert at.title[0].value.startswith("Security Operations Center")
    assert len(at.metric) >= 5
