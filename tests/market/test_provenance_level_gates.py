"""`market gates` refuses a signals file whose provenance level is above the scale."""

import json
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner

from tests.market.support import fixtures, injections
from yakiire.marketcli.app import market_app

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PASS_SIGNALS: Final = injections.MIN_ROOT / "signals" / "data-analyst-pass.json"


def test_a_provenance_level_above_three_stops_market_gates(tmp_path: Path) -> None:
    data = json.loads(PASS_SIGNALS.read_text(encoding="utf-8"))
    signals = tmp_path / "signals.json"
    signals.write_text(json.dumps({**data, "provenance_level": 4}), encoding="utf-8")
    words = ["gates", "data-analyst", "--to", "core", "--signals-file", str(signals)]

    result = CliRunner().invoke(market_app, [*words, "--root", str(injections.MIN_ROOT)])

    assert result.exit_code == 2, result.output
    assert result.stderr == (
        "error: signals file: provenance_level must be a whole number from 0 to 3\n"
    )
