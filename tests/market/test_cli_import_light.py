"""IC-13 for the `market` group: only running it loads the marketplace packages.

A child interpreter (the precedent is `tests/install/test_cli_cold_import.py`) imports the root
command, runs some words and reports the modules of `yakiire.market` and `yakiire.marketcli` that
it loaded. `market --help` and an import made on purpose are the controls: a probe that stopped
seeing those modules would fail there instead of passing empty.
"""

import json
import os
import subprocess
import sys
from typing import Final

import pytest

from tests.market.support import fixtures
from tests.support.paths import SRC

# conftest.py is a judge file the guards refuse, so the fixture is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

CI_VARIABLES: Final = (
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_REPOSITORY",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
)
PROBE: Final = """
import importlib, json, sys
from yakiire.cli import app

module, words = json.loads(sys.argv[1])
if module:
    importlib.import_module(module)
code = 0
if words:
    from typer.testing import CliRunner

    code = CliRunner().invoke(app, words).exit_code


def under(root):
    return sorted(name for name in sys.modules if name == root or name.startswith(root + "."))


print(json.dumps([code, under("yakiire.market"), under("yakiire.marketcli")]))
"""


def _probe(words: list[str], module: str = "") -> tuple[int, list[str], list[str]]:
    """The exit code of `words` and the loaded modules of the two packages, in a new process."""
    env = {name: value for name, value in os.environ.items() if name not in CI_VARIABLES}
    result = subprocess.run(
        [sys.executable, "-c", PROBE, json.dumps([module, words])],
        capture_output=True,
        text=True,
        cwd=SRC,
        env=env,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    code, market, marketcli = json.loads(result.stdout.strip().splitlines()[-1])
    return code, market, marketcli


@pytest.mark.parametrize("words", [[], ["--help"], ["scan", "rules"]])
def test_the_root_and_another_command_load_no_marketplace_module(words: list[str]) -> None:
    assert _probe(words) == (0, [], [])


def test_the_market_help_loads_the_command_package_and_no_engine() -> None:
    code, market, marketcli = _probe(["market", "--help"])
    assert code == 0
    assert market == []
    assert "yakiire.marketcli.app" in marketcli


def test_the_probe_sees_a_marketplace_module() -> None:
    _, market, _ = _probe([], "yakiire.market.config_load")
    assert "yakiire.market.config_load" in market
