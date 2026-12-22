"""IC-13 for the W9 installer apps: loading the root command or building the apps starts no engine.

A child interpreter (the precedent is `tests/test_cli_registration.py`: `sys.executable -c` with
the source folder as the working folder) imports the code and reports which modules it loaded.
(a) `import yakiire.cli` loads none of the W9 modules and none of the install engine, SQLite, the
YAML library or the scanner. (b) `import yakiire.install.cli` loads only itself; building the apps
loads the six `cli_*` modules and still no engine. (c) rendering `--help` of every command loads
no engine either. Two control probes import an engine module and a W9 module on purpose, so a
check that stopped seeing them would fail instead of passing empty. The child runs in the plain
terminal of `tests.install.support.cli_env`.
"""

import json
import os
import subprocess
import sys
from typing import Any, Final

import pytest

from tests.install.support import cli_modules, fixtures
from tests.install.support.cli_env import HELP_ENV
from tests.support.paths import SRC

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PRELUDE: Final = (
    "import json, sys\n"
    f"W9 = {cli_modules.W9_MODULES!r}\n"
    f"ENGINE = {cli_modules.ENGINE_MODULES!r}\n"
    "def hit(name, roots):\n"
    "    return any(name == r or name.startswith(r + '.') for r in roots)\n"
    "def report(extra=None):\n"
    "    mods = sorted(sys.modules)\n"
    "    out = {'w9': [m for m in mods if hit(m, W9)],\n"
    "           'engine': [m for m in mods if hit(m, ENGINE)]}\n"
    "    out.update(extra or {})\n"
    "    print(json.dumps(out))\n"
)
BUILD: Final = (
    "from yakiire.install.cli import build_install_apps\n"
    "from yakiire.install.cli_deps import default_deps\n"
    "built = build_install_apps(default_deps())\n"
)
HELP_PROBE: Final = (
    BUILD + "import typer\n"
    "from typer.testing import CliRunner\n"
    "runner = CliRunner()\n"
    "codes = {}\n"
    "for name in ('install', 'plugin', 'skill', 'agent', 'config', 'persona'):\n"
    "    app = getattr(built, name)\n"
    "    codes[name] = runner.invoke(app, ['--help']).exit_code\n"
    "    for sub in sorted(getattr(typer.main.get_command(app), 'commands', {})):\n"
    "        codes[name + ' ' + sub] = runner.invoke(app, [sub, '--help']).exit_code\n"
    "report({'codes': codes})\n"
)
SIX_MODULES: Final = tuple(
    f"yakiire.install.{name}"
    for name in ("cli_agent", "cli_config", "cli_install", "cli_items", "cli_persona")
)
HELP_RENDERS: Final = 6 + 18  # six apps, then the 4 + 4 + 3 + 3 + 4 commands of the five groups


def _plain_terminal_env() -> dict[str, str]:
    env = dict(os.environ)
    for name, value in HELP_ENV.items():
        if value is None:
            env.pop(name, None)
        else:
            env[name] = value
    return env


def run_probe(body: str) -> dict[str, Any]:
    """Run `PRELUDE + body` in a fresh interpreter and return the JSON line it printed last."""
    result = subprocess.run(
        [sys.executable, "-c", PRELUDE + body],
        capture_output=True,
        text=True,
        cwd=SRC,
        env=_plain_terminal_env(),
        check=False,
    )
    assert result.returncode == 0, result.stderr
    report: dict[str, Any] = json.loads(result.stdout.strip().splitlines()[-1])
    return report


def test_the_probe_sees_an_engine_module_and_a_w9_module() -> None:
    seen = run_probe("import sqlite3, yakiire.install.apply, yakiire.install.cli_help\nreport()\n")
    assert "yakiire.install.apply" in seen["engine"]
    assert "sqlite3" in seen["engine"]
    assert "yakiire.install.cli_help" in seen["w9"]


def test_importing_the_root_command_loads_no_w9_module_and_no_engine() -> None:
    seen = run_probe("import yakiire.cli\nreport()\n")
    assert seen["w9"] == []
    assert seen["engine"] == []


def test_importing_the_assembler_loads_itself_and_nothing_else_of_the_w9_set() -> None:
    seen = run_probe("import yakiire.install.cli\nreport()\n")
    assert seen["w9"] == ["yakiire.install.cli"]
    assert seen["engine"] == []


def test_building_the_apps_loads_the_six_modules_and_no_engine() -> None:
    seen = run_probe(BUILD + "build_install_apps()\nreport()\n")
    assert set(SIX_MODULES) <= set(seen["w9"])
    assert seen["engine"] == []


def test_rendering_the_help_of_every_command_loads_no_engine() -> None:
    seen = run_probe(HELP_PROBE)
    assert seen["engine"] == []
    codes = seen["codes"]
    assert len(codes) == HELP_RENDERS
    assert "agent run" in codes
    assert set(codes.values()) == {0}
