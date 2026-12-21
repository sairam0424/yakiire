"""Wave 2 S12-C, unit U5: importing the new lock modules stays cheap (contract section 10).

The same child-interpreter way as `test_import_cost.py`: a fresh `python -I` with the environment of
`cli_environment`, so nothing of the test process leaks in. Pinned for EVERY new module of the wave,
found by glob (so a module a later unit adds is covered the moment it exists): importing it loads
neither `typer`, `sqlite3` nor `ruamel`. Building the app loads `typer` and nothing of the other
two; importing the root CLI loads no module of the new set, because the commands are declared and
not registered.
"""

import json
import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.lock_cli_support import HEAVY_MODULES, PROBE_TIMEOUT_S, new_module_paths
from tests.support.adversarial import cli_environment

PACKAGE: Final = "yakiire.supplychain"
MODULES: Final = [path.stem for path in new_module_paths()]
BUILT_SO_FAR: Final = frozenset(
    {
        "cli_lock",
        "lock_context",
        "lock_errors",
        "lock_help",
        "lock_read",
        "lock_txn",
        "render",
        "terminal_gate",
    }
)


def _loaded(code: str, cwd: Path) -> frozenset[str]:
    """The names in `sys.modules` at the end of `code`, run in a fresh isolated interpreter."""
    script = f"import sys, json\n{code}\nprint(json.dumps(sorted(sys.modules)))\n"
    done = subprocess.run(
        [sys.executable, "-I", "-c", script],
        cwd=cwd,
        env=cli_environment(None, home=cwd),
        capture_output=True,
        text=True,
        timeout=PROBE_TIMEOUT_S,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return frozenset(json.loads(done.stdout.splitlines()[-1]))


def _heavy(loaded: frozenset[str]) -> list[str]:
    return sorted(
        name
        for name in loaded
        if any(name == heavy or name.startswith(f"{heavy}.") for heavy in HEAVY_MODULES)
    )


def test_the_glob_finds_every_module_built_so_far() -> None:
    assert set(MODULES) >= BUILT_SO_FAR


@pytest.mark.parametrize("module", MODULES)
def test_importing_a_new_module_loads_no_database_yaml_or_cli_library(
    module: str, tmp_path: Path
) -> None:
    loaded = _loaded(f"import {PACKAGE}.{module}", tmp_path)
    assert f"{PACKAGE}.{module}" in loaded
    assert _heavy(loaded) == []


def test_building_the_lock_app_loads_typer_and_neither_database_nor_yaml(tmp_path: Path) -> None:
    loaded = _loaded(
        f"from {PACKAGE}.cli_lock import build_lock_app\nbuild_lock_app()\n",
        tmp_path,
    )
    assert "typer" in loaded
    assert [name for name in _heavy(loaded) if not name.startswith("typer")] == []


def test_importing_cli_lock_alone_does_not_load_typer(tmp_path: Path) -> None:
    loaded = _loaded(f"import {PACKAGE}.cli_lock", tmp_path)
    assert "typer" not in loaded


def test_the_root_cli_loads_no_module_of_the_new_set(tmp_path: Path) -> None:
    loaded = _loaded("import yakiire.cli", tmp_path)
    assert "typer" in loaded
    assert (
        sorted(name for name in (f"{PACKAGE}.{each}" for each in MODULES) if name in loaded) == []
    )
