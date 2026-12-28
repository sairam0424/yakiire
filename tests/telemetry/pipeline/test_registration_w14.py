"""S05 wave 14: the pipeline commands, `telemetry serve` and the `dash` group in the root CLI.

The added commands are built when they are looked for, so `telemetry status` and `telemetry
disable` never import the pipeline module: an import fault there cannot stop anyone from turning
collection off. The cold-start cases run in their own interpreter (`python -I -c ...`, with a
home under `tmp_path`) and read `sys.modules` after each command.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest
import typer.core
import typer.main
from typer.testing import CliRunner

from yakiire import cli as root_cli
from yakiire.dash import cli as dash_cli
from yakiire.telemetry import cli as shipped_cli
from yakiire.telemetry.cli_pipeline import PIPELINE_COMMAND_NAMES
from yakiire.telemetry.cli_serve import SERVE_COMMAND_NAME

ADDED_NAMES: Final = (*PIPELINE_COMMAND_NAMES, SERVE_COMMAND_NAME)
PIPELINE_MODULE: Final = "yakiire.telemetry.cli_pipeline"
DASH_PACKAGE: Final = "yakiire.dash"
DASH_HELP: Final = "A local dashboard over the telemetry pipeline."
CHILD_TIMEOUT_SECONDS: Final = 120
WIDE: Final = {"COLUMNS": "200", "NO_COLOR": "1", "TERM": "dumb"}
ANSI: Final = re.compile(r"\x1b\[[0-9;]*m")
#: Runs command lines one after the other and says, after each, how it ended and what is loaded.
PROBE: Final = """
import json, os, sys
blocked, commands, removed = json.loads(sys.argv[1])
for name in blocked:
    sys.modules[name] = None
from typer.testing import CliRunner
from yakiire.cli import app
for name in removed:
    delattr(os, name)
seen = []
for words in commands:
    result = CliRunner().invoke(app, words)
    seen.append({
        "code": result.exit_code,
        "output": result.output,
        "raised": type(result.exception).__name__,
        "loaded": sorted(name for name, module in sys.modules.items() if module is not None),
    })
print(json.dumps(seen))
"""


@dataclass(frozen=True, slots=True)
class Ran:
    code: int
    output: str
    raised: str
    loaded: frozenset[str]


def probe(
    home: Path,
    commands: Sequence[Sequence[str]],
    blocked: Sequence[str] = (),
    removed: Sequence[str] = (),
) -> list[Ran]:
    """What each of `commands` did, all of them run in one fresh interpreter. The modules of
    `blocked` cannot be imported; the names of `removed` are taken off `os` once the CLI is."""
    request = json.dumps([list(blocked), list(commands), list(removed)])
    done = subprocess.run(
        [sys.executable, "-I", "-c", PROBE, request],
        capture_output=True,
        text=True,
        check=False,
        timeout=CHILD_TIMEOUT_SECONDS,
        env={**WIDE, "HOME": str(home), "PATH": "/usr/bin:/bin"},
    )
    assert done.returncode == 0, done.stderr
    return [
        Ran(row["code"], row["output"], row["raised"], frozenset(row["loaded"]))
        for row in json.loads(done.stdout)
    ]


def of_the_dashboard(loaded: frozenset[str]) -> list[str]:
    return sorted(
        name for name in loaded if name == DASH_PACKAGE or name.startswith(f"{DASH_PACKAGE}.")
    )


@pytest.fixture(autouse=True)
def _away_from_the_real_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)


def group_at(*words: str) -> typer.core.TyperGroup:
    current = typer.main.get_command(root_cli.app)
    for word in words:
        assert isinstance(current, typer.core.TyperGroup), words
        current = current.commands[word]
    assert isinstance(current, typer.core.TyperGroup), words
    return current


def shipped_names() -> list[str]:
    return list(typer.main.get_group(shipped_cli.app).commands)


def help_of(*words: str) -> str:
    result = CliRunner().invoke(root_cli.app, [*words, "--help"], prog_name="yakiire", env=WIDE)
    assert result.exit_code == 0, result.output
    return " ".join(ANSI.sub("", result.output).split())


# --- the telemetry group ------------------------------------------------------------------------


@pytest.mark.parametrize("name", ADDED_NAMES)
def test_the_root_reaches_every_added_telemetry_command(name: str) -> None:
    assert f"Usage: yakiire telemetry {name} " in help_of("telemetry", name)


def test_the_group_lists_the_shipped_commands_first_and_then_the_added_ones() -> None:
    group = group_at("telemetry")
    names = list(group.commands)
    shipped = shipped_names()
    assert names[: len(shipped)] == shipped
    assert sorted(names[len(shipped) :]) == sorted(ADDED_NAMES)
    assert len(group.commands) == len(names)


def test_no_added_name_equals_a_shipped_one() -> None:
    shipped = shipped_names()
    assert not set(shipped) & set(ADDED_NAMES)
    assert len(group_at("telemetry").commands) == len(shipped) + len(ADDED_NAMES)


def test_only_the_shipped_commands_of_the_group_can_be_written_to() -> None:
    group = group_at("telemetry")
    before = list(group.commands)
    extra = typer.core.TyperCommand("extra")
    group.add_command(extra)
    assert group.commands["extra"] is extra
    assert set(group.commands) == {*before, "extra"}
    del group.commands["extra"]
    assert list(group.commands) == before
    with pytest.raises(KeyError):
        del group.commands["ingest"]  # an added command is not in the shipped table
    assert "ingest" in group.commands
    assert group.commands.get("no-such-command") is None


def test_status_and_disable_never_import_the_pipeline_module(tmp_path: Path) -> None:
    status, disable, ingest = probe(
        tmp_path, [["telemetry", name, "--help"] for name in ("status", "disable", "ingest")]
    )
    assert (status.code, disable.code, ingest.code) == (0, 0, 0)
    assert PIPELINE_MODULE not in status.loaded
    assert PIPELINE_MODULE not in disable.loaded
    assert PIPELINE_MODULE in ingest.loaded  # the probe does see it once it is asked for


def test_collection_can_be_turned_off_when_the_pipeline_cannot_be_imported(tmp_path: Path) -> None:
    state = tmp_path / "state"
    init, enable, disable, ingest = probe(
        tmp_path,
        [
            *(["telemetry", name, "--home", str(state)] for name in ("init", "enable", "disable")),
            ["telemetry", "ingest", "--help"],
        ],
        blocked=(PIPELINE_MODULE,),
    )
    assert (init.code, enable.code, disable.code) == (0, 0, 0), disable.output
    identity = json.loads((state / "telemetry" / "identity.json").read_text(encoding="utf-8"))
    assert identity["enabled"] is False
    assert ingest.raised == "ModuleNotFoundError"  # the fault is real for an added command


def test_help_still_works_where_a_posix_file_call_is_missing(tmp_path: Path) -> None:
    """Windows has no os.O_NOFOLLOW, and the pipeline modules read it when they are imported."""
    telemetry, dash, rollup = probe(
        tmp_path,
        [["telemetry", "--help"], ["dash", "--help"], ["telemetry", "rollup"]],
        removed=("O_NOFOLLOW",),
    )
    assert (telemetry.code, dash.code) == (0, 0), (telemetry.raised, dash.raised)
    assert PIPELINE_MODULE not in telemetry.loaded
    assert of_the_dashboard(dash.loaded) == []
    assert "Linux or macOS" in " ".join(dash.output.split())
    assert (rollup.code, rollup.raised) == (2, "SystemExit")


# --- the dash group -----------------------------------------------------------------------------


def test_the_root_help_names_dash_without_importing_anything_behind_it(tmp_path: Path) -> None:
    root, dash = probe(tmp_path, [["--help"], ["dash", "--help"]])
    assert (root.code, dash.code) == (0, 0), dash.output
    assert DASH_HELP in " ".join(root.output.split())
    assert of_the_dashboard(root.loaded) == []
    assert PIPELINE_MODULE not in root.loaded
    assert "yakiire.dash.cli" in dash.loaded


def test_the_dash_summary_is_the_help_of_the_dashboard_app() -> None:
    assert dash_cli.dash_app.info.help == DASH_HELP
    dash = group_at().commands["dash"]
    assert dash.short_help == dash_cli.dash_app.info.help
    assert dash.help == dash_cli.dash_app.info.help


def test_dash_has_every_command_of_the_dashboard_app_and_serve() -> None:
    declared = set(typer.main.get_group(dash_cli.dash_app).commands)
    assert declared == {"build"}
    assert set(group_at("dash").commands) == declared | {"serve"}
    shown = help_of("dash")
    assert " build " in shown
    assert " serve " in shown


def test_dash_serve_help_exits_zero() -> None:
    shown = help_of("dash", "serve")
    assert "Usage: yakiire dash serve " in shown
    assert "--dir" in shown
