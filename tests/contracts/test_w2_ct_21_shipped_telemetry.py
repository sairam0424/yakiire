"""CT-21: the help and parameters of the telemetry commands that shipped before wave 2 are those
of its start.

The golden (`w2_ct_shipped_telemetry.py`) was captured from the tag `wave-2-base`.
"""

import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

import pytest
import typer

from tests.contracts.w2_ct_cli import command_at
from tests.contracts.w2_ct_shipped_telemetry import HELP_ENV, HELP_LINES, PARAMS, SHIPPED
from yakiire.cli import app
from yakiire.telemetry.cli import app as shipped_app

SEPARATOR: Final = "@@next@@"
# the added commands are built first (by the help of the group); then each shipped help is printed
AFTER_REGISTRATION: Final = """
import contextlib, sys
from yakiire.cli import app
for words in [["telemetry", "--help"]] + [["telemetry", n, "--help"] for n in {names!r}]:
    sys.stdout.flush()
    sys.stdout.write("{separator}")
    with contextlib.suppress(SystemExit):
        app(words, prog_name="python -m yakiire")
"""


def child(tmp_path: Path, words: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", *words],
        cwd=tmp_path,
        env={**HELP_ENV, "HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )


def described(command: Any) -> list[list[object]]:
    rows = []
    for p in command.params:
        default = "callable" if callable(p.default) else repr(p.default)
        kind = getattr(p.type_descriptor, "name", type(p.type_descriptor).__name__)
        flags = [list(p.opts), list(p.secondary_opts)]
        required = [bool(p.required), bool(p.multiple)]
        rows.append([p.param_type_name, p.name, *flags, default, kind, *required])
    return rows


@pytest.mark.parametrize("name", SHIPPED)
def test_the_help_of_a_shipped_command_is_byte_for_byte_the_golden(
    name: str, tmp_path: Path
) -> None:
    done = child(tmp_path, ["-m", "yakiire", "telemetry", name, "--help"])

    assert done.returncode == 0, done.stderr
    assert done.stdout == "\n".join(HELP_LINES[name])


def test_the_help_is_the_golden_after_the_added_commands_were_built(tmp_path: Path) -> None:
    code = AFTER_REGISTRATION.format(names=SHIPPED, separator=SEPARATOR)

    done = child(tmp_path, ["-c", code])

    assert done.returncode == 0, done.stderr
    _, group_help, *helps = done.stdout.split(SEPARATOR)
    assert dict(zip(SHIPPED, helps, strict=True)) == {n: "\n".join(HELP_LINES[n]) for n in SHIPPED}
    rows = {line.split()[1] for line in group_help.splitlines() if line.startswith("│ ")}
    assert set(SHIPPED) <= rows, "the group does not show every shipped command"


def test_the_names_options_and_defaults_are_the_golden() -> None:
    group = command_at("telemetry")
    every = list(group.commands)  # listing builds the added commands

    assert set(SHIPPED) < set(every)
    assert {name: described(group.commands[name]) for name in SHIPPED} == PARAMS
    for alias in ("top", "unused"):
        assert described(command_at(alias)) == PARAMS[alias], alias


def test_no_pipeline_command_takes_the_name_of_a_shipped_one() -> None:
    from yakiire.telemetry.cli_pipeline import register_pipeline_commands
    from yakiire.telemetry.cli_serve import register_serve_command

    holder = typer.Typer()
    register_pipeline_commands(holder)
    register_serve_command(holder)
    added = set(typer.main.get_group(holder).commands)
    shipped = set(typer.main.get_group(shipped_app).commands)

    assert shipped == set(SHIPPED)
    assert added, "no pipeline command is registered: the check sees nothing"
    assert added & shipped == set()


@pytest.mark.parametrize(("by", "status"), [("usage", 0), ("agent", 0), ("user", 0), ("x", 2)])
def test_top_still_reads_its_three_orders(
    by: str, status: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    for name in ("HOME", "YAKIIRE_HOME", "CLAUDE_CONFIG_DIR"):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    (tmp_path / "claude_config_dir" / "projects").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(app, ["telemetry", "top", "--by", by])

    assert result.exit_code == status, result.output
