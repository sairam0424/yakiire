"""`lint` and `scan` are registered from their own modules, so neither lane edits cli.py.

At the base the two groups hold no commands of their own (lint) or only the existing `scan hash`
(scan); the lanes add theirs through `lint_app` and `register_scan_commands`. These tests pin
the seam, the root help rows, the legacy epilog sentences and that `import yakiire.cli` stays
light: nothing heavy (YAML, the lint engine, the scanner) loads until a command needs it.
"""

import re
import subprocess
import sys

import pytest
import typer
from typer.testing import CliRunner

import yakiire.core
from tests.support.paths import SRC
from yakiire.cli import app, scan_app
from yakiire.core.lint.cli_lint import lint_app
from yakiire.security.cli import register_scan_commands

runner = CliRunner()

ANSI_CODES = re.compile(r"\x1b\[[0-9;]*m")  # typer colours its output when GITHUB_ACTIONS is set

HEAVY_MODULES = (
    "ruamel",
    "yakiire.core.skillfmt.parser",
    "yakiire.core.lint.engine",
    "yakiire.security.scanner",
)


def _plain(text: str) -> str:
    return ANSI_CODES.sub("", text)


def _flat(text: str) -> str:
    return " ".join(_plain(text).replace("│", " ").replace("╭", " ").replace("╰", " ").split())


def test_the_root_help_lists_lint_beside_the_existing_commands() -> None:
    output = _plain(runner.invoke(app, ["--help"]).output)
    for name in ("top", "unused", "telemetry", "scan", "lint"):
        assert re.search(rf"^│ {name}\s", output, re.MULTILINE), name


def test_lint_help_exits_zero_and_a_bare_lint_asks_for_a_command() -> None:
    helped = runner.invoke(app, ["lint", "--help"])
    assert helped.exit_code == 0 and "Usage" in helped.output
    bare = runner.invoke(app, ["lint"])
    assert bare.exit_code == 2
    assert "Usage" in bare.output


def test_the_lint_group_is_the_one_the_lint_module_declares() -> None:
    assert isinstance(lint_app, typer.Typer)
    registered = [group.typer_instance for group in app.registered_groups]
    assert lint_app in registered
    assert [group.name for group in app.registered_groups if group.typer_instance is lint_app] == [
        "lint"
    ]


def test_the_scan_group_still_has_hash_and_the_registration_hook_is_callable() -> None:
    assert "hash" in [command.name for command in scan_app.registered_commands]
    assert callable(register_scan_commands)
    assert runner.invoke(app, ["scan", "hash", "--help"]).exit_code == 0
    assert "hash" in _flat(runner.invoke(app, ["scan", "--help"]).output)


def test_cli_py_hands_the_hook_the_scan_group_itself_exactly_once() -> None:
    """A child interpreter replaces the hook before cli.py imports it and records the call."""
    probe = (
        "import yakiire.security.cli as seam\n"
        "calls = []\n"
        "seam.register_scan_commands = calls.append\n"
        "import yakiire.cli as cli\n"
        "print(len(calls), calls[0] is cli.scan_app)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "1 True"


def test_the_legacy_epilog_sentences_are_still_in_the_root_help() -> None:
    shown = _flat(runner.invoke(app, ["--help"]).output)
    assert "top, unused and scan only read" in shown
    assert "yakiire telemetry init" in shown and "is the only part that writes" in shown
    assert "experimental" in shown


def test_importing_the_command_line_loads_no_parser_engine_or_scanner() -> None:
    probe = (
        "import sys\n"
        "import yakiire.cli\n"
        f"heavy = [m for m in {HEAVY_MODULES!r} if m in sys.modules]\n"
        "print(','.join(heavy))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


@pytest.mark.parametrize("module", ["core.lint", "core.skillfmt", "security"])
def test_the_registration_packages_import_with_only_the_standard_library(module: str) -> None:
    result = subprocess.run(
        [sys.executable, "-S", "-c", f"import yakiire.{module}"],
        capture_output=True,
        text=True,
        cwd=SRC,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_the_core_docstring_names_the_two_declared_exceptions_to_stdlib_only() -> None:
    doc = yakiire.core.__doc__ or ""
    assert "skillfmt" in doc and "lint" in doc
    assert "ruamel" in doc and "markdown_it" in doc
    assert "standard library" in doc
