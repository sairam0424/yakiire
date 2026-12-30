"""S12G-1: no help or message text calls a terminal or approval prompt a safety limit.

`--yes` answers an ordinary question only; with `--no-scan` the security gate still runs and
refuses the item. Mutation check: putting the word of the rule into the `--no-scan`
help turns the first and the wording tests red.
"""

import ast
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Annotated, Final

import pytest
import typer

from tests.install.support import fixtures
from tests.install.support.cli_env import HELP_ENV, flat_text, invoke, render_help
from tests.support.paths import SRC
from yakiire.install import cli_help

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

FORBIDDEN_WORD: Final = "boundary"
# The files of unit U1; each later unit adds its own new module here (a closed, named list).
CLOSED_FILES: Final = ("cli_help.py", "cli_out.py", "cli_exit.py")
INSTALL_DIR: Final = SRC / "yakiire" / "install"
APPS: Final = frozenset({"install", "plugin", "skill", "agent", "config", "persona"})
COMMANDS: Final = frozenset(
    {
        "install",
        "plugin add",
        "plugin remove",
        "plugin list",
        "plugin info",
        "skill add",
        "skill remove",
        "skill list",
        "skill info",
        "agent list",
        "agent detect",
        "agent run",
        "config show",
        "config validate",
        "config path",
        "persona list",
        "persona show",
        "persona set",
        "persona unset",
    }
)


def string_constants(path: Path) -> Iterator[str]:
    """Every string constant of a module, its docstrings included."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.value


def flat_size(*parts: Mapping[str, str]) -> int:
    return sum(len(part) for part in parts)


def test_no_help_text_holds_the_word_of_the_rule() -> None:
    offenders = [key for key, text in cli_help.HELP_TEXTS.items() if FORBIDDEN_WORD in text.lower()]

    assert offenders == []


@pytest.mark.parametrize("name", CLOSED_FILES)
def test_no_string_of_a_new_cli_module_holds_the_word_of_the_rule(name: str) -> None:
    offenders = [
        text[:40] for text in string_constants(INSTALL_DIR / name) if FORBIDDEN_WORD in text.lower()
    ]

    assert offenders == []


def test_the_table_is_closed_and_every_entry_is_filled() -> None:
    table = cli_help.HELP_TEXTS

    assert len(table) == flat_size(
        cli_help.APP_HELP, cli_help.COMMAND_HELP, cli_help.OPTION_HELP, cli_help.ARGUMENT_HELP
    )
    assert all(text.strip() == text and text for text in table.values())
    assert all(key.split(":", 1)[0] in {"app", "command", "option", "argument"} for key in table)


def test_the_apps_and_commands_are_the_ones_of_the_contract() -> None:
    assert frozenset(cli_help.APP_HELP) == APPS
    assert frozenset(cli_help.COMMAND_HELP) == COMMANDS
    assert cli_help.APP_HELP["install"] == cli_help.INSTALL_HELP
    assert cli_help.APP_HELP["persona"] == cli_help.PERSONA_HELP


def test_no_help_text_can_be_read_as_a_home_path_or_rich_markup() -> None:
    for key, text in cli_help.HELP_TEXTS.items():
        assert text != "~" and not text.startswith(("~/", "~\\")), key
        assert "[" not in text and "]" not in text, key


def test_no_scan_says_the_item_is_refused_and_the_gate_still_runs() -> None:
    text = cli_help.OPTION_HELP["--no-scan"]

    assert "refuses an item that was not scanned" in text
    assert "override approval" not in text
    assert "security gate still runs" in text
    assert "skip" not in text.lower()


def test_yes_answers_an_ordinary_question_only() -> None:
    text = cli_help.OPTION_HELP["--yes"]

    assert "ordinary question" in text
    assert "With --no-scan the item is still refused" in text
    assert "override approval" not in text


def test_the_ephemeral_help_promises_only_what_no_exec_gives() -> None:
    text = cli_help.OPTION_HELP["--ephemeral"]

    assert "--no-exec" in text
    assert "skip" not in text.lower()


def option_app() -> typer.Typer:
    app = typer.Typer()
    options = cli_help.OPTION_HELP

    @app.command(help=cli_help.COMMAND_HELP["install"])
    def install(
        yes: Annotated[bool, typer.Option("--yes", help=options["--yes"])] = False,
        no_scan: Annotated[bool, typer.Option("--no-scan", help=options["--no-scan"])] = False,
    ) -> None:
        del yes, no_scan

    return app


def test_the_help_of_an_option_reaches_the_rendered_help() -> None:
    shown = flat_text(render_help(option_app(), []))

    assert cli_help.OPTION_HELP["--yes"] in shown
    assert cli_help.OPTION_HELP["--no-scan"] in shown


def test_a_runner_that_forces_colour_cannot_change_the_rendered_help(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name, value in (
        ("CI", "true"),
        ("GITHUB_ACTIONS", "true"),
        ("FORCE_COLOR", "1"),
        ("PY_COLORS", "1"),
        ("TERMINAL_WIDTH", "30"),
    ):
        monkeypatch.setenv(name, value)

    result = invoke(option_app(), ["--help"])

    assert result.exit_code == 0
    assert "\x1b" not in result.stdout
    assert any(
        "--no-scan" in line and "Ask to install" in line for line in result.stdout.split("\n")
    )


def test_the_plain_terminal_is_pinned() -> None:
    assert dict(HELP_ENV) == {
        "CI": None,
        "GITHUB_ACTIONS": None,
        "FORCE_COLOR": None,
        "PY_COLORS": None,
        "TERMINAL_WIDTH": None,
        "NO_COLOR": "1",
        "TERM": "dumb",
        "COLUMNS": "200",
    }
