"""R-2: nothing the installer apps print can drive a terminal or forge a line.

The expected strings are written out here, character by character, never computed by the code
under test. Mutation check: printing the raw text in `cli_out.say` turns the first four tests
red; `ensure_ascii=False` in `say_json` turns the JSON wire test red.
"""

import ast
import json
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest
import typer

from tests.install.support import fixtures
from tests.install.support.cli_env import invoke
from tests.support.paths import SRC
from yakiire.install import cli_exit, cli_out
from yakiire.install.errors import install_error

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

# ESC sequence, BEL, a CR LF pair that forges a second `error:` line, a bidi override, a lone
# surrogate and a NUL, in one string.
HOSTILE: Final = "ok\x1b[2J\x07\r\nerror: E_FAKE: forged\u202e\ud800\x00end"
SHOWN: Final = "ok\\x1b[2J\\x07\\r\\nerror: E_FAKE: forged\\u202e\\ud800\\x00end"
UNSAFE_CATEGORIES: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
# The files of unit U1; each later unit adds its own new module here (a closed, named list, never
# a glob, so a parallel wave cannot turn this test red).
CLOSED_FILES: Final = ("cli_help.py", "cli_out.py", "cli_exit.py")
PRINTING_NAMES: Final = frozenset({"print", "echo", "secho", "write", "writelines"})
STREAM_NAMES: Final = frozenset({"stdout", "stderr"})
INSTALL_DIR: Final = SRC / "yakiire" / "install"


def app_running(action: Callable[[], None]) -> typer.Typer:
    app = typer.Typer()

    @app.command()
    def run() -> None:
        action()

    return app


def raising(error: BaseException) -> Callable[[], None]:
    def action() -> None:
        raise error

    return action


def test_say_shows_every_unsafe_character_as_a_visible_escape() -> None:
    result = invoke(app_running(lambda: cli_out.say(HOSTILE)), [])

    assert result.exit_code == 0
    assert result.stdout == SHOWN + "\n"
    assert result.stderr == ""


def test_say_to_stderr_leaves_stdout_empty() -> None:
    result = invoke(app_running(lambda: cli_out.say(HOSTILE, err=True)), [])

    assert result.exit_code == 0
    assert result.stderr == SHOWN + "\n"
    assert result.stdout == ""


def test_what_say_prints_holds_no_unsafe_character_and_one_line() -> None:
    result = invoke(app_running(lambda: cli_out.say(HOSTILE)), [])

    line = result.stdout.removesuffix("\n")
    assert "\n" not in line
    assert not {unicodedata.category(char) for char in line} & UNSAFE_CATEGORIES


def test_a_forged_error_line_stays_one_line() -> None:
    forged = "first\nerror: E_FAKE: second"
    result = invoke(app_running(lambda: cli_out.say(forged)), [])

    assert result.stdout == "first\\nerror: E_FAKE: second\n"


def test_a_backslash_is_not_doubled_and_the_scrub_is_idempotent() -> None:
    assert cli_out.scrubbed("a\\b") == "a\\b"
    assert cli_out.scrubbed(HOSTILE) == SHOWN
    assert cli_out.scrubbed(cli_out.scrubbed(HOSTILE)) == SHOWN


def test_say_json_scrubs_keys_and_values_and_prints_plain_ascii() -> None:
    value = {
        "k\x1b": ["a\u202e", {"n": "caf\u00e9"}],
        "bad\ud800": "\x00",
        "count": 1,
        "ok": True,
        "none": None,
    }
    result = invoke(app_running(lambda: cli_out.say_json(value)), [])

    assert result.exit_code == 0
    assert result.stdout.count("\n") == 1
    assert result.stdout.isascii()
    assert json.loads(result.stdout) == {
        "k\\x1b": ["a\\u202e", {"n": "caf\u00e9"}],
        "bad\\ud800": "\\x00",
        "count": 1,
        "ok": True,
        "none": None,
    }


def test_say_json_escapes_non_ascii_on_the_wire() -> None:
    result = invoke(app_running(lambda: cli_out.say_json({"n": "caf\u00e9"})), [])

    assert result.stdout == '{"n":"caf\\u00e9"}\n'


def test_say_json_to_stderr_leaves_stdout_empty() -> None:
    result = invoke(app_running(lambda: cli_out.say_json(["x"], err=True)), [])

    assert result.stderr == '["x"]\n'
    assert result.stdout == ""


def test_say_json_refuses_a_nan_instead_of_printing_invalid_json() -> None:
    with pytest.raises(ValueError, match="Out of range float"):
        cli_out.say_json({"x": float("nan")})


def test_a_typed_error_prints_one_scrubbed_line_and_no_details() -> None:
    error = install_error("E_UNKNOWN_SKILL", HOSTILE, {"path": "detail-secret-xyz"})
    result = invoke(app_running(lambda: cli_exit.guarded(raising(error))), [])

    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr == f"error: E_UNKNOWN_SKILL: {SHOWN}\n"
    assert "detail-secret-xyz" not in result.stderr
    assert "Traceback" not in result.stderr


def test_an_unexpected_exception_shows_its_type_and_never_its_text() -> None:
    boom = RuntimeError("password=hunter2 \x1b[31m")
    result = invoke(app_running(lambda: cli_exit.guarded(raising(boom))), [])

    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr == "error: internal error (RuntimeError)\n"
    assert "hunter2" not in result.output
    assert "Traceback" not in result.output


def printing_names_of(path: Path) -> list[str]:
    """The calls that print or write, and the uses of stdout or stderr, in one module."""
    found: list[str] = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name in PRINTING_NAMES:
                found.append(name)
        elif isinstance(node, ast.Attribute) and node.attr in STREAM_NAMES:
            found.append(node.attr)
    return found


@pytest.mark.parametrize("name", CLOSED_FILES)
def test_only_cli_out_prints(name: str) -> None:
    found = printing_names_of(INSTALL_DIR / name)

    if name == "cli_out.py":
        assert found == ["echo", "echo"]  # say and say_json: the scan sees them, so it is not empty
    else:
        assert found == []
