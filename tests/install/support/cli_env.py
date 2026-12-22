"""A plain terminal for the tests of the installer apps, and a runner that always uses it.

Typer renders help and usage errors with Rich. A runner that forces colour (GitHub Actions sets
`CI`, `GITHUB_ACTIONS` and `FORCE_COLOR`) splits `--args` into `-` and `-args` between escape
codes, and a narrow terminal wraps a flag across two lines, so a test that reads such text passes
locally and fails in CI. `HELP_ENV` fixes both: no colour, a dumb terminal, 200 columns, and the
variables that switch the CI look off (`None` means unset). Every `CliRunner` call of the W9 tests
goes through `invoke`; this module is a support module, so no conftest.py is needed.
"""

import re
from collections.abc import Mapping, Sequence
from typing import Final

import typer
from typer.testing import CliRunner, Result

HELP_ENV: Final[Mapping[str, str | None]] = {
    "CI": None,
    "GITHUB_ACTIONS": None,
    "FORCE_COLOR": None,
    "PY_COLORS": None,
    "TERMINAL_WIDTH": None,
    "NO_COLOR": "1",
    "TERM": "dumb",
    "COLUMNS": "200",
}

CLI_ENV_ANSI_PATTERN: Final = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
)


CLI_ENV_BOX_PATTERN: Final = re.compile(r"[\u2500-\u257f]")


def flat_text(text: str) -> str:
    """`text` as one line of words: no colour codes, no box-drawing characters, single spaces.

    Rich draws a long usage error inside a box and wraps it at the width of a dumb terminal (80
    columns), so a message longer than a line comes back split by `│` characters; a test that looks
    for a phrase must read it through this function.
    """
    return " ".join(CLI_ENV_BOX_PATTERN.sub(" ", strip_ansi(text)).split())


def strip_ansi(text: str) -> str:
    """`text` without ANSI colour, cursor and title sequences."""
    return CLI_ENV_ANSI_PATTERN.sub("", text)


def invoke(
    app: typer.Typer,
    argv: Sequence[str],
    *,
    input: str | None = None,
    env: Mapping[str, str | None] | None = None,
) -> Result:
    """Run `argv` through `app` in the plain terminal; `env` adds to `HELP_ENV`, it never drops it.

    stdout and stderr are kept apart on the result (`result.stdout`, `result.stderr`).
    """
    merged = {**HELP_ENV, **(env or {})}
    return CliRunner().invoke(app, list(argv), input=input, env=merged)


def render_help(app: typer.Typer, argv: Sequence[str]) -> str:
    """The `--help` text of the command at `argv`, without colour codes."""
    result = invoke(app, [*argv, "--help"])
    assert result.exit_code == 0, result.output
    return strip_ansi(result.stdout)
