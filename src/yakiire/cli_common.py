"""The one declaration of `--format text|json` and its `--json` shorthand.

CLI.md accepts both spellings wherever a command prints structured data: `--json` is a flag that
takes no value and means `--format json`. Every command that offers the choice (`lint check`,
`scan skill`, ...) takes `FormatOption` and `JsonOption` and calls `resolve_format`, so the two
spellings cannot differ between commands. This module imports typer, so it lives outside `core`.

A typed error inside a command must be caught there and re-raised as `typer.Exit(int(code))`:
under `CliRunner` an escaping YakiireError would show exit 1, and only `main()` maps its
`exit_code`.
"""

from enum import StrEnum
from typing import Annotated

import typer


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


FormatOption = Annotated[
    OutputFormat | None,
    typer.Option(
        "--format",
        help="Output format: text (default) or json. --json is the shorthand for --format json.",
    ),
]
JsonOption = Annotated[
    bool,
    typer.Option("--json", help="Print JSON, same as --format json. A flag: it takes no value."),
]


def resolve_format(fmt: OutputFormat | None, as_json: bool) -> OutputFormat:
    """The format the user asked for: JSON for `--json`, else `--format`, else text.

    `--json` together with `--format text` contradict each other and are a usage error (exit 2).
    """
    if as_json:
        if fmt is OutputFormat.TEXT:
            raise typer.BadParameter("--json cannot be combined with --format text")
        return OutputFormat.JSON
    if fmt is None:
        return OutputFormat.TEXT
    return fmt
