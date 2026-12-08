"""The `--home` option shared by the collector commands and `top`/`unused --source spool`.

`--home` names a folder the program may write to, so a value that cannot mean one folder is
refused: an empty value (a shell variable that was not set, which would mean the current folder)
and a leading `~` that the shell did not expand (which would create a folder literally named `~`).
A relative path is kept as given: `hooks print` refuses it because the hook runs from the agent's
directory. A parser replaces the path checks Typer would make, so the one that matters, a folder
that exists but cannot be read, is made here.
"""

import os
from pathlib import Path
from typing import Annotated

import typer

from yakiire.core.terminal import printable


def state_dir(value: str) -> Path:
    """The `--home` value as a path, or a refusal that says what to do."""
    if value == "":
        raise typer.BadParameter("--home is empty: pass a folder path (is a shell variable unset?)")
    if value.startswith("~"):
        raise typer.BadParameter(
            "--home starts with ~, which the shell did not expand (it was quoted or the shell "
            "has no ~): write the full path"
        )
    path = Path(value)
    if os.path.exists(path) and not os.access(path, os.R_OK):
        raise typer.BadParameter(f"path '{printable(str(path))}' is not readable")
    return path


HomeOption = Annotated[
    Path | None,
    typer.Option(
        "--home",
        parser=state_dir,
        help="State directory (default: $YAKIIRE_HOME or ~/.yakiire).",
    ),
]
SpoolHomeOption = Annotated[
    Path | None,
    typer.Option(
        "--home",
        parser=state_dir,
        help="State directory of the hook spool; only with --source spool "
        "(default: $YAKIIRE_HOME or ~/.yakiire).",
    ),
]
