"""`yakiire dash build --out DIR`: the one command of the dashboard group (S05 M3, unit U7).

The Typer app is NOT registered in the root CLI: registration is a later docs-queue wave, and
`yakiire.cli` never imports this module. The command reads the stored measures through a
read-only connection and writes a static site into `--out`; it opens no browser, no socket and
starts no process. `serve` does not exist (held by owner decision OD-W2-4).

Exit codes (R10): 0 built; 2 for a usage error, a missing database and every refusal of the
writer (a foreign folder, a link, a file, a missing parent); 1 for an operating system error
(`cannot build the dashboard: <strerror> (<file>)`). Any other exception propagates to `main()`.
On a non-zero exit stdout is empty and the message goes to stderr.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from yakiire.core.config import db_path
from yakiire.core.errors import ConfigError
from yakiire.core.exitcodes import ExitCode
from yakiire.core.terminal import printable
from yakiire.dash.build import build_site
from yakiire.telemetry.options import HomeOption
from yakiire.telemetry.store import open_store_readonly

#: The days of the stored window the pages show; the dashboard has no `--days`.
WINDOW_DAYS = 28

dash_app = typer.Typer(
    help="A local dashboard over the telemetry pipeline.",
    no_args_is_help=True,
    add_completion=False,
)


@dash_app.callback()
def _group() -> None:
    # Declared so that Typer keeps `build` as a sub-command of the group (a one-command app
    # would collapse into that command). It has no help text of its own on purpose: the group
    # help above is the pinned one.
    return None


def _now() -> str:
    """The current UTC time as `YYYY-MM-DDTHH:MM:SS.mmmZ` (the tests patch this function)."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _fail(message: str, code: ExitCode) -> NoReturn:
    typer.echo(message, err=True)
    raise typer.Exit(int(code))


def _os_failure(exc: OSError, fallback: Path) -> NoReturn:
    target = exc.filename if exc.filename is not None else fallback
    reason = exc.strerror or type(exc).__name__
    _fail(
        f"cannot build the dashboard: {printable(reason)} ({printable(str(target))})",
        ExitCode.NEGATIVE,
    )


def _database_path(home: Path | None) -> Path:
    """The database file of the state folder; a missing one stops the command before any write."""
    try:
        path = db_path(home)
    except ConfigError as exc:
        _fail(printable(str(exc)), ExitCode.USAGE)
    if not path.is_file():
        _fail(
            f"no telemetry database at {printable(str(path))} "
            "(nothing collected yet: run `yakiire telemetry ingest` and `rollup`)",
            ExitCode.USAGE,
        )
    return path


def _open_database(path: Path) -> sqlite3.Connection:
    try:
        return open_store_readonly(path)
    except ConfigError as exc:
        _fail(printable(str(exc)), ExitCode.USAGE)
    except OSError as exc:
        _os_failure(exc, path)


@dash_app.command()
def build(
    out: Annotated[
        Path,
        typer.Option(
            "--out",
            help="Folder to write the site into: new, empty, or one an earlier build made.",
        ),
    ],
    home: HomeOption = None,
) -> None:
    """Build the static dashboard of the stored measures into --out."""
    conn = _open_database(_database_path(home))
    try:
        summary = build_site(conn, out, now=_now(), days=WINDOW_DAYS)
    except ConfigError as exc:
        _fail(str(exc), ExitCode.USAGE)  # the writer's refusals already show the path escaped
    except OSError as exc:
        _os_failure(exc, out)
    finally:
        conn.close()
    typer.echo(
        f"built {summary.pages} pages ({summary.skills} skills, {summary.skipped} skipped, "
        f"{summary.removed} removed) in {printable(summary.out)}"
    )
