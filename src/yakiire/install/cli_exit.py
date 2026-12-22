"""How a command of the installer apps ends: one error line, one exit status, never a traceback.

`guarded(action)` runs the body of a command. A typed error (`InstallError` or any other
`YakiireError`) prints `error: CODE: message` and exits with its own status. Any other exception
prints `error: internal error (TypeName)`, never its text and never a traceback (the text of an
unexpected exception can hold a path or a secret), and exits 2. The exit is raised after the
handler has ended, so no exception is chained to it.

Passed through untouched: `typer.Exit` (a command that chose its own status), `typer.Abort`, every
Typer or click usage exception (`typer.BadParameter` among them, exit 2) and every `BaseException`
that is not an `Exception`, so a test double that stops a run with a `BaseException` sentinel is
never swallowed.

`usage_error` is how the apps refuse a bad agent, scope, mode or reference shape: a fixed text the
caller wrote, never an echo of what the user typed.

The exit status of a whole apply run is NOT decided here. It is `ApplyReport.exit_status`
(apply_report.py), which the report printer returns as it is: `status_of` only answers for an
exception raised before or outside an apply, from the one pinned table of `exitmap`.
"""

from collections.abc import Callable
from typing import Final, NoReturn

import typer
from typer.exceptions import TyperException

from yakiire.core.errors import YakiireError
from yakiire.install import exitmap
from yakiire.install.cli_out import say, scrubbed
from yakiire.install.errors import InstallError

# An exception nobody planned for: 2, the usage and configuration status of every exit table.
INTERNAL_ERROR_STATUS: Final = exitmap.EXIT_USAGE


def status_of(error: BaseException) -> int:
    """The exit status `guarded` gives an exception: the pinned table for a typed error.

    `InstallError` reads `exitmap.exit_status` (the one table); another `YakiireError` its class
    status; `typer.Exit` and a Typer usage exception their own; anything else is the internal
    error status.
    """
    if isinstance(error, InstallError):
        return exitmap.exit_status(error.code)
    if isinstance(error, YakiireError):
        return error.exit_code
    own = getattr(error, "exit_code", None)
    if isinstance(error, typer.Exit | TyperException) and isinstance(own, int):
        return own
    return INTERNAL_ERROR_STATUS


def usage_error(text: str) -> NoReturn:
    """Refuse the call with exit 2 and the scrubbed fixed `text` (a `typer.BadParameter`)."""
    raise typer.BadParameter(scrubbed(text))


def _failure(action: Callable[[], None]) -> tuple[str, int] | None:
    try:
        action()
    except (typer.Exit, typer.Abort, TyperException):
        raise
    except YakiireError as error:
        return f"error: {error}", status_of(error)
    except Exception as error:
        return f"error: internal error ({type(error).__name__})", status_of(error)
    return None


def guarded(action: Callable[[], None]) -> None:
    """Run `action`; a typed error or an unexpected exception becomes one line and an exit."""
    failure = _failure(action)
    if failure is None:
        return
    line, status = failure
    say(line, err=True)
    raise typer.Exit(status)
