"""What the `market` commands share: the error boundary, the refusals and the config loader.

A command is wrapped in `guard`, which turns a `YakiireError` into `error: <message>` on standard
error and the exit code of the error, with no traceback. Only `main()` maps the code of an
escaping error and a test runner bypasses it, so the mapping happens here. Exit codes of the
group: 0 done, 1 a check or a gate failed, 2 a usage error, a refusal or a capability that this
build does not have.
"""

import functools
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Final, NoReturn

import typer

from yakiire.core.errors import YakiireError

if TYPE_CHECKING:
    from yakiire.market.config_model import MarketConfig

__all__ = ["Unavailable", "guard", "load", "usage"]

USAGE_EXIT: Final = 2


class Unavailable(YakiireError):
    """A capability that this build does not have. Raise it before anything is written."""

    exit_code: ClassVar[int] = USAGE_EXIT

    def __init__(self, capability: str) -> None:
        super().__init__(f"not available in this build: {capability}")


def _fail(message: object, code: int) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def guard[**P, R](command: Callable[P, R]) -> Callable[P, R]:
    """The command, with a `YakiireError` turned into a message and an exit code."""

    @functools.wraps(command)
    def guarded(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return command(*args, **kwargs)
        except YakiireError as error:
            _fail(error, error.exit_code)

    return guarded


def usage(message: str) -> NoReturn:
    """Refuse a command line that makes no sense: `error: <message>` and exit code 2."""
    _fail(message, USAGE_EXIT)


def load(root: Path) -> "MarketConfig":
    """The configuration of the marketplace at `root`, read from the working tree."""
    from yakiire.market.config_load import load_config

    return load_config(root)
