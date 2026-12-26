"""What the `market` commands share: the error boundary, the refusals and the config loader.

A command is wrapped in `guard`, which turns a `YakiireError` into `error: <message>` on standard
error and the exit code of the error, with no traceback. Only `main()` maps the code of an
escaping error and a test runner bypasses it, so the mapping happens here. Exit codes of the
group: 0 done, 1 a check or a gate failed, 2 a usage error, a refusal or a capability that this
build does not have.
"""

import functools
import os
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, ClassVar, Final, NoReturn

import typer

from yakiire.core.errors import YakiireError

if TYPE_CHECKING:
    from yakiire.market.config_model import MarketConfig

__all__ = [
    "Unavailable",
    "echo",
    "echo_json",
    "guard",
    "in_checkout",
    "inert",
    "inert_json",
    "load",
    "usage",
]

USAGE_EXIT: Final = 2
# what a CI runner reads as a command anywhere in a line
_COMMAND_MARKS: Final = ("##[", "##vso[")
_ZERO_WIDTH: Final = "\u200b"


class Unavailable(YakiireError):
    """A capability that this build does not have. Raise it before anything is written."""

    exit_code: ClassVar[int] = USAGE_EXIT

    def __init__(self, capability: str) -> None:
        super().__init__(f"not available in this build: {capability}")


def inert(text: str) -> str:
    """`text` with nothing a CI runner reads as a command.

    GitHub Actions takes a line that starts with `::` (after white space) and `##[` anywhere in a
    line, Azure Pipelines `##vso[`. A zero width space breaks each one. What is printed can hold a
    file name or a message that a pull request chose.
    """
    for mark in _COMMAND_MARKS:
        text = text.replace(mark, f"{mark[0]}{_ZERO_WIDTH}{mark[1:]}")
    return "".join(
        _ZERO_WIDTH + line if line.lstrip().startswith("::") else line
        for line in text.splitlines(keepends=True)
    )


def inert_json(document: str) -> str:
    """The JSON `document` with the same value and no `##` in it.

    `#` stands only inside a string of a JSON document, where `\\u0023` is the same character.
    """
    return document.replace("##", "#\\u0023")


def echo(text: str, *, err: bool = False, nl: bool = True) -> None:
    """Print text, made inert. Every text the group prints goes through here."""
    typer.echo(inert(text), err=err, nl=nl)


def echo_json(document: str, *, nl: bool = True) -> None:
    """Print a JSON document, made inert without changing its value."""
    typer.echo(inert_json(document), nl=nl)


def _same_folder(one: Path, other: Path) -> bool:
    try:
        return os.path.samefile(one, other)
    except OSError:
        return False


def in_checkout(root: Path, target: Path) -> PurePosixPath | None:
    """Where `target` lies below the checkout `root`, however it is spelled; None when outside.

    Give `target` normalized (`os.path.abspath`) and write to that same path. The shortest prefix
    that leads into the checkout decides, so no link of the checkout is resolved here: each one
    stays in the result, for the writer to refuse.
    """
    for prefix in (*reversed(target.parents), target):
        real = Path(os.path.realpath(prefix))
        for folder in (real, *real.parents):
            if _same_folder(folder, root):
                return PurePosixPath(real.relative_to(folder), target.relative_to(prefix))
    return None


def _fail(message: object, code: int) -> NoReturn:
    echo(f"error: {message}", err=True)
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
