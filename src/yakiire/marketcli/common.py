"""What the `market` commands share: the error boundary, the refusals and the config loader.

A command is wrapped in `guard`, which turns a `YakiireError` into `error: <message>` on standard
error and the exit code of the error, with no traceback. Only `main()` maps the code of an
escaping error and a test runner bypasses it, so the mapping happens here. Exit codes of the
group: 0 done, 1 a check or a gate failed, 2 a usage error, a refusal or a capability that this
build does not have.
"""

import functools
import json
import os
import re
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, ClassVar, Final, NoReturn

import typer

from yakiire.core.errors import YakiireError
from yakiire.core.redact import redact_text

if TYPE_CHECKING:
    from yakiire.market.config_model import MarketConfig

__all__ = [
    "HIDDEN",
    "Unavailable",
    "echo",
    "echo_json",
    "guard",
    "in_checkout",
    "inert",
    "inert_json",
    "linked_below",
    "load",
    "usage",
]

USAGE_EXIT: Final = 2
# the first `#` of `##[` and `##vso[`, which a CI runner reads as a command anywhere in a line
_COMMAND_MARK: Final = re.compile(r"#(?=#(?:vso)?\[)", re.IGNORECASE)
# The controls but tab and the two line ends, the lone surrogates and the characters that Unicode
# lets a reader ignore. A runner may skip over one of them inside a command, and the printing
# library takes out a whole escape sequence after `inert` has read the text.
HIDDEN: Final = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ud800-\udfff\ufe00-\ufe0f\ufeff\uffa0"
    r"\ufff0-\ufff8\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)


class Unavailable(YakiireError):
    """A capability that this build does not have. Raise it before anything is written."""

    exit_code: ClassVar[int] = USAGE_EXIT

    def __init__(self, capability: str) -> None:
        super().__init__(f"not available in this build: {capability}")


def inert(text: str) -> str:
    """`text` with nothing a CI runner reads as a command.

    GitHub Actions takes a line that starts with `::` (after white space) and `##[` anywhere in a
    line, Azure Pipelines `##vso[`. A visible mark breaks each one, and a hidden character shows
    as `?`. What is printed can hold a file name or a message that a pull request chose.
    """
    shown = _COMMAND_MARK.sub("# ", HIDDEN.sub("?", text))
    return "".join(
        "| " + line if line.lstrip().startswith("::") else line
        for line in shown.splitlines(keepends=True)
    )


def inert_json(document: str) -> str:
    """The JSON `document` with the same value, no `##` and no hidden character in it.

    Both stand only inside a string of a JSON document, where an escape is the same character.
    """
    escaped = HIDDEN.sub(lambda found: json.dumps(found[0])[1:-1], document)
    return escaped.replace("##", "#\\u0023")


def echo(text: str, *, err: bool = False, nl: bool = True) -> None:
    """Print text, made inert. Every text a command prints goes through here; the parser's own
    message about a wrong command line quotes that line and does not.
    """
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


def linked_below(root: Path, target: Path) -> bool:
    """True when `target` goes through a link of the checkout `root`. Give it normalized."""
    below = in_checkout(root, target)
    if below is None:
        return False
    steps = range(1, len(below.parts) + 1)
    # `os.path` answers False for a path it cannot search; the writer or reader then refuses
    return any(os.path.islink(root.joinpath(*below.parts[:step])) for step in steps)


def _fail(message: object, code: int) -> NoReturn:
    # a message can quote what a checked file holds
    echo(f"error: {redact_text(str(message))}", err=True)
    raise typer.Exit(code)


def guard[**P, R](command: Callable[P, R]) -> Callable[P, R]:
    """The command, with a `YakiireError` turned into a message and an exit code."""

    @functools.wraps(command)
    def guarded(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return command(*args, **kwargs)
        except YakiireError as error:
            _fail(error, error.exit_code)
        except (OverflowError, UnicodeError) as error:
            # a number or a text of the input that cannot be held or written
            _fail(f"the input cannot be processed: {error}", USAGE_EXIT)

    return guarded


def usage(message: str) -> NoReturn:
    """Refuse a command line that makes no sense: `error: <message>` and exit code 2."""
    _fail(message, USAGE_EXIT)


def load(root: Path) -> "MarketConfig":
    """The configuration of the marketplace at `root`, read from the working tree."""
    from yakiire.market.config_load import load_config

    return load_config(root)
