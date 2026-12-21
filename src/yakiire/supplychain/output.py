"""The `--output` writer of a scan and the scrubber of text that comes from an outside scanner.

`write_output` writes the lines a scan would have printed to a file, exactly as `lint check
--output` writes its report (`core.lint.commands.write_report`): through
`core.safeio.write_private_file`, so the file is created beside its final name, fsynced, set to
mode 0600 whatever the umask is, and only then renamed over the destination. A destination that is
a symbolic link (also a dangling one) or is not a regular file (a folder, a pipe) is refused and
never opened. There is NO rule of its own about the parent folder (a group-writable or
world-writable parent is accepted, as lint accepts it) and NO filter on the text: a report that
quotes a hostile file name must still be writable, and the file is data, not a terminal.

`check_output_destination` applies only the two refusals of safeio, with the same `lstat`, so that a
bad destination fails BEFORE the scan has run. A folder that does not exist, or any other state
that only the write can name, is left to `write_output`.

Four reasons, each an exit-2 `OutputRefused`:

    output_symlink       the destination is a symbolic link, whatever it points at
    output_not_regular   the destination exists and is not a regular file
    output_unwritable    the system refused (no such folder, no permission, disk full)
    output_invalid       the path holds a NUL byte, or the text cannot be encoded as UTF-8

A message is `<reason>: <path>` or, for the system's own refusal, `cannot write <path>: <why the
system gave>`. The report text is never in a message. `SecurityError` makes the message printable
once, so the path is handed over as it is and never escaped here a second time.

`scrub_external` makes a string that came from an outside program safe for a report and a terminal:
secrets redacted, then control and format characters shown as visible escapes. It is total on
`str`. The work is bounded because `redact_text` looks only at a window of `max_chars` plus a margin
and cuts the result to `max_chars` AFTER redacting, so a secret that straddles the cut is redacted
whole and no fragment of it survives; a string over the size limit of the redactor comes back as its
oversize marker. The output can be longer than `max_chars`, because each shown escape takes more
characters than the character it stands for.
Standard library plus `core.safeio`, `core.redact`, `core.terminal` and the errors of this package.
"""

import os
import stat
from pathlib import Path
from typing import ClassVar, Final

from yakiire.core.redact import redact_text
from yakiire.core.safeio import UnsafeFile, write_private_file
from yakiire.core.terminal import printable
from yakiire.supplychain.errors import SupplychainError

__all__ = [
    "DEFAULT_SCRUB_CHARS",
    "OUTPUT_REASONS",
    "OutputRefused",
    "check_output_destination",
    "scrub_external",
    "write_output",
]

DEFAULT_SCRUB_CHARS: Final = 2000

_SYMLINK: Final = "output_symlink"
_NOT_REGULAR: Final = "output_not_regular"
_UNWRITABLE: Final = "output_unwritable"
_INVALID: Final = "output_invalid"
OUTPUT_REASONS: Final = (_SYMLINK, _NOT_REGULAR, _UNWRITABLE, _INVALID)

_SAFEIO_REASONS: Final = {"symlink": _SYMLINK, "not_regular": _NOT_REGULAR}


class OutputRefused(SupplychainError):
    """The report file cannot be written: `reason` is one of `OUTPUT_REASONS`. Exit code 2.

    The reason differs from one instance to the next, so it is kept in the instance (the base
    class declares it as a class variable with one value for the whole class).
    """

    summary: ClassVar[str] = "the output file cannot be written"

    def __init__(self, reason: str, path: Path | str, problem: str = "") -> None:
        if reason not in OUTPUT_REASONS:
            raise ValueError(f"unknown output reason: {reason!r}")
        shown = os.fspath(path)
        if reason == _UNWRITABLE:
            super().__init__(f"cannot write {shown}", problem)
        else:
            super().__init__(reason, f"{shown} ({problem})" if problem else shown)
        vars(self)["reason"] = reason


def check_output_destination(path: Path | str) -> Path:
    """`path` as a `Path`, if the two refusals of safeio do not apply to it; else `OutputRefused`.

    Only the final component is looked at (`lstat`, so a link is seen, not followed). A path that
    cannot be examined for any other reason, such as a missing folder above it, is not refused
    here: `write_output` names that cause when it writes.
    """
    target = Path(path)
    try:
        info = os.lstat(os.fspath(target))
    except OSError:
        return target  # nothing there yet, or a cause only the write can name
    except ValueError as error:
        raise OutputRefused(_INVALID, target) from error
    if stat.S_ISLNK(info.st_mode):
        raise OutputRefused(_SYMLINK, target)
    if not stat.S_ISREG(info.st_mode):
        raise OutputRefused(_NOT_REGULAR, target)
    return target


def write_output(path: Path | str, text: str) -> Path:
    """Write `text` to `path` as UTF-8, atomically and readable by its owner only; return `path`.

    The text is written as it is. Any failure is an `OutputRefused`; the old file is then as it
    was and no temporary file is left behind.
    """
    target = Path(path)
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError as error:
        raise OutputRefused(_INVALID, target, "the text cannot be encoded as UTF-8") from error
    try:
        write_private_file(target, data)
    except UnsafeFile as error:
        raise OutputRefused(_SAFEIO_REASONS.get(error.reason, _UNWRITABLE), target) from error
    except OSError as error:
        why = error.strerror or type(error).__name__
        raise OutputRefused(_UNWRITABLE, target, why) from error
    except ValueError as error:
        raise OutputRefused(_INVALID, target) from error
    return target


def scrub_external(text: str, *, max_chars: int = DEFAULT_SCRUB_CHARS) -> str:
    """`text` with secrets redacted and every character that could drive a terminal made visible.

    At most `max_chars` characters of `text` are kept, cut after the redaction (see the module
    docstring). A negative `max_chars` is a `ValueError`.
    """
    if max_chars < 0:
        raise ValueError(f"max_chars must not be negative, got {max_chars}")
    return printable(redact_text(text, max_chars))
