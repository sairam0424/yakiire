"""Bounded, link-refusing file reads and a strict JSON object loader for the marketplace CI.

Two small tools shared by the CI units that read files a pull request can influence:

- `read_regular_file` reads one plain file. The path is judged with `lstat` first (a link, a
  folder, a pipe or any other non-regular entry is refused, and so is a file already larger than
  the cap), the file is then opened with `O_NOFOLLOW` (a link swapped in after the check is
  refused by the kernel), the opened handle is judged again with `fstat`, and the bytes are read
  in chunks that stop one byte past the cap, so a file that grows during the read is cut and
  refused too. Nothing is ever read beyond `max_bytes + 1` bytes.
- `load_strict_object` turns bytes into a read-only mapping. It refuses text that is not UTF-8, a
  duplicate key at any depth, `NaN`, `Infinity` and a number that overflows to infinity, a
  document nested too deeply, and any top level that is not an object.

Every refusal is an `UnsafeFile`, a `ValueError` whose text is fixed wording (plus the caller's
`what` label for a JSON problem). It never holds content of the file, a key, a value or the path,
so a message can be printed into a CI log. `UnsafeFile.reason` is a short fixed word for code that
needs to tell the cases apart.

This module is pure: standard library only, no process, no network, no environment.
"""

import errno
import json
import math
import os
import stat
from collections.abc import Mapping
from os import PathLike
from types import MappingProxyType
from typing import Final

__all__ = ["UnsafeFile", "load_strict_object", "read_regular_file"]

READ_CHUNK_BYTES: Final = 64 * 1024

REASON_MISSING: Final = "missing"
REASON_NOT_REGULAR: Final = "not-regular"
REASON_TOO_LARGE: Final = "too-large"
REASON_UNREADABLE: Final = "unreadable"
REASON_NOT_UTF8: Final = "not-utf8"
REASON_NOT_JSON: Final = "not-json"
REASON_DUPLICATE_KEY: Final = "duplicate-key"
REASON_NON_FINITE: Final = "non-finite"
REASON_NOT_OBJECT: Final = "not-object"
REASON_TOO_DEEP: Final = "too-deep"

_FILE_PROBLEMS: Final = MappingProxyType(
    {
        REASON_MISSING: "file does not exist",
        REASON_NOT_REGULAR: "file is not a regular file",
        REASON_UNREADABLE: "file cannot be read",
    }
)
_JSON_PROBLEMS: Final = MappingProxyType(
    {
        REASON_NOT_UTF8: "is not valid UTF-8 text",
        REASON_NOT_JSON: "is not valid JSON",
        REASON_DUPLICATE_KEY: "has a duplicate key",
        REASON_NON_FINITE: "has a number that is not finite",
        REASON_NOT_OBJECT: "is not a JSON object",
        REASON_TOO_DEEP: "is nested too deeply",
    }
)

# `O_NONBLOCK` keeps an open of a pipe that slipped in after the check from waiting for a writer.
_READ_FLAGS: Final = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


class UnsafeFile(ValueError):
    """A file or a JSON text was refused. The text never holds content, a key or a path."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def _too_large(max_bytes: int) -> UnsafeFile:
    return UnsafeFile(REASON_TOO_LARGE, f"file is larger than {max_bytes} bytes")


def _require_plain(info: os.stat_result, max_bytes: int) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise UnsafeFile(REASON_NOT_REGULAR, _FILE_PROBLEMS[REASON_NOT_REGULAR])
    if info.st_size > max_bytes:
        raise _too_large(max_bytes)


def _read_capped(fd: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(READ_CHUNK_BYTES, max_bytes + 1 - total))
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > max_bytes:
            raise _too_large(max_bytes)
        chunks.append(chunk)


def _open_plain(path: str | PathLike[str]) -> int:
    try:
        return os.open(path, _READ_FLAGS)
    except OSError as exc:
        # `O_NOFOLLOW` reports a link that appeared after the check as ELOOP.
        if exc.errno == errno.ELOOP:
            raise UnsafeFile(REASON_NOT_REGULAR, _FILE_PROBLEMS[REASON_NOT_REGULAR]) from None
        raise UnsafeFile(REASON_UNREADABLE, _FILE_PROBLEMS[REASON_UNREADABLE]) from None


def read_regular_file(path: str | PathLike[str], *, max_bytes: int) -> bytes:
    """The bytes of a regular file of at most `max_bytes`; anything else is an `UnsafeFile`.

    The last component of the path is never followed: a link is refused, even one that points at
    a regular file. A negative `max_bytes` is a programming error and a plain `ValueError`.
    """
    if max_bytes < 0:
        raise ValueError("max_bytes must not be negative")
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        raise UnsafeFile(REASON_MISSING, _FILE_PROBLEMS[REASON_MISSING]) from None
    except OSError:
        raise UnsafeFile(REASON_UNREADABLE, _FILE_PROBLEMS[REASON_UNREADABLE]) from None
    _require_plain(before, max_bytes)
    fd = _open_plain(path)
    try:
        _require_plain(os.fstat(fd), max_bytes)
        return _read_capped(fd, max_bytes)
    except OSError:
        raise UnsafeFile(REASON_UNREADABLE, _FILE_PROBLEMS[REASON_UNREADABLE]) from None
    finally:
        os.close(fd)


class _Refusal(Exception):
    """Raised inside the JSON hooks; turned into an `UnsafeFile` at the edge."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _Refusal(REASON_DUPLICATE_KEY)
        result[key] = value
    return result


def _no_constant(_name: str) -> object:
    raise _Refusal(REASON_NON_FINITE)


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise _Refusal(REASON_NON_FINITE)
    return value


def _problem(what: str, reason: str) -> UnsafeFile:
    return UnsafeFile(reason, f"{what} {_JSON_PROBLEMS[reason]}")


def _decode(raw: bytes | str, what: str) -> str:
    if isinstance(raw, str):
        return raw
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _problem(what, REASON_NOT_UTF8) from None


def load_strict_object(raw: bytes | str, *, what: str) -> Mapping[str, object]:
    """The JSON object in `raw` as a read-only mapping, or an `UnsafeFile` naming `what` only.

    `what` is a short label chosen by the caller (for example "event payload"); the error text is
    that label plus fixed wording, never a byte of `raw`. Only the top level is made read-only.
    """
    text = _decode(raw, what)
    try:
        value = json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_constant=_no_constant,
            parse_float=_finite_float,
        )
    except _Refusal as refusal:
        raise _problem(what, refusal.reason) from None
    except RecursionError:
        raise _problem(what, REASON_TOO_DEEP) from None
    except ValueError:
        # `JSONDecodeError`, and the limit Python puts on the digits of an integer.
        raise _problem(what, REASON_NOT_JSON) from None
    if not isinstance(value, dict):
        raise _problem(what, REASON_NOT_OBJECT)
    return MappingProxyType(value)
