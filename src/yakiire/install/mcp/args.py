"""Arguments of `mcp call`: `--args`, `--args-file` and the repeatable `--arg K=V`, as one dict.

`parse_args` is pure apart from one file read. The two JSON sources are alternatives (naming both
is refused, PROPOSAL per CLI.md); each `--arg` pair then layers on top and wins over the JSON
object on a repeated key. The JSON is parsed strictly: a duplicate key at any depth, `NaN`,
`Infinity`, a number that overflows to infinity, a top level that is not an object, nesting deeper
than `MAX_DEPTH` and invalid JSON are all refused. Each source and the merged canonical JSON are
bounded by `ARGS_MAX_BYTES`, measured on UTF-8 bytes.

Every refusal is `E_GATEWAY_BAD_ARGS` (exit 2) whose details are `{"reason": <slug>}` only. A
message never carries a key, a value, a path or the parser's own text (which can quote the input).
"""

import json
import math
import os
import re
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, NoReturn

from yakiire.core.safeio import Reason, UnsafeFile, read_untrusted_bytes
from yakiire.install.errors import InstallError, install_error

__all__ = ["ARGS_MAX_BYTES", "MAX_DEPTH", "parse_args"]

ARGS_MAX_BYTES: Final = 1 << 20
MAX_DEPTH: Final = 64
ARG_KEY: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")

_CODE: Final = "E_GATEWAY_BAD_ARGS"
_MESSAGES: Final[Mapping[str, str]] = {
    "args_sources_conflict": "give --args or --args-file, not both",
    "args_too_large": "the arguments are larger than the 1 MiB limit",
    "args_not_text": "the arguments cannot be encoded as UTF-8 text",
    "invalid_json": "the arguments are not valid JSON",
    "duplicate_key": "the arguments repeat a key of a JSON object",
    "non_finite_number": "the arguments hold a number that is not finite",
    "not_object": "the arguments must be a JSON object",
    "too_deep": "the arguments are nested more than 64 levels deep",
    "args_file_missing": "the arguments file does not exist",
    "args_file_symlink": "the arguments file is a symbolic link, which is not followed",
    "args_file_not_regular": "the arguments file is not a regular file",
    "args_file_too_large": "the arguments file is larger than the 1 MiB limit",
    "args_file_unreadable": "the arguments file cannot be read",
    "args_file_changed": "the arguments file changed while it was being read",
    "args_file_not_text": "the arguments file is not valid UTF-8 text",
    "bad_arg_pair": "an --arg must look like KEY=VALUE",
    "bad_arg_key": (
        "an --arg key must start with a letter or underscore and hold at most 64 letters,"
        " digits, dots, underscores or hyphens"
    ),
    "duplicate_arg": "an --arg key is given more than once",
}
_FILE_REASONS: Final[Mapping[Reason, str]] = {
    "symlink": "args_file_symlink",
    "not_regular": "args_file_not_regular",
    "too_large": "args_file_too_large",
    "unreadable": "args_file_unreadable",
    "changed": "args_file_changed",
    "not_text": "args_file_not_text",
}


def _refusal(reason: str) -> InstallError:
    return install_error(_CODE, _MESSAGES[reason], {"reason": reason})


def _encoded(text: str) -> bytes:
    """The UTF-8 bytes of `text`; a lone surrogate (an undecodable argv byte) is a refusal."""
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        raise _refusal("args_not_text") from None


def _too_deep(text: str) -> bool:
    """True when brackets nest deeper than `MAX_DEPTH`. One pass over the characters, so a
    hostile input costs linear time and stops at the 65th opening bracket."""
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                return True
        elif char in "]}":
            depth = max(depth - 1, 0)
    return False


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _refusal("duplicate_key")
        result[key] = value
    return result


def _reject_constant(_name: str) -> NoReturn:
    raise _refusal("non_finite_number")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise _refusal("non_finite_number")
    return value


def _loads(text: str) -> object:
    """The JSON value of `text` under the strict rules; the parser's own message is dropped."""
    if _too_deep(text):
        raise _refusal("too_deep")
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except InstallError:
        raise
    except RecursionError:
        raise _refusal("too_deep") from None
    except ValueError:
        raise _refusal("invalid_json") from None


def _as_object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise _refusal("not_object")
    return value


def _from_json(args_json: str) -> dict[str, object]:
    if len(args_json) > ARGS_MAX_BYTES:  # a character is at least one byte: skip the encoding
        raise _refusal("args_too_large")
    if len(_encoded(args_json)) > ARGS_MAX_BYTES:
        raise _refusal("args_too_large")
    return _as_object(_loads(args_json))


def _from_file(path: Path) -> dict[str, object]:
    name = os.fspath(path)
    try:
        info = os.lstat(name)
    except (FileNotFoundError, NotADirectoryError):
        raise _refusal("args_file_missing") from None
    except (OSError, ValueError):
        raise _refusal("args_file_unreadable") from None
    if stat.S_ISLNK(info.st_mode):
        raise _refusal("args_file_symlink")
    if not stat.S_ISREG(info.st_mode):  # a FIFO or a device is never opened
        raise _refusal("args_file_not_regular")
    try:
        data = read_untrusted_bytes(
            name,
            max_bytes=ARGS_MAX_BYTES,
            expect_size=info.st_size,
            expect_ino=info.st_ino,
        )
    except UnsafeFile as exc:
        raise _refusal(_FILE_REASONS.get(exc.reason, "args_file_unreadable")) from None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise _refusal("args_file_not_text") from None
    return _as_object(_loads(text))


def _from_pairs(pairs: Sequence[str]) -> dict[str, str]:
    """`K=V` pairs, split at the first `=`. A value is always a string; a repeated key is refused
    (PROPOSAL: the spec is silent, and a silent last-one-wins hides a typo)."""
    result: dict[str, str] = {}
    for pair in pairs:
        key, separator, value = pair.partition("=")
        if not separator:
            raise _refusal("bad_arg_pair")
        if ARG_KEY.fullmatch(key) is None:
            raise _refusal("bad_arg_key")
        if key in result:
            raise _refusal("duplicate_arg")
        result[key] = value
    return result


def _canonical_size(args: Mapping[str, object]) -> int:
    text = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return len(_encoded(text))


def parse_args(
    args_json: str | None, args_file: Path | None, pairs: Sequence[str]
) -> dict[str, object]:
    """The arguments of a call as a new dict; the inputs are never changed.

    Both `args_json` and `args_file` given is `args_sources_conflict`. The pairs layer on top of
    the JSON object. The merged canonical JSON is measured again, so a number that grows when it
    is written back (`1e5` becomes `100000.0`) cannot slip a source past the limit.
    """
    if args_json is not None and args_file is not None:
        raise _refusal("args_sources_conflict")
    layered = _from_pairs(pairs)
    if args_json is not None:
        base = _from_json(args_json)
    elif args_file is not None:
        base = _from_file(args_file)
    else:
        base = {}
    merged: dict[str, object] = {**base, **layered}
    if _canonical_size(merged) > ARGS_MAX_BYTES:
        raise _refusal("args_too_large")
    return merged
