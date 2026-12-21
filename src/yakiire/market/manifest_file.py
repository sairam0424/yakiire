"""The strict reader of one `plugin.json` for the marketplace CI (S02 MK-004).

`read_plugin_manifest(plugin_dir, max_bytes=...)` reads `<plugin_dir>/.claude-plugin/plugin.json`
through `safe_io`, so that a file a pull request can influence is never followed through a link and
never read past a cap:

- the `.claude-plugin` folder is judged with `lstat` first, because `lstat` on the file does not
  resolve a link in the middle of its path: a link in place of the folder would make the CI read
  the manifest of some other tree, so it is refused;
- the file is read with `safe_io.read_regular_file` (a link, a folder, a pipe or a file over the cap
  is refused) and decoded with `safe_io.load_strict_object` (UTF-8 only, no duplicate key at any
  depth, no `NaN`, `Infinity` or number that overflows, an object at the top level).

The result is a `ManifestRead` holding the read-only top-level mapping or one error text, never
both. The error text is fixed wording: it never holds a byte of the file, a key, a value or a path,
so a finding built from it can be printed into a CI log.

This module is pure: standard library only, no process, no network, no environment.
"""

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.market.safe_io import (
    REASON_MISSING,
    REASON_NOT_REGULAR,
    REASON_TOO_LARGE,
    REASON_UNREADABLE,
    UnsafeFile,
    load_strict_object,
    read_regular_file,
)

__all__ = ["MANIFEST_DIR", "MANIFEST_FILE", "ManifestRead", "read_plugin_manifest"]

MANIFEST_DIR: Final = ".claude-plugin"
MANIFEST_FILE: Final = "plugin.json"

_WHAT: Final = MANIFEST_FILE
_FILE_REASONS: Final = frozenset(
    {REASON_MISSING, REASON_NOT_REGULAR, REASON_TOO_LARGE, REASON_UNREADABLE}
)
_NOT_A_FOLDER: Final = f"{MANIFEST_DIR} is not a real folder"
_MISSING_TEXT: Final = f"{_WHAT}: file does not exist"
_UNREADABLE_TEXT: Final = f"{_WHAT}: file cannot be read"


@dataclass(frozen=True, slots=True)
class ManifestRead:
    """The outcome of reading a `plugin.json`: its top-level object, or the reason it is refused."""

    data: Mapping[str, object] | None
    error: str | None

    def __post_init__(self) -> None:
        if (self.data is None) == (self.error is None):
            raise ValueError("ManifestRead has exactly one of data and error")


def _folder_problem(folder: Path) -> str | None:
    """Why `.claude-plugin` cannot be read through, as a finished message; None when it can."""
    try:
        mode = os.lstat(folder).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return _MISSING_TEXT
    except OSError:
        return _UNREADABLE_TEXT
    return None if stat.S_ISDIR(mode) else _NOT_A_FOLDER


def _error_text(refusal: UnsafeFile) -> str:
    if refusal.reason in _FILE_REASONS:
        return f"{_WHAT}: {refusal}"
    return str(refusal)


def read_plugin_manifest(plugin_dir: Path, *, max_bytes: int) -> ManifestRead:
    """The top-level object of `plugin_dir/.claude-plugin/plugin.json`, or the reason it is refused.

    Never raises for the content of the plugin; a negative `max_bytes` is a programming error and
    a plain `ValueError`.
    """
    folder = plugin_dir / MANIFEST_DIR
    problem = _folder_problem(folder)
    if problem is not None:
        return ManifestRead(None, problem)
    try:
        raw = read_regular_file(folder / MANIFEST_FILE, max_bytes=max_bytes)
        data = load_strict_object(raw, what=_WHAT)
    except UnsafeFile as refusal:
        return ManifestRead(None, _error_text(refusal))
    return ManifestRead(data, None)
