"""Where a path written in a skill leads, and whether anything is there (S01 5.4).

`resolve` normalises a path by its text alone: `.` and `..` collapse, a leading
`${CLAUDE_SKILL_DIR}/` names the skill folder, and a path that is absolute or climbs out of the
folder is `outside`. Nothing is looked up for it: `locate` answers `outside` without asking the
file system anything, so a hostile `../../etc/passwd` is never probed.

A path that stays inside is followed name by name from the skill folder, the way `realpath` follows
it: a link on the way is resolved, and the last name is asked of the system with `lstat` (a link
counts as there, even one that leads nowhere). If the folder that holds the last name leads out of
the skill, through a link, the path is `outside` as well: a skill must not learn whether a file
exists outside its own folder. A name the system cannot look up (too long, a NUL byte, a loop of
links, a path through a file) is `absent`, because nothing can be there.

Every name must also be an entry of its folder spelled exactly as written. A file system that folds
case (the macOS default) finds `scripts/CHECK_URL.py` for `scripts/check_url.py`, and one that does
not (Linux) says it is not there: the same skill would pass on a laptop and fail in CI. So a name
that is not listed as written is not there, and the names after it are left as written, as a file
system that tells case apart would leave them (a wrong-case name before a link that leaves the
folder is `absent`, not `outside`). The same holds for the target of a link on the way, where it
lies inside the skill folder. Names are compared as they are, with no Unicode normalisation. A
folder that may be searched but not listed cannot be asked, and `lstat` stands.

`locate_directory` asks whether the path is a folder, following links the way a program that opens
it would; it does not compare spellings.
"""

import os
import posixpath
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Final, Literal

SKILL_DIR_PREFIX: Final = "${CLAUDE_SKILL_DIR}/"
ROOT: Final = "."
_PARENT: Final = ".."
_PARENT_PREFIX: Final = "../"
_ABSOLUTE: Final = "/"
_SEPARATOR: Final = "/"

type Presence = Literal["present", "absent", "outside"]


@dataclass(frozen=True, slots=True)
class Resolved:
    """A path as the text of the skill names it: `rel` is relative to the skill folder, with
    forward slashes and no `.` or `..` left in it (`.` is the folder itself); `outside` says the
    text leads out of the folder, or is absolute."""

    rel: str
    outside: bool


def resolve(path: str, base: str = "") -> Resolved:
    """Normalise `path` by its text, as written in a file of the folder `base` (relative to the
    skill folder; the skill folder itself by default). A path that starts with
    `${CLAUDE_SKILL_DIR}/` is taken from the skill folder whatever `base` is."""
    if path.startswith(SKILL_DIR_PREFIX):
        path, base = path.removeprefix(SKILL_DIR_PREFIX), ""
    if path.startswith(_ABSOLUTE):
        return Resolved(posixpath.normpath(path), outside=True)
    rel = posixpath.normpath(posixpath.join(base, path))
    return Resolved(rel, outside=rel == _PARENT or rel.startswith(_PARENT_PREFIX))


def locate(root: Path, resolved: Resolved) -> Presence:
    """Whether something (a file, a folder or a link, even a dangling one) is at `resolved` in the
    skill folder `root`, every name spelled as the folder that holds it lists it: `outside` for a
    path that leaves the folder, by its text or through a link."""
    if resolved.outside:
        return "outside"
    if resolved.rel == ROOT:
        return "present"
    *folders, name = resolved.rel.split(_SEPARATOR)
    try:
        real_root = os.path.realpath(root)
        holder, found = _holder(real_root, folders)
        if not _within(holder, real_root):
            return "outside"
        return "present" if found and _is_entry(holder, name) else "absent"
    except (OSError, ValueError):
        # nothing can be there: the name is too long, holds a NUL byte, loops or passes a file
        return "absent"


def _holder(real_root: str, folders: Sequence[str]) -> tuple[str, bool]:
    """The folder that holds the last name of a path, and whether every name before it is there.

    The names are followed one at a time from `real_root`, resolving a link the way `realpath` does.
    At a name that is not an entry as written, or at a link whose target is not spelled as the disk
    has it, the walk stops with `False`: for a file system that tells case apart nothing is there
    below the folder reached, and whether that folder is inside the skill decides `outside`."""
    current = real_root
    for folder in folders:
        followed = os.path.join(current, folder)
        if not _is_entry(current, folder):
            return current, False
        current = os.path.realpath(followed)
        if current != followed and not _is_spelled(real_root, current):
            return current, False
    return current, True


def _is_spelled(real_root: str, path: str) -> bool:
    """Whether every name of `path` below `real_root` is an entry as written; a path that is not
    below it has nothing to be compared with."""
    if not _within(path, real_root):
        return True
    folder = real_root
    for name in PurePath(path).relative_to(real_root).parts:
        if not _is_entry(folder, name):
            return False
        folder = os.path.join(folder, name)
    return True


def _is_entry(directory: str, name: str) -> bool:
    """Whether `name` is there in `directory` (`lstat`: a link counts, even one that leads nowhere)
    and is listed in it exactly as written."""
    try:
        os.lstat(os.path.join(directory, name))
    except OSError:
        return False
    return _is_listed(directory, name)


def _is_listed(directory: str, name: str) -> bool:
    try:
        with os.scandir(directory) as entries:
            return any(entry.name == name for entry in entries)
    except PermissionError:
        # a folder that may be searched but not listed: `lstat` has said all that can be said
        return True


def locate_directory(root: Path, resolved: Resolved) -> Presence:
    """Whether `resolved` is a folder of the skill folder `root`, after following links:
    `outside` for a path that leaves it, by its text or through a link."""
    if resolved.outside:
        return "outside"
    if resolved.rel == ROOT:
        return "present"
    try:
        real_root = os.path.realpath(root)
        real = os.path.realpath(os.path.join(real_root, resolved.rel))
        if not _within(real, real_root):
            return "outside"
        return "present" if os.path.isdir(real) else "absent"
    except (OSError, ValueError):
        return "absent"


def _within(path: str, boundary: str) -> bool:
    return PurePath(path).is_relative_to(boundary)
