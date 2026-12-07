"""Where a path written in a skill leads, and whether anything is there (S01 5.4).

`resolve` normalises a path by its text alone: `.` and `..` collapse, a leading
`${CLAUDE_SKILL_DIR}/` names the skill folder, and a path that is absolute or climbs out of the
folder is `outside`. Nothing is looked up for it: `locate` answers `outside` without asking the
file system anything, so a hostile `../../etc/passwd` is never probed.

A path that stays inside is looked up with `lstat` on its last component (a link counts as there,
even one that leads nowhere) and `realpath` on the folder that holds it. If that folder leads out of
the skill, through a link, the path is `outside` as well: a skill must not learn whether a file
exists outside its own folder. `locate_directory` asks whether the path is a folder, following links
the way a program that opens it would. A name the system cannot look up (too long, a NUL byte, a
loop of links, a path through a file) is `absent`, because nothing can be there.
"""

import os
import posixpath
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Final, Literal

SKILL_DIR_PREFIX: Final = "${CLAUDE_SKILL_DIR}/"
ROOT: Final = "."
_PARENT: Final = ".."
_PARENT_PREFIX: Final = "../"
_ABSOLUTE: Final = "/"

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
    skill folder `root`: `outside` for a path that leaves it, by its text or through a link."""
    if resolved.outside:
        return "outside"
    if resolved.rel == ROOT:
        return "present"
    try:
        real_root = os.path.realpath(root)
        holder = os.path.realpath(os.path.join(real_root, posixpath.dirname(resolved.rel)))
        if not _within(holder, real_root):
            return "outside"
        os.lstat(os.path.join(holder, posixpath.basename(resolved.rel)))
    except (OSError, ValueError):
        # nothing can be there: the name is too long, holds a NUL byte, loops or passes a file
        return "absent"
    return "present"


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
