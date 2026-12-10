"""The path a report shows: never `/Users/<name>` when a shorter, private spelling exists.

A report gets attached to pull requests and pasted into chats, and an absolute path carries the
user name. The rule, in order: relative to the working folder when the path is under it, else
`~/...` when it is under the home folder, else the absolute path with forward slashes.

The work is purely lexical: nothing is read from the disk and no symlink is resolved, so the
report shows the name the user typed (and a name that does not exist can still be shown). `..`
segments are collapsed before the decision, so a path cannot dress up as being inside the working
folder. Names are compared as written (case-sensitively). Text output still wraps the result in
`core.terminal.printable`. Standard library only.
"""

import os
from pathlib import Path, PurePath

HOME_MARK = "~"
SAME_FOLDER = "."


def display_path(path: Path | str, *, cwd: Path, home: Path | None) -> str:
    """`path` as a report should show it (see the module docstring).

    `cwd` and `home` must be absolute; a relative `path` is taken from `cwd`.
    """
    base = _absolute(cwd, "cwd")
    home_base = None if home is None else _absolute(home, "home")
    target = PurePath(os.path.normpath(base / path))
    inside_cwd = _inside(target, base)
    if inside_cwd is not None:
        return inside_cwd
    inside_home = None if home_base is None else _inside(target, home_base)
    if inside_home is not None:
        return HOME_MARK if inside_home == SAME_FOLDER else f"{HOME_MARK}/{inside_home}"
    return target.as_posix()


def _absolute(folder: Path, label: str) -> PurePath:
    if not folder.is_absolute():
        raise ValueError(f"{label} must be an absolute path, got {str(folder)!r}")
    return PurePath(os.path.normpath(folder))


def _inside(target: PurePath, folder: PurePath) -> str | None:
    """`target` relative to `folder` with forward slashes (`.` for the folder itself), or None
    when `target` is not below it. Whole path segments are compared, not string prefixes."""
    if not target.is_relative_to(folder):
        return None
    return target.relative_to(folder).as_posix()
