"""The check of the yakiire home folder (S12G-2) and the layout of the files inside it.

A scan that reads a baseline, or records a run, trusts what it finds under the yakiire home: the
database, the ledger mirror and the `config.yaml` that enables the outside scanner. So the folder
must be a real directory of this user that nobody else can enter. `home_problem` names the first
of seven problems, checked in this order and looking only at the FINAL path component (`lstat`; a
link in a parent folder is the user's own choice and is followed):

    home_relative       the path is not absolute (it would depend on the working folder)
    home_missing        the folder, or a folder above it, does not exist
    home_unreadable     the path cannot be examined (no right to search a parent, a link loop,
                        a name too long, a NUL byte)
    home_is_symlink     the final component is a link, whatever it points at
    home_not_directory  the final component is not a directory
    home_not_owned      the folder belongs to another user than the effective user
    home_mode_open      any permission bit for group or other is set (mode & 0o077)

`require_safe_home` raises `HomeUnsafe` for any problem and never repairs anything: a read must not
change a folder it does not trust. `ensure_safe_home` also refuses every problem except
`home_missing`; a missing folder is created (only the last component, never its parents) with mode
exactly 0700 whatever the umask is, and an existing folder is never chmod'ed. A folder that cannot
be created is `home_missing` when a folder above it is missing and `home_unreadable` otherwise.

The layout of the files in the home is defined once, here: `store_file_path` (the database, named
as `store.STORE_FILE` and `core.config.DB_FILENAME`) and `ledger_mirror_path` (the JSONL mirror of
the ledger, `security/ledger.jsonl`). A test pins both against `store.STORE_FILE` and the tests'
own `make_store`.

Known limit: this proves ownership and privacy of the chosen folder, not that it is the DEFAULT
home. A process of the same user can make its own 0700 folder and name it with `--home`; the clause
of S12G-2 that ignores `scanner.*` unless the home is the default (or `--trust-home` is given) is
not built. The message of `HomeUnsafe` is `<reason>: <path>`; `SecurityError` makes it printable
once, so the path is handed over as it is and never escaped here a second time.
Standard library plus the errors of this package and `core.config`.
"""

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Final

from yakiire.core.config import DB_FILENAME
from yakiire.supplychain.errors import SupplychainError

__all__ = [
    "HOME_REASONS",
    "LEDGER_MIRROR_PARTS",
    "HomeProblem",
    "HomeUnsafe",
    "ensure_safe_home",
    "home_problem",
    "ledger_mirror_path",
    "require_safe_home",
    "store_file_path",
]

_RELATIVE: Final = "home_relative"
_MISSING: Final = "home_missing"
_UNREADABLE: Final = "home_unreadable"
_IS_SYMLINK: Final = "home_is_symlink"
_NOT_DIRECTORY: Final = "home_not_directory"
_NOT_OWNED: Final = "home_not_owned"
_MODE_OPEN: Final = "home_mode_open"

HOME_REASONS: Final = (
    _RELATIVE,
    _MISSING,
    _UNREADABLE,
    _IS_SYMLINK,
    _NOT_DIRECTORY,
    _NOT_OWNED,
    _MODE_OPEN,
)
PRIVATE_DIR_MODE: Final = 0o700
GROUP_AND_OTHER_BITS: Final = 0o077
LEDGER_MIRROR_PARTS: Final = ("security", "ledger.jsonl")


class HomeUnsafe(SupplychainError):
    """The yakiire home folder cannot be trusted: `reason` is one of `HOME_REASONS`. Exit code 2.

    The reason differs from one instance to the next, so it is kept in the instance (the base
    class declares it as a class variable with one value for the whole class).
    """

    summary: ClassVar[str] = "the yakiire home folder cannot be used"

    def __init__(self, reason: str, home: Path | str) -> None:
        super().__init__(reason, os.fspath(home))
        vars(self)["reason"] = reason


@dataclass(frozen=True, slots=True)
class HomeProblem:
    """What is wrong with a home folder: one of `HOME_REASONS`."""

    reason: str


def home_problem(home: Path | str, *, euid: int | None = None) -> HomeProblem | None:
    """The first problem of `home`, or None. Reads only the metadata of the final component."""
    path = Path(home)
    if not path.is_absolute():
        return HomeProblem(_RELATIVE)
    try:
        info = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return HomeProblem(_MISSING)
    except (OSError, ValueError):
        return HomeProblem(_UNREADABLE)
    if stat.S_ISLNK(info.st_mode):
        return HomeProblem(_IS_SYMLINK)
    if not stat.S_ISDIR(info.st_mode):
        return HomeProblem(_NOT_DIRECTORY)
    if info.st_uid != (os.geteuid() if euid is None else euid):
        return HomeProblem(_NOT_OWNED)
    if info.st_mode & GROUP_AND_OTHER_BITS:
        return HomeProblem(_MODE_OPEN)
    return None


def require_safe_home(home: Path | str, *, euid: int | None = None) -> Path:
    """`home` as a path when it is safe; `HomeUnsafe` for any problem. Changes nothing."""
    path = Path(home)
    problem = home_problem(path, euid=euid)
    if problem is not None:
        raise HomeUnsafe(problem.reason, path)
    return path


def ensure_safe_home(home: Path | str, *, euid: int | None = None) -> Path:
    """`home` as a path when it is safe, creating it (mode 0700) only when it is missing."""
    path = Path(home)
    problem = home_problem(path, euid=euid)
    if problem is not None and problem.reason == _MISSING:
        _create_private(path)
        problem = home_problem(path, euid=euid)
    if problem is not None:
        raise HomeUnsafe(problem.reason, path)
    return path


def _create_private(path: Path) -> None:
    """Make the last component with mode 0700 (the umask can only narrow it, so chmod makes it
    exact). A folder that appeared in the meantime is left alone: the caller examines it."""
    try:
        os.mkdir(path, PRIVATE_DIR_MODE)
    except FileExistsError:
        return
    except (FileNotFoundError, NotADirectoryError):
        raise HomeUnsafe(_MISSING, path) from None
    except OSError:
        raise HomeUnsafe(_UNREADABLE, path) from None
    try:
        os.chmod(path, PRIVATE_DIR_MODE)
    except OSError:
        raise HomeUnsafe(_UNREADABLE, path) from None


def ledger_mirror_path(home: Path) -> Path:
    """Where the JSONL mirror of the ledger lives under `home`: `security/ledger.jsonl`."""
    return home.joinpath(*LEDGER_MIRROR_PARTS)


def store_file_path(home: Path) -> Path:
    """The security store, which is yakiire's one database: `yakiire.db` under `home`."""
    return home / DB_FILENAME
