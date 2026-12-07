"""The skill tree: one lstat walk of a skill folder, and the capped reader of its text (S01 7).

`build_tree` lists a skill folder once. The result is shared by every rule that needs the folder's
shape (layout, references, scripts), so the rules never walk it again and never disagree about what
is in it. The walk is iterative, never follows a link and skips a folder named exactly `.git` at any
depth (a `.GIT` folder is walked: the match is exact). It records regular files with their size,
folders, links, and everything else (pipes, sockets, devices) as special files, which are never
opened. Names are kept as the file system gave them; whoever prints one passes it through
`core.terminal.printable`.

A link is judged by where it ends, and the judgement itself stays inside the folder. When the
written target (joined to the folder that holds the link, with `..` collapsed) already lies outside
the folder, the link is an `escapes_root` and the file system is not asked about the target at all.
Only a target that looks inside is resolved: `loop` when the system gives up on a cycle, `dangling`
when nothing is there, `escapes_root` again when the real path turns out to leave the folder (a
chain through another link), else `inside`. That one question can touch a path outside the folder
when a chain of links leads there, and it is a stat, never a read.

The tree holds at most `TREE_ENTRY_CAP` entries (the folder-hash limit, 10,000, files and folders
and links all count). Past that it stops, keeps the first entries in walk order (a folder's entries
in name order, then its first sub-folder) and says `truncated`: the rules that need the whole
folder are skipped and the coverage is partial. A folder is never listed beyond what the cap still
allows plus one entry (a skipped `.git` folder is not counted in that pull, so it can never hide
that the folder is too big), so one with millions of entries costs no more than the cap; in such a
folder which entries are kept is whatever the file system listed first. Final lists are sorted by
the bytes of the path, the order the folder hash uses.

`read_text` is how a rule reads an optional file: through `core.safeio` (no link followed at the
last component, the size checked on the open descriptor before a byte is read), strict UTF-8, no
NUL, and within a size cap. It returns None for what is not text, is too large, or is not a plain
file, and raises SkillIOError when the operating system refuses. Reading is also bounded by a shared
`ReadBudget`: at most `READ_BUDGET_FILES` files and `READ_BUDGET_BYTES` bytes per skill, spent by
stage 3 and the script and reference rules together. The budget is the one mutable object here, on
purpose: it is a counter that several readers spend from, and it records whether anything was
refused, which is what makes the coverage partial. Standard library plus `core.safeio`.
"""

import errno
import os
import stat
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path, PurePath, PurePosixPath
from typing import Final, Literal

from yakiire.core.folderhash import MAX_FILES
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.core.skillfmt.constants import MAX_SKILL_MD_BYTES
from yakiire.core.skillfmt.errors import SkillIOError

type LinkStatus = Literal["inside", "escapes_root", "dangling", "loop"]

TREE_ENTRY_CAP: Final = MAX_FILES
READ_BUDGET_BYTES: Final = 16 * 1024 * 1024  # ours: read at most this much per skill ...
READ_BUDGET_FILES: Final = 500  # ... and at most this many files
SKIPPED_FOLDER: Final = ".git"

_CHANGED: Final = "the file changed while it was being read"
_UNREADABLE_FALLBACK: Final = "the file cannot be read"


@dataclass(frozen=True, slots=True)
class TreeFile:
    """A regular file: its path below the skill folder (forward slashes) and its size."""

    rel: str
    size: int


@dataclass(frozen=True, slots=True)
class TreeLink:
    """A symbolic link: its path, the text that was written in it, and where it ends."""

    rel: str
    target: str
    status: LinkStatus


@dataclass(frozen=True, slots=True, eq=False)
class SkillTree:
    """What a skill folder holds, listed once. Every path is relative to the folder."""

    files: tuple[TreeFile, ...]
    dirs: tuple[str, ...]
    symlinks: tuple[TreeLink, ...]
    special: tuple[str, ...]
    truncated: bool
    _file_rels: frozenset[str] = field(init=False, repr=False)
    _dir_rels: frozenset[str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_file_rels", frozenset(file.rel for file in self.files))
        object.__setattr__(self, "_dir_rels", frozenset(self.dirs))

    def has_file(self, rel: str) -> bool:
        """Whether `rel` is a regular file of the folder (a link is not)."""
        return rel in self._file_rels

    def has_dir(self, rel: str) -> bool:
        """Whether `rel` is a folder of the folder (a link to one is not)."""
        return rel in self._dir_rels


@dataclass(frozen=True, slots=True)
class LinkResolution:
    """Where a link ends. `real` is the real path, and only an `inside` link has one."""

    status: LinkStatus
    real: str | None = None


class ReadBudget:
    """What one skill's optional files may cost to read, shared by everyone who reads them.

    `exhausted` becomes true when a read was refused for lack of budget, not when the budget is
    merely used up: a skill that fits exactly is still fully covered.
    """

    __slots__ = ("_bytes_left", "_exhausted", "_files_left")

    def __init__(
        self, *, max_bytes: int = READ_BUDGET_BYTES, max_files: int = READ_BUDGET_FILES
    ) -> None:
        if max_bytes < 0 or max_files < 0:
            raise ValueError(
                f"a read budget must not be negative, got {max_bytes} bytes and {max_files} files"
            )
        self._bytes_left = max_bytes
        self._files_left = max_files
        self._exhausted = False

    @property
    def bytes_left(self) -> int:
        return self._bytes_left

    @property
    def files_left(self) -> int:
        return self._files_left

    @property
    def exhausted(self) -> bool:
        return self._exhausted

    def charge(self, size: int) -> None:
        """Spend one file of `size` bytes that was read."""
        self._files_left = max(0, self._files_left - 1)
        self._bytes_left = max(0, self._bytes_left - size)

    def refuse(self) -> None:
        """Note that a read was not done because the budget would have been exceeded."""
        self._exhausted = True


# --- links -------------------------------------------------------------------------------------


def resolve_link(link: str, target: str, boundary: str) -> LinkResolution:
    """Where the link at `link` (the real path of the folder holding it, then its name), written
    as `target`, ends with respect to the folder `boundary` (a real path).

    A target that is outside the boundary as written is judged without any file system call.
    """
    written = os.path.normpath(os.path.join(os.path.dirname(link), target))
    if not _within(written, boundary):
        return LinkResolution("escapes_root")
    try:
        os.stat(link)
    except OSError as error:
        return LinkResolution("loop" if error.errno == errno.ELOOP else "dangling")
    real = os.path.realpath(link)
    if not _within(real, boundary):
        return LinkResolution("escapes_root")
    return LinkResolution("inside", real)


def _within(path: str, boundary: str) -> bool:
    return PurePath(path).is_relative_to(boundary)


def io_failure(path: Path | str, error: OSError) -> SkillIOError:
    """The read error for an operating system failure on `path`."""
    return SkillIOError(path, error.strerror or type(error).__name__)


# --- the walk ----------------------------------------------------------------------------------


class _Found:
    """What the walk has collected so far, and how many entries it may still take."""

    def __init__(self, cap: int) -> None:
        self.cap = cap
        self.count = 0
        self.truncated = False
        self.files: list[TreeFile] = []
        self.dirs: list[str] = []
        self.links: list[TreeLink] = []
        self.special: list[str] = []

    def take(self) -> bool:
        """Count one more entry; False (and truncated) when the cap is already reached."""
        if self.count >= self.cap:
            self.truncated = True
            return False
        self.count += 1
        return True

    def to_tree(self) -> SkillTree:
        return SkillTree(
            files=tuple(sorted(self.files, key=_path_bytes)),
            dirs=tuple(sorted(self.dirs, key=os.fsencode)),
            symlinks=tuple(sorted(self.links, key=_path_bytes)),
            special=tuple(sorted(self.special, key=os.fsencode)),
            truncated=self.truncated,
        )


def _path_bytes(item: TreeFile | TreeLink) -> bytes:
    return os.fsencode(item.rel)


def build_tree(root: Path, *, entry_cap: int = TREE_ENTRY_CAP) -> SkillTree:
    """List the skill folder `root` once, without following any link.

    Raises SkillIOError when a folder cannot be listed or an entry cannot be looked at.
    """
    real_root = os.path.realpath(root)
    found = _Found(entry_cap)
    pending = [("", real_root)]
    while pending and not found.truncated:
        prefix, directory = pending.pop()
        pending.extend(reversed(_visit(found, prefix, directory, real_root)))
    return found.to_tree()


def _visit(found: _Found, prefix: str, directory: str, real_root: str) -> list[tuple[str, str]]:
    """Record the entries of one folder in name order; return its sub-folders to walk next."""
    subfolders: list[tuple[str, str]] = []
    for entry in _entries(directory, found.cap - found.count):
        info = _lstat(entry)
        mode = info.st_mode
        if not found.take():
            break
        rel = f"{prefix}{entry.name}"
        if stat.S_ISDIR(mode):
            found.dirs.append(rel)
            subfolders.append((f"{rel}/", entry.path))
        elif stat.S_ISREG(mode):
            found.files.append(TreeFile(rel, info.st_size))
        elif stat.S_ISLNK(mode):
            found.links.append(_link(entry, rel, real_root))
        else:
            found.special.append(rel)
    return subfolders


def _entries(directory: str, room: int) -> list[os.DirEntry[str]]:
    """The entries of a folder in name order, at most `room` and one more: that one more says the
    folder is too big, and a folder with millions of entries is never listed in full.

    A `.git` folder is left out before the pull is counted, so it never uses up the slot of the
    entry that says the folder is too big.
    """
    try:
        with os.scandir(directory) as scanner:
            walked = (entry for entry in scanner if not _is_skipped(entry))
            return sorted(islice(walked, room + 1), key=lambda entry: entry.name)
    except OSError as error:
        raise io_failure(directory, error) from error


def _is_skipped(entry: os.DirEntry[str]) -> bool:
    """Whether the entry is a folder named exactly `.git` (a file or a link of that name is not)."""
    return entry.name == SKIPPED_FOLDER and entry.is_dir(follow_symlinks=False)


def _lstat(entry: os.DirEntry[str]) -> os.stat_result:
    try:
        return entry.stat(follow_symlinks=False)
    except OSError as error:
        raise io_failure(entry.path, error) from error


def _link(entry: os.DirEntry[str], rel: str, real_root: str) -> TreeLink:
    try:
        target = os.readlink(entry.path)
    except OSError as error:
        raise io_failure(entry.path, error) from error
    return TreeLink(rel, target, resolve_link(entry.path, target, real_root).status)


# --- reading -----------------------------------------------------------------------------------


def read_text(
    tree_root: Path,
    rel: str,
    cap: int = MAX_SKILL_MD_BYTES,
    *,
    budget: ReadBudget | None = None,
) -> str | None:
    """The text of the file `rel` below `tree_root`, or None when it is not readable as text.

    None means: a link, a folder, a pipe, longer than `cap` bytes (or than the budget has left),
    not valid UTF-8, or holding a NUL byte. The file is never read through a folder link that
    leaves `tree_root`. Raises ValueError when `rel` is not a path below the folder, and
    SkillIOError when the operating system refuses the read or the file changes under it.
    """
    parts = _relative_parts(rel)
    real_root = os.path.realpath(tree_root)
    path = os.path.join(real_root, *parts)
    if not _within(os.path.realpath(os.path.dirname(path)), real_root):
        return None
    if budget is not None and budget.files_left <= 0:
        budget.refuse()
        return None
    limit = cap if budget is None else min(cap, budget.bytes_left)
    try:
        data = read_untrusted_bytes(path, max_bytes=limit)
    except UnsafeFile as error:
        _skip_or_fail(error, path, budget if limit < cap else None)
        return None
    if budget is not None:
        budget.charge(len(data))
    return _decode(data)


def _relative_parts(rel: str) -> tuple[str, ...]:
    pure = PurePosixPath(rel)
    if not pure.parts or pure.is_absolute() or ".." in pure.parts or "\x00" in rel:
        raise ValueError(f"not a path inside the tree: {rel!r}")
    return pure.parts


def _skip_or_fail(error: UnsafeFile, path: str, limiting: ReadBudget | None) -> None:
    """Return for a file that is not for reading (the budget is told when it was what said no)
    and raise SkillIOError for a read that failed."""
    if error.reason == "too_large":
        if limiting is not None:
            limiting.refuse()
        return
    if error.reason in ("not_regular", "symlink"):
        return
    cause = error.__cause__
    detail = cause.strerror if isinstance(cause, OSError) else None
    reason = _CHANGED if error.reason == "changed" else (detail or _UNREADABLE_FALLBACK)
    raise SkillIOError(path, reason) from error


def _decode(data: bytes) -> str | None:
    if b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None
