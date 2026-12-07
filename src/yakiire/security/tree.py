"""The scanner's own, tolerant listing of a skill folder (S12 5.1 and 5.2 step 1).

`core.folderhash` refuses a tree the moment a cap is crossed, which is right for a hash and wrong
for a scanner: a folder with 10,001 files still has to be looked at, and the verdict is
"incomplete", not "error". So this module lists the tree itself, by the same rules as the hash
(`lstat` on every entry, a link is never followed and is only recorded, nothing but regular files
are members, members are sorted by the bytes of their names) and stops at ceilings of its own
instead of raising. A contract test keeps the member set equal to the one of `tree_manifest`.

`hash_tree` asks the folder hash separately, for the folder hash and one sha256 per file, and turns
a refusal into data (`hash_refusal`): the scan carries on from the listing and reports itself
incomplete. It does not ask for a tree that the listing stopped at a ceiling
(`refused_by_listing`), since the hash has no ceiling for folders. Each scanned file's bytes are
then held against that digest (`TreeHash.confirms`), so a file that changes between the hash and
the read is noticed.

Files are read one at a time through `core.safeio`, descriptor-verified against the listing
(`read_member`); one that is not what the listing said is a `MemberUnreadable` value to report,
never a hang or a crash. Standard library only.
"""

import contextlib
import hashlib
import os
import stat
from collections.abc import Generator, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final, Literal

from yakiire.core.folderhash import MAX_FILES, HashRefused, tree_manifest
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.security.errors import ScanInputError, SecurityError
from yakiire.security.names import PATH_SHOWN_MAX, shorten

MAX_ENTRIES: Final = 200_000  # entries of any kind; the ceiling of the MCP detector's walk too

REASON_TREE_OVER_CAPS: Final = "tree_over_caps"
REASON_UNLISTABLE: Final = "unlistable"
REASON_HASH_REFUSED: Final = "hash_refused"
REASON_TOO_MANY_FILES: Final = "too_many_files"  # the token `core.folderhash` gives for them
REASON_TOO_MANY_ENTRIES: Final = "too_many_entries"
REASON_UNREADABLE_MEMBER: Final = "unreadable_member"
REASON_CHANGED_DURING_SCAN: Final = "changed_during_scan"

type UnreadableReason = Literal["unreadable_member", "changed_during_scan"]


@dataclass(frozen=True, slots=True)
class Member:
    """One regular file of the tree, as the listing saw it (`path` is real and absolute)."""

    rel: str
    path: str
    ino: int
    size: int
    executable: bool


@dataclass(frozen=True, slots=True)
class Listing:
    """What the tree holds, every field sorted.

    `symlinks` and `special` (pipes, sockets, devices) are recorded by name and never entered.
    `unlistable` names the folders that could not be listed and the entries that could not be
    examined. `reasons` says why the listing is not the whole tree: `tree_over_caps` (it stopped
    at a ceiling) and `unlistable`.
    """

    members: tuple[Member, ...]
    symlinks: tuple[str, ...]
    special: tuple[str, ...]
    unlistable: tuple[str, ...]
    reasons: tuple[str, ...]

    @property
    def total_bytes(self) -> int:
        return sum(member.size for member in self.members)


class MemberUnreadable(SecurityError):
    """A listed file could not be read as the listing described it.

    `reason` is the note of the SCAN-AST-004 finding: `changed_during_scan` when the file is no
    longer the one that was listed (its size or inode differs), `unreadable_member` for everything
    else (a link or a pipe put in its place, no permission, over the limit). `cause` is the reason
    `core.safeio` gave.
    """

    def __init__(self, member: Member, cause: UnsafeFile) -> None:
        self.reason: UnreadableReason = (
            REASON_CHANGED_DURING_SCAN if cause.reason == "changed" else REASON_UNREADABLE_MEMBER
        )
        self.cause: str = cause.reason
        super().__init__(f"{member.rel}: {self.reason} ({cause.reason})")


@dataclass(frozen=True, slots=True, eq=False)
class TreeHash:
    """The folder hash of a tree, or why there is none, with the sha256 of each file.

    `digests` maps a relative path to the sha256 (hex) of that file's bytes; it is empty when the
    hash was refused, and then `hash_refusal` holds the refusal's token (`too_many_files`,
    `file_too_large`, `tree_too_large`, `unreadable_member`, `unlistable`).
    """

    folder_hash: str | None
    hash_refusal: str | None
    digests: Mapping[str, str]

    @property
    def reasons(self) -> tuple[str, ...]:
        """Why a scan resting on this hash is incomplete: `hash_refused` when there is none."""
        return () if self.hash_refusal is None else (REASON_HASH_REFUSED,)

    def confirms(self, rel: str, data: bytes) -> bool:
        """True when `data` is the file the hash covered. With no hash there is nothing to hold
        it against and the answer is True; a file the hash does not list is never confirmed."""
        if self.folder_hash is None:
            return True
        return self.digests.get(rel) == hashlib.sha256(data).hexdigest()


def list_tree(root: Path | str) -> Listing:
    """List the tree below `root` without following a link, stopping at the ceilings.

    Raises ScanInputError when `root` is not a folder or cannot be listed.
    """
    real = os.path.realpath(root)
    _require_listable_root(real, str(root))
    tally = _Tally()
    with contextlib.closing(_walk(real)) as items:
        for item in items:
            if not tally.add(item):
                break
    return tally.listing()


def refused_by_listing(listing: Listing) -> TreeHash | None:
    """The refusal of a tree that the listing stopped at a ceiling, or None.

    The folder hash walks the tree on its own and has no ceiling for folders and links, so a tree
    that the listing refused to read to the end (more than `MAX_FILES` files, or `MAX_ENTRIES`
    entries) is not handed to it: there is no hash, the token is that of the ceiling
    (`too_many_files`, the one the hash itself gives for files, or `too_many_entries`), and the
    scan goes on from the listing as it does for any refusal.
    """
    if REASON_TREE_OVER_CAPS not in listing.reasons:
        return None
    too_many_files = len(listing.members) > MAX_FILES
    token = REASON_TOO_MANY_FILES if too_many_files else REASON_TOO_MANY_ENTRIES
    return TreeHash(None, token, MappingProxyType({}))


def hash_tree(root: Path | str) -> TreeHash:
    """The folder hash and per-file digests of `root`, or the token of why it was refused."""
    try:
        manifest = tree_manifest(root)
    except HashRefused as refusal:
        return TreeHash(None, refusal.reason.value, MappingProxyType({}))
    digests = MappingProxyType({file.rel: file.sha256 for file in manifest.files})
    return TreeHash(manifest.folder_hash, None, digests)


def read_member(member: Member, limit: int) -> bytes:
    """The whole content of `member`, at most `limit` bytes, read through its descriptor.

    Raises MemberUnreadable when the file is no longer the one that was listed, is not a regular
    file any more, is a link, cannot be read or is larger than `limit`.
    """
    try:
        return read_untrusted_bytes(
            member.path, max_bytes=limit, expect_size=member.size, expect_ino=member.ino
        )
    except UnsafeFile as failure:
        raise MemberUnreadable(member, failure) from failure


# --- the walk -------------------------------------------------------------------------------------

type _Kind = Literal["file", "folder", "link", "special", "unexaminable", "unlistable"]


@dataclass(frozen=True, slots=True)
class _Item:
    """One thing the walk found: its kind, its path below the root and where it is on disk."""

    kind: _Kind
    rel: str
    path: str
    info: os.stat_result | None


def _require_listable_root(real: str, asked: str) -> None:
    shown = shorten(asked, PATH_SHOWN_MAX)  # as long as the caller typed it: the message is cut
    try:
        with os.scandir(real):
            pass
    except NotADirectoryError as error:
        raise ScanInputError(f"{shown}: not a directory") from error
    except FileNotFoundError as error:
        raise ScanInputError(f"{shown}: no such file or folder") from error
    except OSError as error:
        raise ScanInputError(f"{shown}: cannot be read ({error.strerror or error})") from error


def _walk(real: str) -> Generator[_Item, None, None]:
    """Every entry below `real`, folders after the entries of the folder that holds them.

    Iterative (a deep tree cannot exhaust the stack) and lazy (a folder with millions of entries
    is not read to the end when the caller stops early). A link is yielded, never entered.
    """
    pending = [(real, "")]
    while pending:
        folder, prefix = pending.pop()
        try:
            scanner = os.scandir(folder)
        except OSError:
            yield _Item("unlistable", prefix.rstrip("/"), folder, None)
            continue
        with scanner:
            for entry in scanner:
                item = _classify_entry(entry, f"{prefix}{entry.name}")
                if item.kind == "folder":
                    pending.append((item.path, f"{item.rel}/"))
                yield item


def _classify_entry(entry: os.DirEntry[str], rel: str) -> _Item:
    try:
        info = entry.stat(follow_symlinks=False)
    except OSError:
        return _Item("unexaminable", rel, entry.path, None)
    mode = info.st_mode
    if stat.S_ISDIR(mode):
        return _Item("folder", rel, entry.path, info)
    if stat.S_ISREG(mode):
        return _Item("file", rel, entry.path, info)
    kind: _Kind = "link" if stat.S_ISLNK(mode) else "special"
    return _Item(kind, rel, entry.path, info)


class _Tally:
    """Collects the items of a walk and says when a ceiling has been crossed."""

    def __init__(self) -> None:
        self._members: list[Member] = []
        self._symlinks: list[str] = []
        self._special: list[str] = []
        self._unlistable: list[str] = []
        self._reasons: set[str] = set()
        self._entries = 0

    def add(self, item: _Item) -> bool:
        """Record `item`; False when the walk must stop because a ceiling was crossed."""
        if item.kind == "unlistable":  # a folder already counted as an entry when it was found
            return self._note_unlistable(item.rel)
        self._entries += 1
        if self._entries > MAX_ENTRIES:
            self._reasons.add(REASON_TREE_OVER_CAPS)
            return False
        if item.kind == "file" and item.info is not None:
            return self._add_member(item, item.info)
        if item.kind == "link":
            self._symlinks.append(item.rel)
        elif item.kind == "special":
            self._special.append(item.rel)
        elif item.kind == "unexaminable":
            return self._note_unlistable(item.rel)
        return True

    def _note_unlistable(self, rel: str) -> bool:
        self._unlistable.append(rel)
        self._reasons.add(REASON_UNLISTABLE)
        return True

    def _add_member(self, item: _Item, info: os.stat_result) -> bool:
        executable = bool(info.st_mode & 0o111)
        self._members.append(Member(item.rel, item.path, info.st_ino, info.st_size, executable))
        if len(self._members) <= MAX_FILES:
            return True
        self._reasons.add(REASON_TREE_OVER_CAPS)
        return False

    def listing(self) -> Listing:
        return Listing(
            members=tuple(sorted(self._members, key=lambda member: os.fsencode(member.rel))),
            symlinks=tuple(sorted(self._symlinks)),
            special=tuple(sorted(self._special)),
            unlistable=tuple(sorted(self._unlistable)),
            reasons=tuple(sorted(self._reasons)),
        )
