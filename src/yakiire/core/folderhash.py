"""Content identity of a skill folder: the uber/ADR folder hash (D-S12-1).

The algorithm id is adr-skill-sha256-v1.

One running sha256 over the regular files of a tree, sorted by their relative path as bytes.
For each file it feeds ``<rel>\\n<x>\\n`` where ``x`` is ``1`` if any execute bit is set and ``0``
otherwise, then the raw file bytes (no line-ending normalisation). Trees that are equal hash
equal wherever they sit; symlinks, empty directories and special files add nothing.

Standard library only: this module is imported by the hook path's neighbours and must stay light.
The zip helpers of S12 (zip_content_sha256, write_deterministic_zip) are not part of this file yet.
"""

import hashlib
import os
import stat
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from yakiire.core.errors import YakiireError

HASH_ALGORITHM_ID = "adr-skill-sha256-v1"
MAX_FILES = 10_000
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
_CHUNK = 1 << 20
_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


class HashRefusalReason(StrEnum):
    TOO_MANY_FILES = "too_many_files"
    FILE_TOO_LARGE = "file_too_large"
    TREE_TOO_LARGE = "tree_too_large"
    HASH_BUDGET_EXHAUSTED = "hash_budget_exhausted"
    UNREADABLE_MEMBER = "unreadable_member"
    UNLISTABLE = "unlistable"


class HashRefused(YakiireError):
    """The tree cannot be given a trustworthy hash; nothing partial is ever returned."""

    def __init__(self, reason: HashRefusalReason, detail: str) -> None:
        super().__init__(f"{reason.value}: {detail}")
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True, slots=True)
class FileDigest:
    rel: str
    size: int
    executable: bool
    sha256: str


@dataclass(frozen=True, slots=True)
class TreeManifest:
    files: tuple[FileDigest, ...]
    symlinks: tuple[str, ...]
    special: tuple[str, ...]
    total_bytes: int
    folder_hash: str


@dataclass(frozen=True, slots=True)
class _Member:
    rel: str
    path: str
    ino: int
    size: int


@dataclass(frozen=True, slots=True)
class _Listing:
    members: tuple[_Member, ...]
    symlinks: tuple[str, ...]
    special: tuple[str, ...]
    total_bytes: int


def _walk(root: Path | str) -> _Listing:
    """List the tree without ever following a link, refusing early when a cap is exceeded."""
    real = os.path.realpath(root)
    members: list[_Member] = []
    symlinks: list[str] = []
    special: list[str] = []
    total = 0
    stack = [(real, "")]
    while stack:
        directory, prefix = stack.pop()
        try:
            with os.scandir(directory) as scanner:
                entries = list(scanner)
        except OSError as exc:
            raise HashRefused(
                HashRefusalReason.UNLISTABLE, f"{directory}: {exc.strerror or exc}"
            ) from exc
        for entry in entries:
            rel = f"{prefix}{entry.name}"
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise HashRefused(
                    HashRefusalReason.UNLISTABLE, f"{rel}: {exc.strerror or exc}"
                ) from exc
            mode = info.st_mode
            if stat.S_ISDIR(mode):
                stack.append((entry.path, f"{rel}/"))
            elif stat.S_ISREG(mode):
                if info.st_size > MAX_FILE_BYTES:
                    raise HashRefused(
                        HashRefusalReason.FILE_TOO_LARGE, f"{rel} is {info.st_size} bytes"
                    )
                members.append(_Member(rel, entry.path, info.st_ino, info.st_size))
                if len(members) > MAX_FILES:
                    raise HashRefused(
                        HashRefusalReason.TOO_MANY_FILES, f"more than {MAX_FILES} files"
                    )
                total += info.st_size
                if total > MAX_TOTAL_BYTES:
                    raise HashRefused(
                        HashRefusalReason.TREE_TOO_LARGE, f"more than {MAX_TOTAL_BYTES} bytes"
                    )
            elif stat.S_ISLNK(mode):
                symlinks.append(rel)
            else:
                special.append(rel)
    return _Listing(tuple(members), tuple(sorted(symlinks)), tuple(sorted(special)), total)


def _hash_tree(root: Path | str, budget_bytes: int | None) -> TreeManifest:
    listing = _walk(root)
    if budget_bytes is not None and listing.total_bytes > budget_bytes:
        raise HashRefused(
            HashRefusalReason.HASH_BUDGET_EXHAUSTED,
            f"tree is {listing.total_bytes} bytes, budget is {budget_bytes}",
        )
    folder = hashlib.sha256()
    digests: list[FileDigest] = []
    for member in sorted(listing.members, key=lambda m: os.fsencode(m.rel)):
        try:
            rel_bytes = member.rel.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise HashRefused(
                HashRefusalReason.UNREADABLE_MEMBER, f"{member.rel!r}: name is not valid UTF-8"
            ) from exc
        try:
            fd = os.open(member.path, _OPEN_FLAGS)
        except OSError as exc:  # permission denied, vanished, or a symlink swapped in (O_NOFOLLOW)
            raise HashRefused(
                HashRefusalReason.UNREADABLE_MEMBER, f"{member.rel}: {exc.strerror or exc}"
            ) from exc
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_ino != member.ino
                or info.st_size != member.size
            ):
                raise HashRefused(
                    HashRefusalReason.UNREADABLE_MEMBER,
                    f"{member.rel}: changed after it was listed",
                )
            executable = bool(info.st_mode & 0o111)
            file_hash = hashlib.sha256()
            folder.update(rel_bytes + b"\n" + (b"1" if executable else b"0") + b"\n")
            read = 0
            while chunk := os.read(fd, _CHUNK):
                read += len(chunk)
                if read > info.st_size:
                    break
                folder.update(chunk)
                file_hash.update(chunk)
            if read != info.st_size:
                raise HashRefused(
                    HashRefusalReason.UNREADABLE_MEMBER, f"{member.rel}: size changed while reading"
                )
        finally:
            os.close(fd)
        digests.append(FileDigest(member.rel, info.st_size, executable, file_hash.hexdigest()))
    return TreeManifest(
        files=tuple(digests),
        symlinks=listing.symlinks,
        special=listing.special,
        total_bytes=listing.total_bytes,
        folder_hash=folder.hexdigest(),
    )


def folder_hash(root: Path | str, *, budget_bytes: int | None = None) -> str:
    """64 lowercase hex characters; raises HashRefused when the tree cannot be hashed safely."""
    return _hash_tree(root, budget_bytes).folder_hash


def skill_sha256(root: Path | str) -> str | None:
    """Like `folder_hash`, but returns None on refusal (the name the linter imports)."""
    try:
        return folder_hash(root)
    except HashRefused:
        return None


def tree_manifest(root: Path | str, *, budget_bytes: int | None = None) -> TreeManifest:
    """The folder hash plus the per-file digests, symlinks and special files that were skipped."""
    return _hash_tree(root, budget_bytes)


class FolderHasher:
    """The class S02 imports; it keeps no state and defines no error type of its own (D-X-7)."""

    def hash(self, path: Path | str) -> str:
        return folder_hash(path)

    def manifest(self, path: Path | str) -> TreeManifest:
        return tree_manifest(path)
