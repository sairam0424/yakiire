"""Extraction of a `git archive` tar into a folder, within limits (contracts C3, C9 and C10).

`extract_tar` is the one reader of the archive bytes. It works in two steps so a refusal found
while reading leaves `dest` as it was: the whole member list is read and checked first (names,
types, counts and sizes, all from the headers, before any data is read), and only then are the
files written, by `tarfile` with `filter="data"`. The filter is the second line of defence: it
refuses a member that would land outside the destination (for example below a link that already
sits in `dest`) and it strips the set-uid bits and the group and other write bits, so a regular
file is written as 0755 or 0644 when git made it so. `dest` must be empty or absent: a write that
fails half way (only possible when `dest` already holds a link or a file in the way) leaves the
files written before it.

What is refused, as a `GitError` whose detail names the rule and never the member:

- more than `caps.max_files` members of any kind, a member over `caps.max_file_bytes`, regular
  files that add up to more than `caps.max_total_bytes`;
- an absolute name, or a name with an empty, `.` or `..` segment;
- a member that is not a regular file, a directory or a symbolic link (a hard link, a device, a
  fifo, a sparse or contiguous file), and a name that occurs twice or is both a file and a folder;
- two names that are one name on a case-insensitive or normalizing filesystem (`A.md` and `a.md`,
  or the same accented letter composed and decomposed): the folder, its hash and its file count
  would differ from one machine to the next. This holds for the folders that a file's path only
  implies (`A/x.md` and `a/y.md`) as well;
- bytes that are not a plain (uncompressed) tar;
- a tar whose files and links are not exactly the blobs of the tree, by name and by object id
  (`archive_to` checks this; an `eol`, `ident` or encoding attribute in the tree changes the bytes
  git writes, and the archive is refused).

A symbolic link is never created and never followed: its name is listed in
`ArchiveResult.symlinks` (rule MK-002 needs them) and the archive goes on.

`archive_to` asks git for the archive and extracts it. `git archive` leaves out every path that a
`.gitattributes` inside the archived tree marks `export-ignore`, although `git clone` of the same
tree has it, so `archive_to` also lists the tree (`ls-tree`) and refuses an archive whose files
differ from the blobs of the tree. It starts no process itself; both calls go through `GitExec`,
the one module that reads `core.proc.run`.
"""

import hashlib
import io
import tarfile
import unicodedata
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final

from yakiire.market.errors import GitError
from yakiire.market.git_port import ArchiveCaps, ArchiveResult, validate_ref, validate_repo_path
from yakiire.market.gitexec import DEFAULT_TIMEOUT_S, GitExec, GitLimits

__all__ = [
    "ARCHIVE_TOO_LARGE",
    "DIFFERS_FROM_TREE",
    "archive_git_exec",
    "archive_output_limit",
    "archive_to",
    "extract_tar",
]

ARCHIVE_VERB: Final = "archive"
# An archive git made well and this module refuses carries the exit status 0, as in `gitrunner`.
REFUSED_RETURNCODE: Final = 0
END_OF_OPTIONS: Final = "--end-of-options"
DATA_FILTER: Final = "data"
TAR_READ_MODE: Final = "r:"
# `errorlevel=2` turns every non-fatal extraction error into an exception too.
STRICT_ERROR_LEVEL: Final = 2
# `ls-tree` calls a file, a link and an executable `blob`; a submodule entry is a `commit`.
BLOB_TYPE: Final = b"blob"
TREE_RECORD_FIELDS: Final = 3
# A blob is hashed as `blob <size> NUL <bytes>`; the length of an object id tells which hash the
# repository uses (40 hex digits for SHA-1, 64 for SHA-256).
BLOB_CHUNK_BYTES: Final = 64 * 1024
_ID_ALGORITHMS: Final = MappingProxyType({40: "sha1", 64: "sha256"})

# One tar member costs a 512-byte header and its data rounded up to 512 (contract C9); the extra
# member pair covers the archive's own entries and the fixed part covers the end blocks and a
# global header.
MEMBER_OVERHEAD_BYTES: Final = 1024
EXTRA_MEMBERS: Final = 2
FIXED_OVERHEAD_BYTES: Final = 10240

ARCHIVE_TOO_LARGE: Final = "archive too large"
DIFFERS_FROM_TREE: Final = "archive differs from tree"
UNREADABLE_ARCHIVE: Final = "unreadable archive"
UNREADABLE_TREE: Final = "unreadable tree listing"
NOT_EXTRACTED: Final = "archive could not be extracted"
TOO_MANY_MEMBERS: Final = "member count over the cap"
FILE_TOO_LARGE: Final = "member over the file size cap"
TOTAL_TOO_LARGE: Final = "files over the total size cap"
UNSAFE_NAME: Final = "unsafe member name"
REFUSED_TYPE: Final = "member type refused"
NAME_CONFLICT: Final = "duplicate or conflicting member name"

_BAD_SEGMENTS: Final = frozenset(("", ".", ".."))
_FILE_TYPES: Final = frozenset((tarfile.REGTYPE, tarfile.AREGTYPE))


@dataclass(frozen=True, slots=True)
class _Plan:
    """What a checked archive holds: the members to write and the links to list.

    `paths` is the name of every regular file and every link, the set a tree listing must equal;
    `blobs` are those files and links as members, so their content can be hashed.
    """

    members: tuple[tarfile.TarInfo, ...]
    symlinks: tuple[str, ...]
    paths: frozenset[str]
    blobs: tuple[tarfile.TarInfo, ...]
    files: int
    total_bytes: int


def _refused(reason: str) -> GitError:
    return GitError(ARCHIVE_VERB, REFUSED_RETURNCODE, reason)


def archive_output_limit(caps: ArchiveCaps) -> int:
    """The most bytes `git archive` may print for these caps (contract C9).

    The total of the file bytes, 1024 bytes for each possible member plus two, and 10240 for the
    rest. A `GitExec` that runs an archive is built with this as its `max_output_bytes`.
    """
    members = caps.max_files + EXTRA_MEMBERS
    return caps.max_total_bytes + MEMBER_OVERHEAD_BYTES * members + FIXED_OVERHEAD_BYTES


def archive_git_exec(
    git_dir: Path,
    caps: ArchiveCaps,
    *,
    env: Mapping[str, str] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    cwd: Path | None = None,
) -> GitExec:
    """A `GitExec` whose output limit is `archive_output_limit(caps)`, the one for `archive_to`.

    A plain `GitExec` stops a call at 64 MiB of output, so a legitimate plugin between that and
    the total cap of `caps` would be refused as too large; this one allows what the caps allow.
    """
    limits = GitLimits(timeout_s=timeout_s, max_output_bytes=archive_output_limit(caps))
    return GitExec(git_dir, env=env, limits=limits, cwd=cwd)


def _name_key(name: str) -> str:
    """The name as a case-insensitive, normalization-insensitive filesystem sees it.

    Canonical caseless matching (Unicode D145): decompose, case-fold, decompose again. Members
    whose keys are equal land on one file on APFS, NTFS or HFS+, so the folder differs there.
    """
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", name).casefold())


def _checked_name(member: tarfile.TarInfo) -> str:
    name = member.name
    if name.startswith("/") or any(part in _BAD_SEGMENTS for part in name.split("/")):
        raise _refused(UNSAFE_NAME)
    return name


def _is_folder_member(member: tarfile.TarInfo) -> bool:
    """True for a directory, False for a regular file or a link; any other type is refused."""
    if member.isdir():
        return True
    if member.issym() or member.type in _FILE_TYPES:
        return False
    raise _refused(REFUSED_TYPE)


def _parent_names(name: str) -> list[str]:
    parts = name.split("/")
    return ["/".join(parts[:end]) for end in range(1, len(parts))]


def _claim_folder(folders: dict[str, str], name: str) -> None:
    """Record a folder (named by a member or implied by a path); refuse a second spelling of it."""
    if folders.setdefault(_name_key(name), name) != name:
        raise _refused(NAME_CONFLICT)


def _read_members(tar: tarfile.TarFile, caps: ArchiveCaps) -> list[tarfile.TarInfo]:
    """The members, stopping with a refusal at the first one over `caps.max_files`."""
    members: list[tarfile.TarInfo] = []
    for member in tar:
        if len(members) >= caps.max_files:
            raise _refused(TOO_MANY_MEMBERS)
        members.append(member)
    return members


def _plan_of(members: list[tarfile.TarInfo], caps: ArchiveCaps) -> _Plan:
    """Check every member against the rules and the caps; nothing is written here."""
    to_write: list[tarfile.TarInfo] = []
    blobs: list[tarfile.TarInfo] = []
    symlinks: list[str] = []
    paths: set[str] = set()
    seen: set[str] = set()
    folders: dict[str, str] = {}
    non_folders: set[str] = set()
    files = 0
    total = 0
    for member in members:
        name = _checked_name(member)
        is_folder = _is_folder_member(member)
        key = _name_key(name)
        if key in seen:
            raise _refused(NAME_CONFLICT)
        seen.add(key)
        for parent in _parent_names(name):
            _claim_folder(folders, parent)
        if is_folder:
            _claim_folder(folders, name)
        else:
            non_folders.add(key)
            paths.add(name)
            blobs.append(member)
        if member.issym():
            symlinks.append(name)
            continue
        if not is_folder:
            if member.size > caps.max_file_bytes:
                raise _refused(FILE_TOO_LARGE)
            files += 1
            total += member.size
            if total > caps.max_total_bytes:
                raise _refused(TOTAL_TOO_LARGE)
        to_write.append(member)
    if not non_folders.isdisjoint(folders):
        raise _refused(NAME_CONFLICT)
    return _Plan(
        tuple(to_write), tuple(sorted(symlinks)), frozenset(paths), tuple(blobs), files, total
    )


def _blob_id_of(tar: tarfile.TarFile, member: tarfile.TarInfo, algorithm: str) -> str:
    """The object id git gives the content of a file or link member: the hash of `blob <size> NUL`
    and the bytes (a link's bytes are its target)."""
    digest = hashlib.new(algorithm, usedforsecurity=False)
    if member.issym():
        body = member.linkname.encode("utf-8", errors="surrogateescape")
        digest.update(b"blob %d\0" % len(body) + body)
        return digest.hexdigest()
    digest.update(b"blob %d\0" % member.size)
    source = tar.extractfile(member)
    if source is None:
        raise _refused(REFUSED_TYPE)
    with source:
        while chunk := source.read(BLOB_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def _check_blobs(tar: tarfile.TarFile, plan: _Plan, expected: Mapping[str, str]) -> None:
    """Refuse unless the plan's files and links are the expected blobs, by name and object id."""
    if plan.paths != frozenset(expected):
        raise _refused(DIFFERS_FROM_TREE)
    for member in plan.blobs:
        object_id = expected[member.name]
        algorithm = _ID_ALGORITHMS.get(len(object_id))
        if algorithm is None:
            raise _refused(UNREADABLE_TREE)
        if _blob_id_of(tar, member, algorithm) != object_id:
            raise _refused(DIFFERS_FROM_TREE)


def extract_tar(
    data: bytes,
    dest: Path,
    caps: ArchiveCaps,
    *,
    expected_paths: Collection[str] | None = None,
    expected_blobs: Mapping[str, str] | None = None,
) -> ArchiveResult:
    """Write the regular files and folders of a tar into `dest`; list its symbolic links.

    `dest` is created when it is missing, and only after the whole archive has been checked, so a
    refused archive leaves `dest` as it was (see the module text for a `dest` that is not empty).
    When `expected_paths` is given, the names of the tar's regular files and links must be exactly
    that set. When `expected_blobs` is given (path to object id, as `ls-tree` prints them), the
    names must be exactly its keys and each file's or link's content must hash to its id. Raises
    `GitError` for every refusal listed in the module text, for a tar that cannot be read, and for
    a write that fails.
    """
    try:
        with tarfile.open(
            fileobj=io.BytesIO(data), mode=TAR_READ_MODE, errorlevel=STRICT_ERROR_LEVEL
        ) as tar:
            plan = _plan_of(_read_members(tar, caps), caps)
            if expected_paths is not None and plan.paths != frozenset(expected_paths):
                raise _refused(DIFFERS_FROM_TREE)
            if expected_blobs is not None:
                _check_blobs(tar, plan, expected_blobs)
            dest.mkdir(parents=True, exist_ok=True)
            tar.extractall(path=dest, members=plan.members, filter=DATA_FILTER)
    except (tarfile.TarError, OSError) as exc:
        reason = UNREADABLE_ARCHIVE if isinstance(exc, tarfile.ReadError) else NOT_EXTRACTED
        raise _refused(reason) from exc
    return ArchiveResult(files=plan.files, bytes=plan.total_bytes, symlinks=plan.symlinks)


def _hit_output_cap(error: GitError) -> bool:
    """True when `GitExec` turned the output cap of `core.proc` into this error."""
    return getattr(error.__cause__, "limit_bytes", None) is not None


def _tree_blobs(git: GitExec, tree_ish: str) -> dict[str, str]:
    """The object id of every blob (file, executable or link) below the tree-ish, by path, as
    `ls-tree` lists them.

    A submodule entry has the type `commit`; `git archive` writes it as an empty folder, so it is
    not a file of the archive. Paths come back NUL separated, so no name needs unquoting.
    """
    output = git.run(["ls-tree", "-r", "-z", END_OF_OPTIONS, tree_ish])
    blobs: dict[str, str] = {}
    for record in output.split(b"\0"):
        if not record:
            continue
        meta, tab, raw_path = record.partition(b"\t")
        fields = meta.split(b" ")
        if not tab or len(fields) != TREE_RECORD_FIELDS:
            raise _refused(UNREADABLE_TREE)
        if fields[1] == BLOB_TYPE:
            path = raw_path.decode("utf-8", errors="surrogateescape")
            blobs[path] = fields[2].decode("ascii", errors="replace")
    return blobs


def archive_to(
    git: GitExec, ref: str, subpath: str, dest: Path, caps: ArchiveCaps
) -> ArchiveResult:
    """Extract the files below `subpath` of `ref` into `dest`, within `caps`.

    The ref and the path are checked before any process. Git runs `archive --format=tar` on the
    tree-ish `<ref>:<subpath>`. An output over the cap of the exec, and an archive longer than
    `archive_output_limit(caps)`, are a `GitError` with the detail 'archive too large'. A `GitExec`
    has one output limit for all its calls, so a caller that archives large plugins builds the exec
    with `archive_git_exec`. The archive must hold exactly the blobs that `ls-tree` lists for the
    same tree-ish, by path and object id, else it is refused as 'archive differs from tree'
    (`export-ignore`, or an `eol` or `ident` attribute that made git write other bytes).
    """
    validate_ref(ref)
    validate_repo_path(subpath)
    tree_ish = f"{ref}:{subpath}"
    try:
        data = git.run([ARCHIVE_VERB, "--format=tar", END_OF_OPTIONS, tree_ish])
    except GitError as exc:
        if _hit_output_cap(exc):
            raise GitError(ARCHIVE_VERB, exc.returncode, ARCHIVE_TOO_LARGE) from exc
        raise
    if len(data) > archive_output_limit(caps):
        raise _refused(ARCHIVE_TOO_LARGE)
    return extract_tar(data, dest, caps, expected_blobs=_tree_blobs(git, tree_ish))
