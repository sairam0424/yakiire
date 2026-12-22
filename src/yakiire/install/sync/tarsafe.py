"""Safe extraction of one hostile tar archive into the stage area of an `FsJail` (S03 5.8).

A marketplace owner, or anyone who can push to its ref, chooses every byte of the archive, so the
extractor keeps five rules:

1. Read first, write after. Every member header is read and judged (type, name, size, caps,
   duplicates) before the first byte reaches the disk, so a refusal leaves the disk as it was.
2. Only plain things. A member is a regular file or a folder. Every link (symbolic or hard), a
   device, a FIFO, a sparse file and a contiguous file is refused, so no later member can be
   written through an earlier one.
3. Never `tarfile.extract`. A file is read with `extractfile` and written with
   `FsJail.write_file`, a folder with `FsJail.mkdirs`, both below `.yakiire/tmp`, so the jail's
   own checks (no `..`, no link followed, owned folders only) stand behind the name checks here.
4. Names and sizes are judged after tarfile merged the PAX and GNU long-name records, so a record
   that renames a member or claims another size cannot slip past a check made on the plain header.
5. Nothing the archive says may widen what the checks see. tarfile lays a global PAX header over
   every member after it and does so after its own offset arithmetic, so the one global header
   allowed is the `comment` that `git archive` writes. A size set by any record must keep the
   data of a member clear of the next header, and every path, whether named or only implied by a
   longer one, counts against the same cap in a trie that holds one segment per level.

PROPOSALS where the spec is silent: a symlink is refused even when it points inside the tree
(an install never needs one); a name with a control character or a byte that is not UTF-8 is
refused; the caps below; a path deeper than 32 segments is refused; a member may carry 16 PAX
records of 8 KiB in all; `extract_tar` returns the number of regular files it wrote; what follows
the last member must be zero bytes (tarfile stops quietly at a header it cannot read, which would
drop the rest of the archive without a word).

The archive is opened with mode 'r:' only, so a gzip, bzip2 or xz stream is `unreadable`. A
`TarRefused` carries a reason slug and never a member name. A failure while writing (a full disk,
a file that exists) is an `InstallError` or an `OSError`; the caller removes the stage on any
failure, because a write error can leave a part of the tree behind.
"""

import io
import tarfile
import unicodedata
from dataclasses import dataclass
from typing import Final, Literal

from yakiire.install.fsjail import STAGE_AREA, FsJail

__all__ = [
    "DEFAULT_MAX_MEMBERS",
    "DEFAULT_MAX_MEMBER_BYTES",
    "DEFAULT_MAX_TOTAL_BYTES",
    "MAX_GLOBAL_COMMENT_CHARS",
    "MAX_PATH_DEPTH",
    "MAX_PAX_BYTES",
    "MAX_PAX_RECORDS",
    "RefusalReason",
    "TarCaps",
    "TarRefused",
    "archive_output_limit",
    "extract_tar",
]

# Caps are PROPOSALS: 20,000 entries (members and the folders their names imply), 20 MiB for one
# file and 256 MiB for all of them.
DEFAULT_MAX_MEMBERS: Final = 20_000
DEFAULT_MAX_MEMBER_BYTES: Final = 20 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES: Final = 256 * 1024 * 1024
# One member costs a 512-byte header and up to 511 bytes of padding; a PAX record adds a header.
MEMBER_OVERHEAD_BYTES: Final = 1024
FIXED_OVERHEAD_BYTES: Final = 64 * 1024

TAR_READ_MODE: Final = "r:"
NAME_ENCODING: Final = "utf-8"
NAME_ERRORS: Final = "surrogateescape"
MAX_NAME_BYTES: Final = 1024
MAX_SEGMENT_BYTES: Final = 255
MAX_PATH_DEPTH: Final = 32
MAX_PAX_RECORDS: Final = 16
MAX_PAX_BYTES: Final = 8 * 1024
GLOBAL_PAX_KEY: Final = "comment"
MAX_GLOBAL_COMMENT_CHARS: Final = 256
PLAIN_FILE_MODE: Final = 0o644
EXECUTABLE_FILE_MODE: Final = 0o755
ANY_EXECUTE_BIT: Final = 0o111
FIRST_PRINTABLE: Final = 32
DELETE_CHAR: Final = 127
_FILE_TYPES: Final = frozenset({tarfile.REGTYPE, tarfile.AREGTYPE})
# Whatever tarfile raises on bytes that are not a tar archive of its own kind.
_TAR_FAILURES: Final = (tarfile.TarError, EOFError, ValueError, OverflowError)

RefusalReason = Literal[
    "too_many_members",
    "member_too_large",
    "total_too_large",
    "bad_type",
    "bad_name",
    "duplicate",
    "case_collision",
    "negative_size",
    "bad_pax",
    "unreadable",
]


@dataclass(frozen=True, slots=True)
class TarCaps:
    """The limits of one archive: how many entries (members, and the folders their names imply),
    how big one file, how big all files."""

    max_members: int = DEFAULT_MAX_MEMBERS
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES

    def __post_init__(self) -> None:
        if min(self.max_members, self.max_member_bytes, self.max_total_bytes) < 0:
            raise ValueError("a tar cap may not be negative")


class TarRefused(Exception):
    """An archive that was not extracted. `reason` is a fixed slug; no member name is held."""

    def __init__(self, reason: RefusalReason) -> None:
        super().__init__(f"archive refused: {reason}")
        self.reason: RefusalReason = reason


def archive_output_limit(caps: TarCaps) -> int:
    """The most bytes `git archive` may print for these caps: the file bytes, 1 KiB for each
    possible member (header and padding) and 64 KiB for the global header and the end blocks."""
    return caps.max_total_bytes + MEMBER_OVERHEAD_BYTES * caps.max_members + FIXED_OVERHEAD_BYTES


@dataclass(frozen=True, slots=True)
class _Entry:
    """One checked member: what to write and where, relative to the destination folder."""

    name: str
    is_folder: bool
    file_mode: int
    member: tarfile.TarInfo


def extract_tar(data: bytes, jail: FsJail, dest_rel: str, caps: TarCaps) -> int:
    """Extract `data` below `dest_rel` (a folder below `.yakiire/tmp`) and return how many regular
    files were written. Raises `TarRefused` before any write when the archive breaks a rule."""
    dest = _checked_destination(dest_rel)
    with _open_archive(data) as archive:
        entries = _plan_of(archive, caps)
        _require_zero_tail(data, archive)
        return _write_entries(archive, entries, jail, dest)


def _checked_destination(dest_rel: str) -> str:
    parts = dest_rel.split("/")
    below_stage = tuple(parts[:2]) == STAGE_AREA and len(parts) > len(STAGE_AREA)
    if not below_stage or any(part in ("", ".", "..") for part in parts):
        raise ValueError("dest_rel must be a folder below .yakiire/tmp")
    return dest_rel


def _open_archive(data: bytes) -> tarfile.TarFile:
    try:
        return tarfile.open(
            fileobj=io.BytesIO(data),
            mode=TAR_READ_MODE,
            encoding=NAME_ENCODING,
            errors=NAME_ERRORS,
        )
    except _TAR_FAILURES:
        raise TarRefused("unreadable") from None


# --- the checks: every header is judged before anything is written --------------------------


def _plan_of(archive: tarfile.TarFile, caps: TarCaps) -> list[_Entry]:
    budget = _Budget(caps)
    names = _Names(caps.max_members)
    layout = _Layout()
    entries: list[_Entry] = []
    try:
        for member in archive:
            # `open` read the first member and the walk reads each later one, and tarfile takes a
            # global header in while it moves to the member after it: so look before every member.
            _check_global_headers(archive)
            entries.append(_entry_of(member, budget, names, layout))
        layout.close(archive.offset)
    except _TAR_FAILURES:
        raise TarRefused("unreadable") from None
    return entries


def _entry_of(
    member: tarfile.TarInfo, budget: "_Budget", names: "_Names", layout: "_Layout"
) -> _Entry:
    is_folder = _is_folder(member)
    _check_name(member.name)
    _check_pax_records(member)
    names.claim(member.name, is_folder=is_folder)
    if not is_folder:
        budget.admit_file(member.size)
    layout.admit(member)
    return _Entry(member.name, is_folder, _file_mode(member.mode), member)


def _is_folder(member: tarfile.TarInfo) -> bool:
    """True for a folder, False for a regular file; any other kind of member is refused."""
    if member.type == tarfile.DIRTYPE:
        return True
    if member.type in _FILE_TYPES and not member.issparse():
        return False
    raise TarRefused("bad_type")


def _file_mode(mode: int) -> int:
    return EXECUTABLE_FILE_MODE if mode & ANY_EXECUTE_BIT else PLAIN_FILE_MODE


def _check_name(name: str) -> None:
    """Refuse a name the jail would take for a path it cannot trust. Each rule stands alone."""
    try:
        encoded = name.encode(NAME_ENCODING)
    except UnicodeEncodeError:
        raise TarRefused("bad_name") from None
    if not name or len(encoded) > MAX_NAME_BYTES:
        raise TarRefused("bad_name")
    if name.startswith("/") or name.endswith("/") or "//" in name:
        raise TarRefused("bad_name")
    if "\\" in name or any(_is_control(char) for char in name):
        raise TarRefused("bad_name")
    segments = name.split("/")
    if len(segments) > MAX_PATH_DEPTH:
        raise TarRefused("bad_name")
    for segment in segments:
        if segment in (".", "..") or len(segment.encode(NAME_ENCODING)) > MAX_SEGMENT_BYTES:
            raise TarRefused("bad_name")


def _is_control(char: str) -> bool:
    return ord(char) < FIRST_PRINTABLE or ord(char) == DELETE_CHAR


def _check_global_headers(archive: tarfile.TarFile) -> None:
    """Refuse every global PAX header but the single `comment` record that `git archive` writes.

    tarfile copies a global record onto each member after it (the size, the path) once it has
    found where the next header is, so a global `size` of -1000000000 would reach the byte budget
    as a credit. A comment sets none of the fields we read, and its length is capped."""
    headers = archive.pax_headers
    if not headers:
        return
    comment = headers.get(GLOBAL_PAX_KEY)
    if len(headers) != 1 or comment is None or len(comment) > MAX_GLOBAL_COMMENT_CHARS:
        raise TarRefused("bad_pax")


def _check_pax_records(member: tarfile.TarInfo) -> None:
    """Cap the PAX records one member holds (its own and the global comment, merged by tarfile).
    Nothing reads `member.pax_headers` after this: the size and the name are already fields."""
    records = member.pax_headers
    total = sum(len(key) + len(value) for key, value in records.items())
    if len(records) > MAX_PAX_RECORDS or total > MAX_PAX_BYTES:
        raise TarRefused("bad_pax")


class _Budget:
    """The size of one file and the total size of all files."""

    def __init__(self, caps: TarCaps) -> None:
        self._caps = caps
        self._total = 0

    def admit_file(self, size: int) -> None:
        if size < 0:
            raise TarRefused("negative_size")
        if size > self._caps.max_member_bytes:
            raise TarRefused("member_too_large")
        if self._total + size > self._caps.max_total_bytes:
            raise TarRefused("total_too_large")
        self._total += size


class _Layout:
    """Where the data of each member ends: the next header may not start inside it.

    tarfile finds the next header from the size in the header, and a size that a PAX record sets
    later can differ, so a file could be read from the bytes of its neighbours. A valid archive
    has no gap and no overlap, so this holds for every one of them."""

    def __init__(self) -> None:
        self._data_end = 0

    def admit(self, member: tarfile.TarInfo) -> None:
        if member.offset < self._data_end:
            raise TarRefused("unreadable")
        self._data_end = member.offset_data + member.size

    def close(self, end_offset: int) -> None:
        """`end_offset` is where tarfile found the end of the archive."""
        if end_offset < self._data_end:
            raise TarRefused("unreadable")


def _name_key(name: str) -> str:
    """Canonical caseless form (Unicode D145): decompose, case-fold, decompose again. Names with
    one key are one file on APFS, NTFS or HFS+, so the tree differs from the archive there. One
    segment at a time gives the same key as the whole path, as no step makes or moves a '/'."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", name).casefold())


@dataclass(slots=True, eq=False)
class _Node:
    """One path: a member, or a folder that the name of a member implies."""

    spelling: str
    # Made on the first child, so a leaf (most paths) holds no table.
    children: dict[str, "_Node"] | None = None
    is_member: bool = False
    is_file: bool = False


class _Names:
    """Every path the archive names or implies, in a trie keyed one segment per level: no repeat,
    one spelling per key, nothing both a file and a folder, and at most `max_entries` paths."""

    def __init__(self, max_entries: int) -> None:
        self._max_entries = max_entries
        self._entries = 0
        self._root = _Node("")

    def claim(self, name: str, *, is_folder: bool) -> None:
        segments = name.split("/")
        node = self._root
        for depth, segment in enumerate(segments):
            node, created = self._descend(node, segment)
            if created:
                self._count_entry()
            if depth < len(segments) - 1 and node.is_file:
                raise TarRefused("duplicate")
        if node.is_member or (not is_folder and node.children):
            raise TarRefused("duplicate")
        node.is_member = True
        node.is_file = not is_folder

    def _descend(self, parent: _Node, segment: str) -> tuple[_Node, bool]:
        """The child of `parent` that `segment` names, made when new; (child, was_made)."""
        if parent.children is None:
            parent.children = {}
        key = _name_key(segment)
        child = parent.children.get(key)
        if child is None:
            child = _Node(segment)
            parent.children[key] = child
            return child, True
        if child.spelling != segment:
            raise TarRefused("case_collision")
        return child, False

    def _count_entry(self) -> None:
        self._entries += 1
        if self._entries > self._max_entries:
            raise TarRefused("too_many_members")


def _require_zero_tail(data: bytes, archive: tarfile.TarFile) -> None:
    """tarfile ends quietly at a header it cannot read: what follows the last member is zeros."""
    rest = len(data) - archive.offset
    if rest > 0 and data.count(0, archive.offset) != rest:
        raise TarRefused("unreadable")


# --- the writes: only the jail writes ---------------------------------------------------------


def _write_entries(archive: tarfile.TarFile, entries: list[_Entry], jail: FsJail, dest: str) -> int:
    jail.mkdirs(dest)
    written = 0
    for entry in entries:
        target = f"{dest}/{entry.name}"
        if entry.is_folder:
            jail.mkdirs(target)
            continue
        jail.write_file(target, _payload_of(archive, entry.member), entry.file_mode)
        written += 1
    return written


def _payload_of(archive: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    try:
        stream = archive.extractfile(member)
        if stream is None:
            raise TarRefused("unreadable")
        payload = stream.read()
    except _TAR_FAILURES:
        raise TarRefused("unreadable") from None
    return payload
