"""Safe extraction of one hostile tar archive into the stage area of an `FsJail` (S03 5.8).

A marketplace owner, or anyone who can push to its ref, chooses every byte of the archive, so the
extractor keeps four rules:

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

PROPOSALS where the spec is silent: a symlink is refused even when it points inside the tree
(an install never needs one); a name with a control character or a byte that is not UTF-8 is
refused; the caps below; `extract_tar` returns the number of regular files it wrote; what follows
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
    "RefusalReason",
    "TarCaps",
    "TarRefused",
    "archive_output_limit",
    "extract_tar",
]

# Caps are PROPOSALS: 20,000 members, 20 MiB for one file and 256 MiB for all of them.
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
    "unreadable",
]


@dataclass(frozen=True, slots=True)
class TarCaps:
    """The limits of one archive: how many members, how big one file, how big all files."""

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
    names = _Names()
    entries: list[_Entry] = []
    try:
        for member in archive:
            entries.append(_entry_of(member, budget, names))
    except _TAR_FAILURES:
        raise TarRefused("unreadable") from None
    return entries


def _entry_of(member: tarfile.TarInfo, budget: "_Budget", names: "_Names") -> _Entry:
    budget.admit_member()
    is_folder = _is_folder(member)
    _check_name(member.name)
    names.claim(member.name, is_folder=is_folder)
    if not is_folder:
        budget.admit_file(member.size)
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
    for segment in name.split("/"):
        if segment in (".", "..") or len(segment.encode(NAME_ENCODING)) > MAX_SEGMENT_BYTES:
            raise TarRefused("bad_name")


def _is_control(char: str) -> bool:
    return ord(char) < FIRST_PRINTABLE or ord(char) == DELETE_CHAR


class _Budget:
    """The member count, the size of one file and the total size of all files."""

    def __init__(self, caps: TarCaps) -> None:
        self._caps = caps
        self._members = 0
        self._total = 0

    def admit_member(self) -> None:
        if self._members >= self._caps.max_members:
            raise TarRefused("too_many_members")
        self._members += 1

    def admit_file(self, size: int) -> None:
        if size > self._caps.max_member_bytes:
            raise TarRefused("member_too_large")
        if self._total + size > self._caps.max_total_bytes:
            raise TarRefused("total_too_large")
        self._total += size


def _name_key(name: str) -> str:
    """Canonical caseless form (Unicode D145): decompose, case-fold, decompose again. Names with
    one key are one file on APFS, NTFS or HFS+, so the tree differs from the archive there."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", name).casefold())


def _parents_of(name: str) -> list[str]:
    parts = name.split("/")
    return ["/".join(parts[:end]) for end in range(1, len(parts))]


class _Names:
    """Every path the archive names or implies: no repeat, one spelling per key, and nothing is
    both a file and a folder."""

    def __init__(self) -> None:
        self._members: set[str] = set()
        self._spelling: dict[str, str] = {}
        self._file_keys: set[str] = set()
        self._implied_folder_keys: set[str] = set()

    def claim(self, name: str, *, is_folder: bool) -> None:
        if name in self._members:
            raise TarRefused("duplicate")
        parents = _parents_of(name)
        for path in (*parents, name):
            if self._spelling.setdefault(_name_key(path), path) != path:
                raise TarRefused("case_collision")
        parent_keys = {_name_key(parent) for parent in parents}
        if not parent_keys.isdisjoint(self._file_keys):
            raise TarRefused("duplicate")
        if not is_folder:
            if _name_key(name) in self._implied_folder_keys:
                raise TarRefused("duplicate")
            self._file_keys.add(_name_key(name))
        self._members.add(name)
        self._implied_folder_keys.update(parent_keys)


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
