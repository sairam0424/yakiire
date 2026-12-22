"""Hand-built tar archives for the extractor tests: plain trees and every hostile shape.

Every archive is made with `tarfile` and `TarInfo` in memory, never with git, and a header that
claims ten GiB is only a header: no test here allocates more than a few KiB. A hostile archive
always starts with one good member (`ok/first.txt`), so an extractor that wrote while it was still
reading would leave that file behind and the snapshot of the world would differ.
"""

import gzip
import hashlib
import io
import os
import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.install.fsjail import AuditSink, FsJail
from yakiire.install.sync.tarsafe import TarCaps

BLOCK: Final = tarfile.BLOCKSIZE
JAIL_ROOTS: Final = ("m", "m/releases", "m/experiments")
STAGE: Final = ".yakiire/tmp/r-0123456789ab"
TEN_GIB: Final = 10 * 1024**3
FIRST_NAME: Final = "ok/first.txt"
CANARY_NAME: Final = "canary.txt"
DEFAULT_CAPS: Final = TarCaps()
TYPEFLAG_OFFSET: Final = 156
CHECKSUM_FIELD: Final = slice(148, 156)

Entry = tuple[tarfile.TarInfo, bytes]


# --- the arena: a jailed scope root, a folder outside it and a snapshot of both ---------------


@dataclass(frozen=True, slots=True)
class Arena:
    base: Path
    scope: Path
    outside: Path
    jail: FsJail

    @property
    def canary(self) -> Path:
        """The file a name that escapes the stage would create."""
        return self.outside / CANARY_NAME


def build_arena(tmp_path: Path, audit: AuditSink | None = None) -> Arena:
    base = tmp_path.resolve() / "arena"
    base.mkdir()
    scope = base / "root"
    scope.mkdir()
    scope.chmod(0o755)
    outside = base / "outside"
    outside.mkdir()
    return Arena(base, scope, outside, FsJail(scope, JAIL_ROOTS, audit=audit))


def snapshot(base: Path) -> dict[str, str]:
    """Every entry below `base` (listing and content hashes, links not followed)."""
    seen: dict[str, str] = {}
    for folder, names, files in os.walk(base, followlinks=False):
        for name in (*names, *files):
            path = Path(folder) / name
            seen[path.relative_to(base).as_posix()] = _describe(path)
    return seen


def _describe(path: Path) -> str:
    info = path.lstat()
    mode = f"{stat.S_IMODE(info.st_mode):o}"
    if stat.S_ISLNK(info.st_mode):
        return f"link:{os.readlink(path)}"
    if stat.S_ISDIR(info.st_mode):
        return f"dir:{mode}"
    return f"file:{mode}:{hashlib.sha256(path.read_bytes()).hexdigest()}"


# --- builders ---------------------------------------------------------------------------------


def regular(name: str, data: bytes = b"x", mode: int = 0o644) -> Entry:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    return info, data


def folder(name: str, mode: int = 0o755) -> Entry:
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE
    info.mode = mode
    return info, b""


def special(name: str, kind: bytes, link: str = "") -> Entry:
    """A member that is not a file or a folder: a link, a device or a FIFO."""
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = link
    return info, b""


def archive(*entries: Entry, fmt: int = tarfile.GNU_FORMAT) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=fmt) as out:
        for info, data in entries:
            out.addfile(info, io.BytesIO(data) if info.type == tarfile.REGTYPE else None)
    return buffer.getvalue()


def tree(files: dict[str, bytes]) -> bytes:
    return archive(*(regular(name, data) for name, data in files.items()))


GOOD_FIRST: Final = archive(regular(FIRST_NAME))[: 2 * BLOCK]


def after_good(*entries: Entry, fmt: int = tarfile.GNU_FORMAT) -> bytes:
    """A good first member, then `entries`, then the end blocks."""
    return archive(regular(FIRST_NAME), *entries, fmt=fmt)


def header_only(name: str, size: int, data: bytes = b"x" * 1024) -> bytes:
    """The good first member, then ONE header that claims `size` bytes, then `data` (1 KiB)."""
    info = tarfile.TarInfo(name)
    info.size = size
    header = info.tobuf(tarfile.GNU_FORMAT, "utf-8", "surrogateescape")
    return GOOD_FIRST + header + data


def pax_sparse(name: str, real_size: int) -> bytes:
    """A GNU 1.0 sparse member in PAX form: a plain file type, a sparse map in its data."""
    info = tarfile.TarInfo(f"GNUSparseFile.0/{name}")
    info.pax_headers = {
        "GNU.sparse.major": "1",
        "GNU.sparse.minor": "0",
        "GNU.sparse.name": name,
        "GNU.sparse.realsize": str(real_size),
    }
    body = b"1\n0\n10\n".ljust(BLOCK, b"\0") + b"x" * 10
    info.size = len(body)
    return archive(regular(FIRST_NAME), (info, body), fmt=tarfile.PAX_FORMAT)


def with_typeflag(member: bytes, flag: bytes) -> bytes:
    """`member` (header plus data) with its type flag replaced and the checksum redone."""
    header = bytearray(member[:BLOCK])
    header[TYPEFLAG_OFFSET : TYPEFLAG_OFFSET + 1] = flag
    header[CHECKSUM_FIELD] = b" " * 8
    header[CHECKSUM_FIELD] = b"%06o\0 " % sum(header)
    return bytes(header) + member[BLOCK:]


def pax_claims(name: str, data: bytes, claimed: str) -> bytes:
    """A file of len(data) bytes whose PAX record claims another size."""
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.pax_headers = {"size": claimed}
    return archive(regular(FIRST_NAME), (info, data), fmt=tarfile.PAX_FORMAT)


def pax_named(real_name: str, path: str) -> bytes:
    """A file whose PAX record renames it to `path` (which may hold what a plain name cannot)."""
    info = tarfile.TarInfo(real_name)
    info.size = 1
    info.pax_headers = {"path": path}
    return archive(regular(FIRST_NAME), (info, b"x"), fmt=tarfile.PAX_FORMAT)


def pax_global(headers: dict[str, str], *entries: Entry) -> bytes:
    """A PAX archive that opens with one global header holding `headers`, then `entries`."""
    buffer = io.BytesIO()
    with tarfile.open(
        fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT, pax_headers=headers
    ) as out:
        for info, data in entries:
            out.addfile(info, io.BytesIO(data) if info.type == tarfile.REGTYPE else None)
    return buffer.getvalue()


def pax_records(name: str, data: bytes, records: dict[str, str]) -> Entry:
    """A file of `data` whose extended header holds `records` exactly as given."""
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.pax_headers = dict(records)
    return info, data


def pax_archive(*entries: Entry) -> bytes:
    return archive(*entries, fmt=tarfile.PAX_FORMAT)


def _raw(entry: Entry) -> bytes:
    """One member as header plus data padded to whole blocks, with no end blocks."""
    info, data = entry
    padded = data.ljust(-(-len(data) // BLOCK) * BLOCK, b"\0")
    return info.tobuf(tarfile.GNU_FORMAT, "utf-8", "surrogateescape") + padded


def global_between(headers: dict[str, str], before: Entry, after: Entry) -> bytes:
    """`before`, then a global header holding `headers`, then `after`: a header mid-stream."""
    header = tarfile.TarInfo.create_pax_global_header(headers)
    return _raw(before) + header + _raw(after) + b"\0" * (2 * BLOCK)


# --- the hostile set --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HostileCase:
    data: bytes
    allowed: frozenset[str]
    caps: TarCaps = TarCaps()


def refused(reason: str, data: bytes, caps: TarCaps = DEFAULT_CAPS) -> HostileCase:
    return HostileCase(data, frozenset({reason}), caps)


def hostile_cases(outside: Path) -> dict[str, HostileCase]:
    """Every hostile archive, by name; the names that reach for the canary use the folder
    `outside` (the folder beside the jailed scope root)."""
    out = str(outside)
    canary = str(outside / CANARY_NAME)
    small = TarCaps(max_members=3)
    return {
        "absolute-name": refused("bad_name", after_good(regular(canary, b"pwned"))),
        "dotdot-leading": refused(
            "bad_name", after_good(regular("../../../../outside/canary.txt", b"pwned"))
        ),
        "dotdot-inside": refused(
            "bad_name", after_good(regular("ok/../../../../../outside/canary.txt", b"pwned"))
        ),
        "dot-segment": refused("bad_name", after_good(regular("ok/./second.txt"))),
        "empty-segment": refused("bad_name", after_good(regular("ok//second.txt"))),
        "backslash": refused("bad_name", after_good(regular("ok\\second.txt"))),
        "control-character": refused("bad_name", after_good(regular("ok/sec\nond.txt"))),
        "nul-in-name": refused("bad_name", pax_named("plain", "ok/sec\0ond.txt")),
        "not-utf8": refused("bad_name", after_good(regular("ok/\udcffsecond.txt"))),
        "name-too-long": refused("bad_name", after_good(regular("d/" * 600 + "f"))),
        "segment-too-long": refused("bad_name", after_good(regular("ok/" + "n" * 256))),
        "char-device": refused("bad_type", after_good(special("dev/null", tarfile.CHRTYPE))),
        "block-device": refused("bad_type", after_good(special("dev/disk0", tarfile.BLKTYPE))),
        "fifo": refused("bad_type", after_good(special("pipe", tarfile.FIFOTYPE))),
        "symlink-out": refused("bad_type", after_good(special("evil", tarfile.SYMTYPE, out))),
        "symlink-in": refused(
            "bad_type", after_good(special("alias", tarfile.SYMTYPE, FIRST_NAME))
        ),
        "write-through-symlink": refused(
            "bad_type",
            after_good(special("evil", tarfile.SYMTYPE, out), regular("evil/canary.txt", b"pwned")),
        ),
        "hard-link": refused("bad_type", after_good(special("again", tarfile.LNKTYPE, FIRST_NAME))),
        "sparse-type": refused(
            "bad_type",
            GOOD_FIRST + with_typeflag(archive(regular("s.bin", b"x"))[: 2 * BLOCK], b"S"),
        ),
        "contiguous-type": refused(
            "bad_type",
            GOOD_FIRST + with_typeflag(archive(regular("c.bin", b"x"))[: 2 * BLOCK], b"7"),
        ),
        "same-name-twice": refused("duplicate", after_good(regular("a.txt"), regular("a.txt"))),
        "file-then-folder": refused("duplicate", after_good(regular("a"), folder("a"))),
        "folder-then-file": refused("duplicate", after_good(folder("a"), regular("a"))),
        "file-below-file": refused("duplicate", after_good(regular("a"), regular("a/b"))),
        "file-above-file": refused("duplicate", after_good(regular("a/b"), regular("a"))),
        "case-collision": refused(
            "case_collision", after_good(regular("Readme.md"), regular("README.md"))
        ),
        "case-collision-folders": refused(
            "case_collision", after_good(regular("Docs/a.md"), regular("docs/b.md"))
        ),
        "unicode-normalisation": refused(
            "case_collision", after_good(regular("caf\u00e9.txt"), regular("cafe\u0301.txt"))
        ),
        "over-count": refused(
            "too_many_members", after_good(regular("a"), regular("b"), regular("c")), small
        ),
        "over-total": refused(
            "total_too_large",
            after_good(regular("a", b"a" * 600), regular("b", b"b" * 600)),
            TarCaps(max_total_bytes=600),
        ),
        "member-over-cap": refused(
            "member_too_large",
            after_good(regular("big.bin", b"b" * 2048)),
            TarCaps(max_member_bytes=1024),
        ),
        "header-only-ten-gib": HostileCase(
            header_only("big.bin", TEN_GIB), frozenset({"member_too_large", "unreadable"})
        ),
        "pax-size-ten-gib": refused(
            "member_too_large", pax_claims("p.bin", b"x" * 10, str(TEN_GIB))
        ),
        "pax-size-past-the-end": refused("unreadable", pax_claims("p.bin", b"x" * 10, "100000")),
        "pax-size-short": refused("unreadable", pax_claims("p.bin", b"x" * 2048, "1")),
        "negative-size": refused("unreadable", header_only("neg.bin", -5)),
        "negative-size-clean-tail": refused("unreadable", header_only("neg.bin", -5, b"\0" * 1024)),
        "sparse-pax-1-0": refused("bad_type", pax_sparse("sparse.bin", 100)),
        "pax-global-size-negative": refused(
            "bad_pax",
            pax_global({"size": "-1000000000"}, regular(FIRST_NAME), regular("a"), regular("b")),
        ),
        "pax-global-path": refused(
            "bad_pax", pax_global({"path": canary}, regular(FIRST_NAME), regular("a"))
        ),
        "pax-global-mid-stream": refused(
            "bad_pax", global_between({"size": "-5"}, regular(FIRST_NAME), regular("a"))
        ),
        "pax-realsize-negative": refused(
            "negative_size",
            pax_archive(
                regular(FIRST_NAME),
                pax_records("neg.bin", b"x" * 10, {"GNU.sparse.realsize": "-5"}),
            ),
        ),
        "pax-realsize-into-next-header": refused(
            "unreadable",
            pax_archive(
                regular(FIRST_NAME),
                pax_records("long.bin", b"x" * 10, {"GNU.sparse.realsize": "1500"}),
                regular("next.bin"),
            ),
        ),
        "gzip": refused("unreadable", gzip.compress(after_good())),
        "empty-input": refused("unreadable", b""),
        "not-a-tar": refused("unreadable", b"this is not a tar archive" * 100),
        "cut-in-the-data": refused(
            "unreadable", after_good(regular("a", b"y" * 900))[: 4 * BLOCK + 100]
        ),
        "garbage-after-members": refused("unreadable", after_good()[: 2 * BLOCK] + b"junk" * 300),
    }
