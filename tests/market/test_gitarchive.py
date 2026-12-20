"""`extract_tar` on synthetic tars built in memory, and `archive_output_limit`.

What is pinned here:

- A regular file keeps its owner execute bit (0755 stays 0755, 0644 stays 0644), the `data` filter
  strips set-uid and group and other write bits, and a file that would land outside `dest` (below a
  link that already sits there) is refused, not written.
- A symbolic link member is listed in `ArchiveResult.symlinks` and never created, whatever it
  points at.
- A name with `..`, an absolute name, an empty or `.` segment, a hard link, a device, a fifo, a
  duplicate name and a file that is also a folder are refused with a `GitError`, and `dest` is left
  exactly as it was (empty, or not created).
- The member count cap, the per-file cap and the total cap accept exactly the cap and refuse one
  more; the count includes folders and links.
- Unreadable bytes and a compressed tar are refused; an empty tar is an empty result.
- No error text holds a member name; the exit status of a refusal is 0 and the detail names the
  rule.
- `archive_output_limit` is the formula of contract C9, with literal expected values.
"""

import gzip
import io
import os
import tarfile
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.market.support import fixtures
from yakiire.market.errors import GitError
from yakiire.market.git_port import ArchiveCaps, ArchiveResult
from yakiire.market.gitarchive import archive_output_limit, extract_tar

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

REG = tarfile.REGTYPE
DIR = tarfile.DIRTYPE
SYM = tarfile.SYMTYPE
EXEC_MODE = 0o755
PLAIN_MODE = 0o644
PERMISSION_MASK = 0o7777
SETUID_BIT = 0o4000


@dataclass(frozen=True, slots=True)
class Item:
    """One member of a synthetic tar."""

    name: str
    kind: bytes = REG
    data: bytes = b""
    mode: int = PLAIN_MODE
    linkname: str = ""


def make_tar(items: list[Item]) -> bytes:
    """A plain pax tar of the items, written as given (no name is cleaned up)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for item in items:
            info = tarfile.TarInfo(item.name)
            info.type = item.kind
            info.mode = item.mode
            info.linkname = item.linkname
            if item.kind == REG:
                info.size = len(item.data)
                archive.addfile(info, io.BytesIO(item.data))
            else:
                archive.addfile(info)
    return buffer.getvalue()


def refused(data: bytes, dest: Path, caps: ArchiveCaps | None = None) -> GitError:
    """The GitError `extract_tar` raises for these bytes."""
    with pytest.raises(GitError) as raised:
        extract_tar(data, dest, caps or ArchiveCaps())
    return raised.value


def mode_of(path: Path) -> int:
    return path.lstat().st_mode & PERMISSION_MASK


# --- what is written ---------------------------------------------------------------------------


def test_regular_files_keep_the_owner_execute_bit(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    data = make_tar(
        [
            Item("sub", DIR, mode=EXEC_MODE),
            Item("sub/run.sh", data=b"#!/bin/sh\n", mode=EXEC_MODE),
            Item("sub/plain.txt", data=b"text\n", mode=PLAIN_MODE),
            Item("empty.txt"),
        ]
    )
    result = extract_tar(data, dest, ArchiveCaps())
    assert result == ArchiveResult(files=3, bytes=len(b"#!/bin/sh\n") + len(b"text\n"), symlinks=())
    assert (dest / "sub" / "run.sh").read_bytes() == b"#!/bin/sh\n"
    assert (dest / "sub" / "plain.txt").read_bytes() == b"text\n"
    assert (dest / "empty.txt").read_bytes() == b""
    assert mode_of(dest / "sub" / "run.sh") == EXEC_MODE
    assert mode_of(dest / "sub" / "plain.txt") == PLAIN_MODE
    assert (dest / "sub").is_dir()


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        (0o777, 0o755),
        (0o775, 0o755),
        (0o666, 0o644),
        (0o664, 0o644),
        (0o4755, 0o755),
        (0o2755, 0o755),
        (0o1777, 0o755),
        (0o6666, 0o644),
    ],
)
def test_the_data_filter_strips_write_bits_and_setuid(
    tmp_path: Path, mode: int, expected: int
) -> None:
    dest = tmp_path / "out"
    extract_tar(make_tar([Item("f", data=b"x", mode=mode)]), dest, ArchiveCaps())
    assert mode_of(dest / "f") == expected
    assert mode_of(dest / "f") & SETUID_BIT == 0


def test_a_file_below_a_link_that_sits_in_dest_is_refused_not_written(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    dest = tmp_path / "out"
    dest.mkdir()
    os.symlink(outside, dest / "evil")
    refused(make_tar([Item("evil/x.txt", data=b"payload")]), dest)
    assert list(outside.iterdir()) == []


# --- symbolic links ------------------------------------------------------------------------------


def test_symlink_members_are_listed_and_never_created(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    data = make_tar(
        [
            Item("target.txt", data=b"t"),
            Item("zlink", SYM, linkname="target.txt"),
            Item("alink", SYM, linkname="/etc/passwd"),
            Item("d", DIR),
            Item("d/up", SYM, linkname="../../outside"),
        ]
    )
    result = extract_tar(data, dest, ArchiveCaps())
    assert result.symlinks == ("alink", "d/up", "zlink")
    assert result.files == 1
    assert result.bytes == 1
    for name in result.symlinks:
        assert not os.path.lexists(dest / name)
    assert (dest / "target.txt").read_bytes() == b"t"


# --- refusals leave dest alone ----------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "../evil",
        "a/../../evil",
        "a/../b",
        "..",
        "/abs/evil",
        "/evil",
        "a//b",
        "./a",
        "a/./b",
    ],
)
def test_an_unsafe_name_is_refused_and_dest_stays_empty(tmp_path: Path, name: str) -> None:
    dest = tmp_path / "out"
    dest.mkdir()
    data = make_tar([Item("good-first.txt", data=b"ok"), Item(name, data=b"bad")])
    error = refused(data, dest)
    assert error.detail == "unsafe member name"
    assert list(dest.iterdir()) == []
    assert not (tmp_path / "evil").exists()


@pytest.mark.parametrize(
    "item",
    [
        Item("hard", tarfile.LNKTYPE, linkname="a.txt"),
        Item("dev-char", tarfile.CHRTYPE),
        Item("dev-block", tarfile.BLKTYPE),
        Item("pipe", tarfile.FIFOTYPE),
    ],
    ids=["hard-link", "char-device", "block-device", "fifo"],
)
def test_a_hard_link_device_or_fifo_is_refused(tmp_path: Path, item: Item) -> None:
    dest = tmp_path / "out"
    dest.mkdir()
    error = refused(make_tar([Item("a.txt", data=b"a"), item]), dest)
    assert error.detail == "member type refused"
    assert list(dest.iterdir()) == []


@pytest.mark.parametrize(
    "items",
    [
        [Item("a", data=b"1"), Item("a", data=b"2")],
        [Item("a", data=b"1"), Item("a/b", data=b"2")],
        [Item("a", SYM, linkname="x"), Item("a/b", data=b"2")],
        [Item("a", DIR), Item("a", data=b"1")],
    ],
    ids=["same-file-twice", "file-then-folder", "link-then-folder", "folder-then-file"],
)
def test_a_duplicate_or_conflicting_name_is_refused(tmp_path: Path, items: list[Item]) -> None:
    dest = tmp_path / "out"
    error = refused(make_tar(items), dest)
    assert error.detail == "duplicate or conflicting member name"
    assert not dest.exists()


def test_a_refused_archive_does_not_create_a_missing_dest(tmp_path: Path) -> None:
    dest = tmp_path / "deep" / "out"
    refused(make_tar([Item("ok.txt", data=b"ok"), Item("../x", data=b"x")]), dest)
    assert not dest.exists()
    assert not (tmp_path / "deep").exists()


def test_a_missing_dest_is_created_for_a_good_archive(tmp_path: Path) -> None:
    dest = tmp_path / "deep" / "out"
    extract_tar(make_tar([Item("ok.txt", data=b"ok")]), dest, ArchiveCaps())
    assert (dest / "ok.txt").read_bytes() == b"ok"


# --- caps ---------------------------------------------------------------------------------------


def named_files(count: int, size: int = 1) -> list[Item]:
    return [Item(f"f{index:03d}.txt", data=b"x" * size) for index in range(count)]


@pytest.mark.parametrize("limit", [1, 3, 8])
def test_the_member_cap_accepts_n_and_refuses_n_plus_one(tmp_path: Path, limit: int) -> None:
    caps = ArchiveCaps(max_files=limit)
    result = extract_tar(make_tar(named_files(limit)), tmp_path / "ok", caps)
    assert result.files == limit
    dest = tmp_path / "over"
    error = refused(make_tar(named_files(limit + 1)), dest, caps)
    assert error.detail == "member count over the cap"
    assert not dest.exists()


def test_the_member_cap_counts_folders_and_links(tmp_path: Path) -> None:
    caps = ArchiveCaps(max_files=3)
    mixed = [Item("d", DIR), Item("d/f.txt", data=b"x"), Item("l", SYM, linkname="d/f.txt")]
    assert extract_tar(make_tar(mixed), tmp_path / "ok", caps).files == 1
    over = [*mixed, Item("d/g.txt", data=b"y")]
    assert refused(make_tar(over), tmp_path / "over", caps).detail == "member count over the cap"


@pytest.mark.parametrize("limit", [1, 10, 100])
def test_the_file_cap_accepts_the_cap_and_refuses_one_more(tmp_path: Path, limit: int) -> None:
    caps = ArchiveCaps(max_file_bytes=limit)
    assert extract_tar(make_tar(named_files(1, limit)), tmp_path / "ok", caps).bytes == limit
    dest = tmp_path / "over"
    error = refused(make_tar([*named_files(2), Item("big", data=b"x" * (limit + 1))]), dest, caps)
    assert error.detail == "member over the file size cap"
    assert not dest.exists()


def test_the_total_cap_accepts_the_cap_and_refuses_one_more(tmp_path: Path) -> None:
    caps = ArchiveCaps(max_total_bytes=20)
    exact = [Item("a", data=b"x" * 10), Item("b", data=b"y" * 10)]
    assert extract_tar(make_tar(exact), tmp_path / "ok", caps).bytes == 20
    over = [Item("a", data=b"x" * 10), Item("b", data=b"y" * 11)]
    dest = tmp_path / "over"
    assert refused(make_tar(over), dest, caps).detail == "files over the total size cap"
    assert not dest.exists()


# --- unreadable input -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [b"", b"not a tar file at all" * 100, gzip.compress(make_tar([Item("a", data=b"a")]))],
    ids=["empty-bytes", "garbage", "gzip-compressed"],
)
def test_bytes_that_are_not_a_plain_tar_are_refused(tmp_path: Path, data: bytes) -> None:
    dest = tmp_path / "out"
    error = refused(data, dest)
    assert error.detail == "unreadable archive"
    assert not dest.exists()


def test_an_empty_tar_is_an_empty_result(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    assert extract_tar(make_tar([]), dest, ArchiveCaps()) == ArchiveResult(0, 0, ())
    assert list(dest.iterdir()) == []


# --- error text ---------------------------------------------------------------------------------


def test_no_error_text_holds_a_member_name(tmp_path: Path) -> None:
    name = "secret-member-name/../x"
    error = refused(make_tar([Item(name, data=b"x")]), tmp_path / "out")
    assert str(error) == "git archive failed (exit 0)"
    assert (error.verb, error.returncode) == ("archive", 0)
    assert "secret-member-name" not in f"{error} {error.detail}"


# --- the output limit formula -----------------------------------------------------------------


def test_archive_output_limit_is_total_plus_1024_per_member_and_10240() -> None:
    assert archive_output_limit(ArchiveCaps(max_files=3, max_file_bytes=5, max_total_bytes=7)) == (
        7 + 1024 * 5 + 10240
    )
    assert archive_output_limit(ArchiveCaps()) == 104_857_600 + 1024 * 10_002 + 10_240
    assert archive_output_limit(ArchiveCaps(max_files=0, max_total_bytes=0)) == 2048 + 10240


# --- names that are one file on a case-insensitive or normalizing filesystem -------------------

COMPOSED = "caf\u00e9.md"
DECOMPOSED = "cafe\u0301.md"


@pytest.mark.parametrize(
    "items",
    [
        [Item("A.md", data=b"1"), Item("a.md", data=b"2")],
        [Item("docs", DIR), Item("DOCS", DIR)],
        [Item("sub/X.md", data=b"1"), Item("SUB/x.md", data=b"2")],
        [Item("Name", data=b"1"), Item("name/b", data=b"2")],
        [Item("name", SYM, linkname="x"), Item("NAME", data=b"2")],
        [Item(COMPOSED, data=b"1"), Item(DECOMPOSED, data=b"2")],
        [Item("\u00c9.md", data=b"1"), Item("e\u0301.md", data=b"2")],
        [Item(f"d/{COMPOSED}", data=b"1"), Item(f"D/{DECOMPOSED}", data=b"2")],
    ],
    ids=[
        "case-pair",
        "case-folders",
        "case-in-folder",
        "file-then-folder-by-case",
        "link-then-file-by-case",
        "composed-and-decomposed",
        "upper-composed-and-lower-decomposed",
        "both-in-a-folder",
    ],
)
def test_names_that_are_one_file_on_a_caseless_or_normalizing_filesystem_are_refused(
    tmp_path: Path, items: list[Item]
) -> None:
    dest = tmp_path / "out"
    error = refused(make_tar(items), dest)
    assert error.detail == "duplicate or conflicting member name"
    assert not dest.exists()


def test_names_that_differ_beyond_case_and_normalization_are_accepted(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    data = make_tar(
        [
            Item("x/A.md", data=b"1"),
            Item("y/a.md", data=b"22"),
            Item("A_md", data=b"333"),
            Item(COMPOSED.replace("caf", "cab"), data=b"4444"),
            Item(DECOMPOSED, data=b"55555"),
        ]
    )
    result = extract_tar(data, dest, ArchiveCaps())
    assert (result.files, result.bytes) == (5, 15)


# --- the names the tree listing says the archive must hold -------------------------------------

TREE_ITEMS = [
    Item("sub", DIR, mode=EXEC_MODE),
    Item("sub/a.txt", data=b"a"),
    Item("link", SYM, linkname="sub/a.txt"),
    Item("b.txt", data=b"bb"),
]
TREE_PATHS = frozenset({"sub/a.txt", "link", "b.txt"})


def test_a_tar_that_holds_exactly_the_expected_paths_is_extracted(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    result = extract_tar(make_tar(TREE_ITEMS), dest, ArchiveCaps(), expected_paths=TREE_PATHS)
    assert result == ArchiveResult(files=2, bytes=3, symlinks=("link",))
    assert (dest / "sub" / "a.txt").read_bytes() == b"a"
    assert not (dest / "link").exists() and not (dest / "link").is_symlink()


@pytest.mark.parametrize(
    "expected",
    [
        TREE_PATHS | {"hidden.sh"},
        TREE_PATHS - {"b.txt"},
        TREE_PATHS - {"link"},
        TREE_PATHS | {"sub"},
        frozenset(),
    ],
    ids=[
        "a-path-the-tar-lacks",
        "a-file-the-tree-lacks",
        "a-link-the-tree-lacks",
        "a-folder",
        "none",
    ],
)
def test_a_tar_that_differs_from_the_expected_paths_is_refused(
    tmp_path: Path, expected: frozenset[str]
) -> None:
    dest = tmp_path / "out"
    with pytest.raises(GitError) as raised:
        extract_tar(make_tar(TREE_ITEMS), dest, ArchiveCaps(), expected_paths=expected)
    assert str(raised.value) == "git archive failed (exit 0)"
    assert raised.value.detail == "archive differs from tree"
    assert not dest.exists()


@pytest.mark.parametrize(
    "items",
    [
        [Item("name", data=b"1"), Item("NAME/b", data=b"2")],
        [Item("NAME/b", data=b"2"), Item("name", data=b"1")],
        [Item("d/Name", data=b"1"), Item("D/NAME/b", data=b"2")],
    ],
    ids=["file-then-upper-folder", "upper-folder-then-file", "nested-by-case"],
)
def test_a_file_and_a_folder_with_the_same_name_by_case_are_refused(
    tmp_path: Path, items: list[Item]
) -> None:
    dest = tmp_path / "out"
    error = refused(make_tar(items), dest)
    assert error.detail == "duplicate or conflicting member name"
    assert not dest.exists()
