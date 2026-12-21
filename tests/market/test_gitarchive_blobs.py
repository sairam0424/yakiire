"""`extract_tar` checks of object ids and of implied folders, on synthetic tars built in memory.

What is pinned here:

- With `expected_blobs` (path to object id, as `ls-tree` prints them) a file is accepted only when
  `blob <size> NUL <bytes>` hashes to its id, a link only when its target does, whether the id has
  40 hex digits (SHA-1) or 64 (SHA-256); the names must be exactly the keys; an id of another
  length is an unreadable tree listing. The ids are literals made by `git hash-object`.
- A file's path implies its parent folders, and those are keyed like names: two spellings of one
  folder on a case-insensitive or normalizing filesystem (`A/x.md` and `a/y.md`) are refused, also
  when only one of them is a directory member, while one spelling used twice is fine.
- A refusal leaves `dest` absent.
"""

import io
import tarfile
from collections.abc import Mapping
from pathlib import Path

import pytest

from tests.market.support import fixtures
from yakiire.market.errors import GitError
from yakiire.market.git_port import ArchiveCaps, ArchiveResult
from yakiire.market.gitarchive import extract_tar

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

REG = tarfile.REGTYPE
DIR = tarfile.DIRTYPE
SYM = tarfile.SYMTYPE
PLAIN_MODE = 0o644
HELLO = b"hello\n"
# `printf 'hello\n' | git hash-object --stdin` in a SHA-1 and in a SHA-256 repository, and
# `printf 'a.txt' | git hash-object --stdin` (the object of a link that points at a.txt).
HELLO_SHA1 = "ce013625030ba8dba906f756967f9e9ca394464a"
HELLO_SHA256 = "2cf8d83d9ee29543b34a87727421fdecb7e3f3a183d337639025de576db9ebb4"
LINK_TARGET_SHA1 = "8d14cbf983b3fad683171c9418998d9f68340823"
DIFFERS = "archive differs from tree"
CONFLICT = "duplicate or conflicting member name"
UNREADABLE_TREE = "unreadable tree listing"


def tar_of(*members: tuple[str, bytes, bytes]) -> bytes:
    """A pax tar of `(name, type, payload)` members: the data of a file or the target of a link."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, kind, payload in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.mode = PLAIN_MODE
            if kind == REG:
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            else:
                info.linkname = payload.decode()
                archive.addfile(info)
    return buffer.getvalue()


def refused_with(
    data: bytes, dest: Path, expected_blobs: Mapping[str, str] | None = None
) -> GitError:
    """The GitError for these bytes; `dest` must not exist afterwards."""
    with pytest.raises(GitError) as raised:
        extract_tar(data, dest, ArchiveCaps(), expected_blobs=expected_blobs)
    assert not dest.exists()
    return raised.value


# --- object ids ---------------------------------------------------------------------------------


def test_a_file_and_a_link_that_hash_to_their_ids_are_extracted(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    data = tar_of(("a.txt", REG, HELLO), ("link", SYM, b"a.txt"))
    expected = {"a.txt": HELLO_SHA1, "link": LINK_TARGET_SHA1}
    result = extract_tar(data, dest, ArchiveCaps(), expected_blobs=expected)
    assert result == ArchiveResult(files=1, bytes=len(HELLO), symlinks=("link",))
    assert (dest / "a.txt").read_bytes() == HELLO
    assert not (dest / "link").is_symlink()


def test_a_sha256_object_id_is_checked_with_sha256(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    data = tar_of(("a.txt", REG, HELLO))
    result = extract_tar(data, dest, ArchiveCaps(), expected_blobs={"a.txt": HELLO_SHA256})
    assert result.files == 1
    wrong = tmp_path / "wrong"
    other = tar_of(("a.txt", REG, b"hullo\n"))
    assert refused_with(other, wrong, {"a.txt": HELLO_SHA256}).detail == DIFFERS


@pytest.mark.parametrize(
    ("members", "expected"),
    [
        ((("a.txt", REG, b"hullo\n"),), {"a.txt": HELLO_SHA1}),
        ((("a.txt", REG, b"hello"),), {"a.txt": HELLO_SHA1}),
        (
            (("a.txt", REG, HELLO), ("link", SYM, b"b.txt")),
            {"a.txt": HELLO_SHA1, "link": LINK_TARGET_SHA1},
        ),
        ((("a.txt", REG, HELLO),), {"a.txt": LINK_TARGET_SHA1}),
    ],
    ids=["other-bytes", "other-size", "other-link-target", "other-id"],
)
def test_content_that_does_not_hash_to_its_id_is_refused(
    tmp_path: Path, members: tuple[tuple[str, bytes, bytes], ...], expected: Mapping[str, str]
) -> None:
    error = refused_with(tar_of(*members), tmp_path / "out", expected)
    assert str(error) == "git archive failed (exit 0)"
    assert error.detail == DIFFERS


@pytest.mark.parametrize(
    "expected",
    [
        {"a.txt": HELLO_SHA1, "extra.txt": HELLO_SHA1},
        {"b.txt": HELLO_SHA1},
        {},
    ],
    ids=["a-name-is-missing-from-the-tar", "another-name", "an-empty-listing"],
)
def test_names_that_differ_from_the_listing_are_refused(
    tmp_path: Path, expected: Mapping[str, str]
) -> None:
    error = refused_with(tar_of(("a.txt", REG, HELLO)), tmp_path / "out", expected)
    assert error.detail == DIFFERS


def test_an_id_of_an_unknown_length_is_an_unreadable_tree(tmp_path: Path) -> None:
    error = refused_with(tar_of(("a.txt", REG, HELLO)), tmp_path / "out", {"a.txt": "abc123"})
    assert error.detail == UNREADABLE_TREE


# --- folders that a path only implies -----------------------------------------------------------


@pytest.mark.parametrize(
    "names",
    [
        ("A/x.md", "a/y.md"),
        ("d/A/x.md", "d/a/y.md"),
        ("\u00e9/x.md", "e\u0301/y.md"),
    ],
    ids=["case", "nested-case", "normalization"],
)
def test_two_spellings_of_an_implied_folder_are_refused(
    tmp_path: Path, names: tuple[str, str]
) -> None:
    data = tar_of(*[(name, REG, b"1") for name in names])
    assert refused_with(data, tmp_path / "out").detail == CONFLICT


def test_a_folder_member_and_a_differently_spelled_implied_folder_are_refused(
    tmp_path: Path,
) -> None:
    data = tar_of(("A", DIR, b""), ("a/y.md", REG, b"1"))
    assert refused_with(data, tmp_path / "out").detail == CONFLICT


def test_an_implied_folder_spelled_the_same_way_is_not_refused(tmp_path: Path) -> None:
    dest = tmp_path / "out"
    data = tar_of(
        ("A/x.md", REG, b"1"), ("A/y.md", REG, b"2"), ("A", DIR, b""), ("B/z.md", REG, b"3")
    )
    result = extract_tar(data, dest, ArchiveCaps())
    assert result.files == 3
    assert sorted(path.name for path in dest.iterdir()) == ["A", "B"]
