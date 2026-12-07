"""The skipped `.git` folder never hides that the tree went past its cap (S01 7, fix round).

The walk lists a folder only as far as the cap allows plus one entry: that one more says the folder
is too big. A `.git` folder is skipped, and the skipped one used to use up a slot of that pull, so
the probe entry was never seen and a folder over the cap was reported whole. The file system lists
a folder in an order of its own, so each test here fixes the order the listing comes in (the same
real entries, only moved) to put the `.git` first, last or in between.
"""

import os
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path

import pytest

import yakiire.core.skillfmt.tree as tree_module
from tests.core.skillfmt.walk_helpers import link
from tests.support.adversarial import fake_os
from tests.support.trees import write_tree
from yakiire.core.skillfmt.tree import TREE_ENTRY_CAP, build_tree

CAP = 5
GIT = ".git"
POSITIONS = range(CAP + 2)  # before the first entry ... after the last of CAP + 1 others

type Listing = Callable[[str], AbstractContextManager[Iterator[os.DirEntry[str]]]]


def _git_at(position: int) -> Callable[[list[os.DirEntry[str]]], list[os.DirEntry[str]]]:
    """An ordering that lists the others by name and puts `.git` at `position` among them."""

    def order(entries: list[os.DirEntry[str]]) -> list[os.DirEntry[str]]:
        git = [entry for entry in entries if entry.name == GIT]
        others = sorted((entry for entry in entries if entry.name != GIT), key=lambda e: e.name)
        return [*others[:position], *git, *others[position:]]

    return order


def _listing(position: int, pulled: list[str] | None = None) -> Listing:
    """A scandir that gives the real entries with `.git` at `position`, noting what is pulled."""
    order = _git_at(position)

    def counted(entries: list[os.DirEntry[str]]) -> Iterator[os.DirEntry[str]]:
        for entry in order(entries):
            if pulled is not None:
                pulled.append(entry.name)
            yield entry

    @contextmanager
    def scandir(path: str) -> Iterator[Iterator[os.DirEntry[str]]]:
        with os.scandir(path) as scanner:
            entries = list(scanner)
        yield counted(entries)

    return scandir


def _with_git(tmp_path: Path, count: int) -> Path:
    """A folder of `count` empty files and a `.git` folder that holds a file."""
    files = {f"f{index:03d}.txt": b"" for index in range(count)}
    return write_tree(tmp_path / "skill", {f"{GIT}/HEAD": b"ref", **files})


def _names(count: int) -> list[str]:
    return [f"f{index:03d}.txt" for index in range(count)]


@pytest.mark.parametrize("position", POSITIONS)
def test_a_folder_one_entry_over_the_cap_is_truncated_wherever_the_git_folder_is_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, position: int
) -> None:
    folder = _with_git(tmp_path, CAP + 1)
    monkeypatch.setattr(tree_module, "os", fake_os(scandir=_listing(position)))
    tree = build_tree(folder, entry_cap=CAP)
    assert tree.truncated is True
    assert [file.rel for file in tree.files] == _names(CAP)
    assert tree.dirs == ()


@pytest.mark.parametrize("position", POSITIONS)
def test_a_skipped_git_folder_does_not_count_against_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, position: int
) -> None:
    folder = _with_git(tmp_path, CAP)
    monkeypatch.setattr(tree_module, "os", fake_os(scandir=_listing(position)))
    tree = build_tree(folder, entry_cap=CAP)
    assert tree.truncated is False
    assert [file.rel for file in tree.files] == _names(CAP)
    assert tree.dirs == ()


@pytest.mark.parametrize("position", [0, 2, CAP + 1])
def test_a_git_folder_below_the_top_does_not_hide_the_truncation_either(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, position: int
) -> None:
    cap = 6  # the top file, the folder `sub`, and four of the five files in it
    files = {f"sub/{name}": b"" for name in _names(5)}
    folder = write_tree(tmp_path / "skill", {"top.txt": b"", f"sub/{GIT}/HEAD": b"ref", **files})
    monkeypatch.setattr(tree_module, "os", fake_os(scandir=_listing(position)))
    tree = build_tree(folder, entry_cap=cap)
    assert tree.truncated is True
    assert [file.rel for file in tree.files] == ["sub/" + name for name in _names(4)] + ["top.txt"]
    assert tree.dirs == ("sub",)


@pytest.mark.parametrize("position", [0, 2, CAP + 1])
def test_a_git_folder_below_the_top_does_not_count_against_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, position: int
) -> None:
    cap = 6  # the top file, the folder `sub`, and four files in it: exactly the cap
    files = {f"sub/{name}": b"" for name in _names(4)}
    folder = write_tree(tmp_path / "skill", {"top.txt": b"", f"sub/{GIT}/HEAD": b"ref", **files})
    monkeypatch.setattr(tree_module, "os", fake_os(scandir=_listing(position)))
    tree = build_tree(folder, entry_cap=cap)
    assert tree.truncated is False
    assert len(tree.files) == 5
    assert tree.dirs == ("sub",)


@pytest.mark.parametrize("position", [0, CAP + 1])
def test_a_git_file_is_not_skipped_and_counts_against_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, position: int
) -> None:
    files = {GIT: b"gitdir: ../elsewhere\n", **{name: b"" for name in _names(CAP)}}
    folder = write_tree(tmp_path / "skill", files)
    monkeypatch.setattr(tree_module, "os", fake_os(scandir=_listing(position)))
    tree = build_tree(folder, entry_cap=CAP)
    assert tree.truncated is True
    assert [file.rel for file in tree.files] == [GIT, *_names(CAP - 1)]


@pytest.mark.parametrize("position", [0, CAP + 1])
def test_a_git_link_is_not_skipped_and_counts_against_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, position: int
) -> None:
    folder = write_tree(tmp_path / "skill", {name: b"" for name in _names(CAP)})
    link(folder / GIT, "f000.txt")
    monkeypatch.setattr(tree_module, "os", fake_os(scandir=_listing(position)))
    tree = build_tree(folder, entry_cap=CAP)
    assert tree.truncated is True
    assert [entry.rel for entry in tree.symlinks] == [GIT]
    assert [file.rel for file in tree.files] == _names(CAP - 1)


def test_a_folder_far_over_the_cap_with_a_git_folder_is_still_not_listed_in_full(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = _with_git(tmp_path, 60)
    pulled: list[str] = []
    monkeypatch.setattr(tree_module, "os", fake_os(scandir=_listing(0, pulled)))
    tree = build_tree(folder, entry_cap=CAP)
    assert tree.truncated is True
    assert len(tree.files) == CAP
    # the skipped `.git`, the cap, and the one more that says the folder is too big: no more
    assert pulled == [GIT, *_names(CAP + 1)]


def test_the_real_listing_order_gives_the_same_answer_with_a_git_folder(tmp_path: Path) -> None:
    over = build_tree(_with_git(tmp_path, CAP + 1), entry_cap=CAP)
    assert (over.truncated, len(over.files)) == (True, CAP)
    exact = build_tree(_with_git(tmp_path / "again", CAP), entry_cap=CAP)
    assert (exact.truncated, len(exact.files)) == (False, CAP)


def test_a_real_folder_over_the_default_cap_with_a_git_folder_is_truncated(tmp_path: Path) -> None:
    tree = build_tree(_with_git(tmp_path, TREE_ENTRY_CAP + 1))
    assert tree.truncated is True
    assert len(tree.files) == TREE_ENTRY_CAP
    assert build_tree(_with_git(tmp_path / "exact", TREE_ENTRY_CAP)).truncated is False


def test_a_git_link_to_a_folder_is_a_link_and_is_not_skipped(tmp_path: Path) -> None:
    folder = write_tree(tmp_path / "skill", {"real/f.txt": b""})
    link(folder / GIT, "real")
    tree = build_tree(folder)
    assert [(entry.rel, entry.status) for entry in tree.symlinks] == [(GIT, "inside")]
    assert tree.dirs == ("real",)
    assert [file.rel for file in tree.files] == ["real/f.txt"]
