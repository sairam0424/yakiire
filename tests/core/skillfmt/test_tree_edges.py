"""The small decisions of the tree walk and of the capped reader, each pinned on its own (S01 7).

The words of the read errors and of the budget error, what a spent budget counts down to, how far
into a folder the walk reads when the cap is nearly used up, and that a path that climbs out of the
tree is refused with its own text.
"""

import os
from pathlib import Path
from typing import Any

import pytest

import yakiire.core.skillfmt.tree as tree_module
from tests.core.skillfmt.link_graph_helpers import pull_log
from tests.support.adversarial import fake_os
from tests.support.trees import write_tree
from yakiire.core import safeio
from yakiire.core.safeio import UnsafeFile
from yakiire.core.skillfmt.errors import SkillIOError
from yakiire.core.skillfmt.tree import ReadBudget, build_tree, read_text

GROWN = b"x" * 5000
CAP = 5
WIDE_ENTRIES = 30  # more than the cap


def test_a_file_that_changed_gives_the_whole_sentence_with_the_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = write_tree(tmp_path / "skill", {"moving.txt": b"four"})
    real_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        (skill / "moving.txt").write_bytes(GROWN)
        return info

    monkeypatch.setattr(safeio, "os", fake_os(fstat=fstat))
    with pytest.raises(SkillIOError) as caught:
        read_text(skill, "moving.txt")
    path = (skill / "moving.txt").resolve()
    assert str(caught.value) == f"cannot read {path}: the file changed while it was being read"


def test_a_refusal_that_has_no_system_text_is_called_a_file_that_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = write_tree(tmp_path / "skill", {"a.txt": b"x"})

    def refuse(path: str | os.PathLike[str], **kwargs: Any) -> bytes:
        raise UnsafeFile("unreadable", os.fspath(path))

    monkeypatch.setattr(tree_module, "read_untrusted_bytes", refuse)
    with pytest.raises(SkillIOError) as caught:
        read_text(skill, "a.txt")
    assert caught.value.reason == "the file cannot be read"


def test_a_negative_budget_is_refused_with_both_numbers_in_the_message() -> None:
    with pytest.raises(ValueError) as caught:
        ReadBudget(max_bytes=-1, max_files=3)
    assert str(caught.value) == "a read budget must not be negative, got -1 bytes and 3 files"


def test_a_budget_that_is_overspent_counts_down_to_zero_and_no_further() -> None:
    budget = ReadBudget(max_bytes=5, max_files=1)
    budget.charge(10)
    budget.charge(10)
    assert (budget.bytes_left, budget.files_left) == (0, 0)


def test_a_path_that_climbs_out_of_the_tree_is_refused_naming_it(tmp_path: Path) -> None:
    skill = write_tree(tmp_path / "skill", {"a.txt": b"x"})
    with pytest.raises(ValueError) as caught:
        read_text(skill, "../a.txt")
    assert str(caught.value) == "not a path inside the tree: '../a.txt'"


def test_a_folder_is_read_only_as_far_as_the_cap_still_allows_plus_one_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_tree(tmp_path / "skill", {f"a/f{n:02d}": b"" for n in range(WIDE_ENTRIES)})
    pulls = pull_log(monkeypatch, tree_module)
    tree = build_tree(root, entry_cap=CAP)
    assert tree.truncated is True
    assert pulls == [1, CAP - 1 + 1]  # the folder `a` is used up by one entry of the cap
