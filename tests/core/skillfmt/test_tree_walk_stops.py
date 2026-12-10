"""Once the tree is truncated the walk stops: no folder that is left is listed any more (S01 7).

Listing one more folder after the cap is reached adds nothing to the tree, but it costs a listing
and can fail on a folder nobody will be told about, so the walk must not do it.
"""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

import yakiire.core.skillfmt.tree as tree_module
from tests.support.adversarial import fake_os
from tests.support.trees import write_tree
from yakiire.core.skillfmt.tree import build_tree

CAP = 3
FOLDERS = 6


def test_the_walk_lists_no_folder_after_the_tree_is_truncated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = write_tree(tmp_path / "skill", {f"d{n}/f.txt": b"" for n in range(FOLDERS)})
    listed: list[str] = []

    @contextmanager
    def scandir(path: str) -> Iterator[Iterator[os.DirEntry[str]]]:
        listed.append(path)
        with os.scandir(path) as scanner:
            yield scanner

    monkeypatch.setattr(tree_module, "os", fake_os(scandir=scandir))
    tree = build_tree(skill, entry_cap=CAP)
    assert tree.truncated is True
    assert listed == [os.path.realpath(skill)]  # only the top folder: its entries filled the cap
