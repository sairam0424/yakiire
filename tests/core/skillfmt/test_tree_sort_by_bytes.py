"""The four lists of a tree are sorted by the bytes of the path, not by its characters (S01 7).

The byte order is the one the folder hash uses. The two orders agree on every name that is valid
text, and part ways on a name the file system holds as bytes that are not UTF-8: Python reads such a
byte as a lone surrogate, which sorts after `é` as a character and before it as a byte. A macOS disk
refuses to hold such a name, so the entries here are made up: a scandir that lists them in the order
a sort by characters would keep, for each kind of entry the tree records.
"""

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest

import yakiire.core.skillfmt.tree as tree_module
from tests.support.adversarial import fake_os
from tests.support.trees import write_tree
from yakiire.core.skillfmt.tree import SkillTree, build_tree

ACCENTED = "é"  # the bytes 0xC3 0xA9
UNDECODABLE = "\udc80"  # the byte 0x80, which is not UTF-8 on its own
BY_CHARACTERS = [ACCENTED, UNDECODABLE]
BY_BYTES = [UNDECODABLE, ACCENTED]
LINK_TARGET = "inside"
KINDS = {
    "files": stat.S_IFREG,
    "dirs": stat.S_IFDIR,
    "symlinks": stat.S_IFLNK,
    "special": stat.S_IFIFO,
}


@dataclass(frozen=True, slots=True)
class _Entry:
    """The part of an `os.DirEntry` the walk asks for."""

    name: str
    path: str
    mode: int

    def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
        return os.stat_result((self.mode, 0, 0, 1, 0, 0, 0, 0, 0, 0))


def _rels(tree: SkillTree, kind: str) -> list[str]:
    lists = {
        "files": [file.rel for file in tree.files],
        "dirs": list(tree.dirs),
        "symlinks": [link.rel for link in tree.symlinks],
        "special": list(tree.special),
    }
    return lists[kind]


def _walk(skill: Path, monkeypatch: pytest.MonkeyPatch, mode: int) -> SkillTree:
    top = os.path.realpath(skill)
    entries = [_Entry(name, os.path.join(top, name), mode) for name in BY_CHARACTERS]

    @contextmanager
    def scandir(path: str) -> Iterator[Iterator[_Entry]]:
        yield iter(entries if path == top else [])

    monkeypatch.setattr(
        tree_module, "os", fake_os(scandir=scandir, readlink=lambda path: LINK_TARGET)
    )
    return build_tree(skill)


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_every_list_of_the_tree_is_in_byte_order_even_for_a_name_that_is_not_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    skill = write_tree(tmp_path / "skill", {"SKILL.md": b"x"})
    assert sorted(BY_BYTES) == BY_CHARACTERS  # the premise: the two orders differ
    assert _rels(_walk(skill, monkeypatch, KINDS[kind]), kind) == BY_BYTES
