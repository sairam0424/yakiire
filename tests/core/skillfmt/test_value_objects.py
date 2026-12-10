"""The value objects of discovery and of the tree are frozen and slotted (house style).

A frozen object cannot be changed after it is made and a slotted one carries no dictionary of
attributes, so neither can be changed by accident or grow a field nobody declared. The listing of a
folder is compared by identity (two listings of one folder are two listings) and keeps its lookup
sets out of its printed form. The classes are asked about their own declaration, so the check does
not depend on how an object is built.
"""

import dataclasses
from pathlib import Path
from typing import Any

import pytest

import yakiire.core.skillfmt.discovery as discovery_module
from tests.support.trees import write_tree
from yakiire.core.skillfmt.tree import (
    LinkResolution,
    ReadBudget,
    SkillTree,
    TreeFile,
    TreeLink,
    build_tree,
)

VALUE_CLASSES = [
    TreeFile,
    TreeLink,
    SkillTree,
    LinkResolution,
    discovery_module._Folder,
    discovery_module._Reached,
]


@pytest.mark.parametrize("cls", VALUE_CLASSES, ids=lambda cls: cls.__name__)
def test_a_value_class_is_declared_frozen_and_slotted(cls: Any) -> None:
    assert dataclasses.is_dataclass(cls)
    assert vars(cls)["__dataclass_params__"].frozen is True
    assert "__slots__" in vars(cls)


def test_a_listing_and_a_budget_carry_no_dictionary_of_attributes(tmp_path: Path) -> None:
    folder = write_tree(tmp_path / "skill", {"a.txt": b"x"})
    tree = build_tree(folder)
    assert not hasattr(tree, "__dict__")
    assert not hasattr(tree.files[0], "__dict__")
    assert not hasattr(ReadBudget(), "__dict__")


def test_two_listings_of_one_folder_are_not_equal_and_the_lookup_sets_are_not_printed(
    tmp_path: Path,
) -> None:
    folder = write_tree(tmp_path / "skill", {"a.txt": b"x"})
    first, second = build_tree(folder), build_tree(folder)
    assert first != second
    assert "_file_rels" not in repr(first)
    assert "_dir_rels" not in repr(first)
