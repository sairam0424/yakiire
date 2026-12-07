"""The small value types of the rule modules are frozen, slotted and compare as their content says.

The rules return and share these objects, so none of them may change after it is built (a frozen
dataclass) and none carries a dictionary of its own (slots). A type that holds a mapping or a
listing is compared and hashed by identity (`eq=False`): a dictionary cannot be hashed, and two
trees with the same content are still two trees. The flags are not behaviour that any rule test
sees, so they are pinned here, one place for the types of the rule modules.
"""

import dataclasses
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.security.rule_helpers import make_ctx, make_view
from yakiire.security.models import Severity
from yakiire.security.rules import layout
from yakiire.security.rules.instruction import Blob, LoadTimeCommand
from yakiire.security.rules.lines import LineRule
from yakiire.security.rules.view import ScanContext
from yakiire.security.tree import list_tree


@dataclass(frozen=True, slots=True, eq=False)
class Kind:
    """A value type: how to build one from a folder, a field to try to change, and whether two
    instances built the same way are equal (a value) or not (an identity)."""

    make: Callable[[Path], object]
    field: str
    is_value: bool


def _blob(_folder: Path) -> object:
    return Blob(1, 1, "AAAA")


def _command(_folder: Path) -> object:
    return LoadTimeCommand(1, 0, "ls", fenced=False)


def _spec(_folder: Path) -> object:
    return layout._Spec("SCAN-AST-001", Severity.HIGH, 1.0, "config")


def _line_rule(_folder: Path) -> object:
    return LineRule("SCAN-INJ-005", "WS_PAD_H", Severity.MEDIUM, 0.7)


def _view(_folder: Path) -> object:
    return make_view("text")


def _context(_folder: Path) -> object:
    return make_ctx()


def _tree(folder: Path) -> object:
    return layout._Tree(list_tree(folder), {}, {}, folder, make_ctx())


KINDS = (
    pytest.param(Kind(_blob, "line", True), id="Blob"),
    pytest.param(Kind(_command, "text", True), id="LoadTimeCommand"),
    pytest.param(Kind(_spec, "rule_id", True), id="layout-spec"),
    pytest.param(Kind(_tree, "root", False), id="layout-tree"),
    pytest.param(Kind(_line_rule, "note", True), id="LineRule"),
    pytest.param(Kind(_view, "rel", True), id="FileView"),
    pytest.param(Kind(_context, "kind", False), id="ScanContext"),
)


@pytest.mark.parametrize("kind", KINDS)
def test_an_instance_cannot_be_changed(kind: Kind, tmp_path: Path) -> None:
    instance = kind.make(tmp_path)
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(instance, kind.field, "other")


@pytest.mark.parametrize("kind", KINDS)
def test_an_instance_has_no_dictionary_of_its_own(kind: Kind, tmp_path: Path) -> None:
    assert not hasattr(kind.make(tmp_path), "__dict__")


@pytest.mark.parametrize("kind", KINDS)
def test_two_instances_built_the_same_way_are_equal_only_for_a_value(
    kind: Kind, tmp_path: Path
) -> None:
    first, second = kind.make(tmp_path), kind.make(tmp_path)
    assert (first == second) is kind.is_value
    assert first == first


def test_a_tree_holding_mappings_can_be_hashed_by_identity(tmp_path: Path) -> None:
    tree = _tree(tmp_path)
    assert hash(tree) == hash(tree)


def test_two_contexts_made_of_the_same_parts_are_still_two_contexts() -> None:
    context = make_ctx()
    twin = ScanContext(context.opts, context.deadline, context.kind)
    assert twin != context
    assert hash(context) == hash(context)
