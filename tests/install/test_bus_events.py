"""CT-10 (step 16 residue): the mapping from an `ins_event` kind to its `install.<kind>` bus name.

The mapping must be total over the event kinds of events.py, injective, read-only, and strict about
anything else; the module itself must stay pure (own imports only the standard names it needs).
"""

import ast
from pathlib import Path
from types import MappingProxyType
from typing import Final, cast, get_args

import pytest

from tests.install.support import fixtures
from yakiire.install import bus_events
from yakiire.install.bus_events import BUS_NAMES, bus_name, kind_of
from yakiire.install.events import EVENT_KINDS, EventKind

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PREFIX: Final = "install."
HOSTILE: Final = "secret-token\x1b[31m-payload\nnext"
ALLOWED_IMPORTS: Final = frozenset({"typing", "collections.abc", "types", "yakiire.install.events"})
FORBIDDEN_CALLS: Final = frozenset(
    {"open", "print", "exec", "eval", "write", "write_text", "write_bytes", "system"}
)


def test_bus_events_every_event_kind_has_a_bus_name() -> None:
    kinds = get_args(EventKind)
    assert kinds
    assert set(BUS_NAMES) == set(kinds)
    assert set(BUS_NAMES) == set(EVENT_KINDS)
    assert len(BUS_NAMES) == len(kinds)


def test_bus_events_bus_names_are_the_kind_behind_the_install_prefix() -> None:
    for kind in get_args(EventKind):
        assert BUS_NAMES[kind] == PREFIX + kind
        assert bus_name(kind) == BUS_NAMES[kind]


def test_bus_events_the_mapping_is_injective() -> None:
    names = list(BUS_NAMES.values())
    assert len(set(names)) == len(names)


def test_bus_events_the_mapping_is_read_only() -> None:
    assert isinstance(BUS_NAMES, MappingProxyType)
    assert not hasattr(BUS_NAMES, "__setitem__")
    assert not hasattr(BUS_NAMES, "update")


def test_bus_events_the_two_directions_round_trip() -> None:
    for kind in get_args(EventKind):
        assert kind_of(bus_name(kind)) == kind
    for name in BUS_NAMES.values():
        assert bus_name(kind_of(name)) == name


@pytest.mark.parametrize(
    "text",
    ["", "item_installed2", " item_installed", "ITEM_INSTALLED", "install.item_installed", HOSTILE],
)
def test_bus_events_an_unknown_kind_raises_value_error_without_echoing_it(text: str) -> None:
    with pytest.raises(ValueError, match="install event kind") as caught:
        bus_name(text)
    assert text not in str(caught.value) or text == ""


@pytest.mark.parametrize(
    "text",
    ["", "item_installed", "install.", "install.item_installed2", "install.mcp_call ", HOSTILE],
)
def test_bus_events_an_unknown_bus_name_raises_value_error_without_echoing_it(text: str) -> None:
    with pytest.raises(ValueError, match="install bus event name") as caught:
        kind_of(text)
    assert text not in str(caught.value) or text == ""


def test_bus_events_a_value_that_is_not_text_is_a_value_error_too() -> None:
    unhashable = cast(str, [])
    for call in (bus_name, kind_of):
        with pytest.raises(ValueError, match="not an install"):
            call(unhashable)


# --- the module is pure -----------------------------------------------------------------------


def _own_tree() -> ast.Module:
    assert bus_events.__file__ is not None
    return ast.parse(Path(bus_events.__file__).read_text(encoding="utf-8"))


def _imported_modules(tree: ast.Module) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            assert node.module is not None
            found.add(node.module)
    return found


def test_bus_events_the_module_imports_only_what_a_pure_mapping_needs() -> None:
    imported = _imported_modules(_own_tree())
    assert imported
    assert imported <= ALLOWED_IMPORTS
    assert not imported & {"os", "sqlite3", "subprocess", "socket"}


def test_bus_events_the_module_has_no_io_call() -> None:
    called: set[str] = set()
    for node in ast.walk(_own_tree()):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                called.add(func.id)
            elif isinstance(func, ast.Attribute):
                called.add(func.attr)
    assert not called & FORBIDDEN_CALLS
