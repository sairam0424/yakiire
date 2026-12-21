"""The loader that adds the wave-2 ledger rows to the two ledgers of `test_docs_ledger.py`.

`tests/contracts/ledger_wave2/loader.py` reads one `_tokens` and one `_numbers` module for each of
the four lanes (s02, s03, s05, s12) and hands their rows for one document to `test_docs_ledger.py`,
which splices them after the rows it already has. What is pinned here:

- a document that no module has rows for gets nothing;
- a module that is not on disk is skipped (it is not an import error), but a lane whose parent
  package or module is on disk and fails on some OTHER missing import is not skipped: it raises;
- a module that is on disk is read, its rows reach the right document only, in the order of the
  modules;
- a module that exposes something else than a mapping of row tuples fails loudly;
- the splice itself, on the source of `test_docs_ledger.py`: each document of each of the two
  dictionaries holds a starred call of the loader with that document's name, so that a dropped
  splice fails here and not only on the day that a lane adds a row for a new paragraph.

The modules that the tests inject are fakes in `sys.modules`; none of them is a real lane module.
"""

import ast
import importlib.machinery
import sys
import types
from collections.abc import Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.ledger_wave2 import s12_numbers, s12_tokens
from tests.contracts.ledger_wave2.loader import (
    NUMBER_MODULES,
    TOKEN_MODULES,
    wave2_numbers,
    wave2_tokens,
)
from tests.contracts.test_docs_ledger_support import Entry, Group, NumberEntry, prose

DOCUMENTS: Final = ("README.md", "CHANGELOG.md", "SECURITY.md")
LANES: Final = ("s02", "s03", "s05", "s12")
LEDGER_TEST: Final = Path(__file__).with_name("test_docs_ledger.py")
FAKE_ONE: Final = "yakiire_fake_ledger_lane_one"
FAKE_TWO: Final = "yakiire_fake_ledger_lane_two"
ABSENT_LANE: Final = "tests.contracts.ledger_wave2.s99_tokens"
ABSENT_PARENT: Final = "yakiire_no_such_package_for_the_ledger.s12_tokens"
BROKEN_PARENT: Final = "yakiire_ledger_lane_with_a_broken_parent"
BROKEN_MODULE_PARENT: Final = "yakiire_ledger_lane_with_a_broken_module"
MISSING_DEPENDENCY: Final = "yakiire_no_such_dependency_xyz"


def entry(anchor: str) -> Entry:
    """A token row whose only content is its anchor."""
    return Entry(anchor, (Group("path", "repo", ("README.md",)),))


def number(window: str) -> NumberEntry:
    """A number row that says nothing about the code."""
    return prose(window, "a figure of the sentence that no code constant stands behind")


def fake_module(name: str, **attributes: object) -> types.ModuleType:
    """A module that `find_spec` finds in `sys.modules`, holding `attributes`."""
    module = types.ModuleType(name)
    module.__spec__ = importlib.machinery.ModuleSpec(name, None)
    module.__dict__.update(attributes)
    return module


def inject(monkeypatch: pytest.MonkeyPatch, *modules: types.ModuleType) -> tuple[str, ...]:
    """Put the fakes into `sys.modules` for one test and return their names, in order."""
    for module in modules:
        monkeypatch.setitem(sys.modules, module.__name__, module)
    return tuple(module.__name__ for module in modules)


# --- the modules of the four lanes ---------------------------------------------------------------


def test_the_default_modules_are_the_four_lanes_each_for_tokens_and_numbers() -> None:
    prefix = "tests.contracts.ledger_wave2."
    assert tuple(f"{prefix}{lane}_tokens" for lane in LANES) == TOKEN_MODULES
    assert tuple(f"{prefix}{lane}_numbers" for lane in LANES) == NUMBER_MODULES


@pytest.mark.parametrize("document", DOCUMENTS)
def test_no_module_at_all_gives_no_rows(document: str) -> None:
    assert wave2_tokens(document, modules=()) == ()
    assert wave2_numbers(document, modules=()) == ()


def test_the_s12_modules_hold_a_tuple_of_rows_for_each_of_the_three_documents() -> None:
    for table in (s12_tokens.TOKENS, s12_numbers.NUMBERS):
        assert isinstance(table, Mapping)
        assert set(table) == set(DOCUMENTS)
        assert all(isinstance(rows, tuple) for rows in table.values())


@pytest.mark.parametrize("document", DOCUMENTS)
def test_the_default_call_carries_every_row_of_the_s12_modules(document: str) -> None:
    assert set(s12_tokens.TOKENS[document]) <= set(wave2_tokens(document))
    assert set(s12_numbers.NUMBERS[document]) <= set(wave2_numbers(document))


def test_a_document_that_is_not_one_of_the_three_gives_no_rows() -> None:
    assert wave2_tokens("NOTES.md") == ()
    assert wave2_numbers("NOTES.md") == ()
    assert wave2_tokens("readme.md") == ()


# --- a module that is not on disk is skipped -----------------------------------------------------


def test_a_module_that_find_spec_cannot_find_is_skipped_not_an_import_error() -> None:
    assert wave2_tokens("README.md", modules=(ABSENT_LANE,)) == ()
    assert wave2_numbers("README.md", modules=(ABSENT_LANE,)) == ()


def test_a_module_whose_parent_package_is_missing_is_skipped_as_well() -> None:
    assert wave2_tokens("README.md", modules=(ABSENT_PARENT,)) == ()


def test_a_parent_package_that_fails_on_another_missing_import_is_not_skipped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    package = tmp_path / BROKEN_PARENT
    package.mkdir()
    (package / "__init__.py").write_text(f"import {MISSING_DEPENDENCY}\n", encoding="utf-8")
    (package / "s12_tokens.py").write_text("TOKENS = {}\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    with pytest.raises(ModuleNotFoundError) as caught:
        wave2_tokens("README.md", modules=(f"{BROKEN_PARENT}.s12_tokens",))
    assert caught.value.name == MISSING_DEPENDENCY


def test_a_module_that_is_on_disk_and_misses_a_dependency_of_its_own_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    package = tmp_path / BROKEN_MODULE_PARENT
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "s12_tokens.py").write_text(f"import {MISSING_DEPENDENCY}\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    with pytest.raises(ModuleNotFoundError) as caught:
        wave2_tokens("README.md", modules=(f"{BROKEN_MODULE_PARENT}.s12_tokens",))
    assert caught.value.name == MISSING_DEPENDENCY


def test_an_absent_module_does_not_hide_a_present_one(monkeypatch: pytest.MonkeyPatch) -> None:
    row = entry("`yakiire scan skill`")
    module = fake_module(FAKE_ONE, TOKENS={"README.md": (row,)})
    names = inject(monkeypatch, module)
    assert wave2_tokens("README.md", modules=(ABSENT_LANE, *names, ABSENT_PARENT)) == (row,)


# --- a module that is present is read ------------------------------------------------------------


def test_the_tokens_of_a_fake_module_reach_the_right_document_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    readme, changelog = entry("`--output`"), entry("`--record`")
    names = inject(
        monkeypatch,
        fake_module(FAKE_ONE, TOKENS={"README.md": (readme,), "CHANGELOG.md": (changelog,)}),
    )
    assert wave2_tokens("README.md", modules=names) == (readme,)
    assert wave2_tokens("CHANGELOG.md", modules=names) == (changelog,)
    assert wave2_tokens("SECURITY.md", modules=names) == ()
    assert wave2_tokens("NOTES.md", modules=names) == ()
    assert wave2_tokens("changelog.md", modules=names) == ()


def test_the_numbers_of_a_fake_module_reach_the_right_document_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    security = number("fails, writes, and, reads")
    names = inject(monkeypatch, fake_module(FAKE_ONE, NUMBERS={"SECURITY.md": (security,)}))
    assert wave2_numbers("SECURITY.md", modules=names) == (security,)
    assert wave2_numbers("README.md", modules=names) == ()
    assert wave2_numbers("CHANGELOG.md", modules=names) == ()


def test_rows_come_in_the_order_of_the_modules_and_of_each_module(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first, second, third = entry("`--tier`"), entry("`--home`"), entry("`--baseline`")
    names = inject(
        monkeypatch,
        fake_module(FAKE_ONE, TOKENS={"README.md": (first, second)}),
        fake_module(FAKE_TWO, TOKENS={"README.md": (third,)}),
    )
    assert wave2_tokens("README.md", modules=names) == (first, second, third)
    assert wave2_tokens("README.md", modules=tuple(reversed(names))) == (third, first, second)


def test_a_module_without_a_key_for_the_document_gives_no_rows_for_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    names = inject(monkeypatch, fake_module(FAKE_ONE, TOKENS={}, NUMBERS={}))
    assert wave2_tokens("README.md", modules=names) == ()
    assert wave2_numbers("README.md", modules=names) == ()


def test_the_result_is_a_tuple_even_when_a_module_holds_its_rows_in_a_tuple_of_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    names = inject(
        monkeypatch, fake_module(FAKE_ONE, TOKENS={"README.md": (entry("`--skillspector`"),)})
    )
    assert type(wave2_tokens("README.md", modules=names)) is tuple


# --- a module that is wrong fails loudly ---------------------------------------------------------


def test_a_module_that_lacks_the_table_raises_and_names_the_module(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    names = inject(monkeypatch, fake_module(FAKE_ONE))
    with pytest.raises(AttributeError, match=FAKE_ONE):
        wave2_tokens("README.md", modules=names)
    with pytest.raises(AttributeError, match=FAKE_ONE):
        wave2_numbers("README.md", modules=names)


def test_a_table_that_is_not_a_mapping_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    names = inject(monkeypatch, fake_module(FAKE_ONE, TOKENS=(entry("`--tier`"),)))
    with pytest.raises(TypeError, match=FAKE_ONE):
        wave2_tokens("README.md", modules=names)


def test_rows_that_are_not_the_row_type_of_the_ledger_raise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    names = inject(
        monkeypatch,
        fake_module(FAKE_ONE, TOKENS={"README.md": (number("a, b, c, d"),)}),
    )
    with pytest.raises(TypeError, match=FAKE_ONE):
        wave2_tokens("README.md", modules=names)


def test_rows_in_a_list_are_refused_so_that_a_ledger_cannot_be_changed_from_outside(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    names = inject(monkeypatch, fake_module(FAKE_ONE, TOKENS={"README.md": [entry("`--tier`")]}))
    with pytest.raises(TypeError, match=FAKE_ONE):
        wave2_tokens("README.md", modules=names)


# --- the splice in test_docs_ledger.py -----------------------------------------------------------


def splice_name(node: ast.expr) -> str | None:
    """`wave2_tokens(README.md)` for the starred call `*wave2_tokens("README.md")`, else None."""
    if not isinstance(node, ast.Starred) or not isinstance(node.value, ast.Call):
        return None
    call = node.value
    if not isinstance(call.func, ast.Name) or len(call.args) != 1:
        return None
    argument = call.args[0]
    if not isinstance(argument, ast.Constant) or not isinstance(argument.value, str):
        return None
    return f"{call.func.id}({argument.value})"


def spliced_calls(table_name: str) -> dict[str, set[str]]:
    """For each document key of the dict literal `table_name`: the loader calls starred into it."""
    tree = ast.parse(LEDGER_TEST.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.AnnAssign | ast.Assign):
            continue
        targets = [node.target] if isinstance(node, ast.AnnAssign) else node.targets
        if not any(isinstance(t, ast.Name) and t.id == table_name for t in targets):
            continue
        assert isinstance(node.value, ast.Dict)
        found: dict[str, set[str]] = {}
        for key, value in zip(node.value.keys, node.value.values, strict=True):
            assert isinstance(key, ast.Constant) and isinstance(key.value, str)
            assert isinstance(value, ast.Tuple)
            names = (splice_name(element) for element in value.elts)
            found[key.value] = {name for name in names if name is not None}
        return found
    pytest.fail(f"{LEDGER_TEST.name} has no assignment to {table_name}")


@pytest.mark.parametrize("document", DOCUMENTS)
def test_each_document_of_the_number_ledger_splices_the_wave2_numbers(document: str) -> None:
    assert f"wave2_numbers({document})" in spliced_calls("NUMBERS")[document]


@pytest.mark.parametrize("document", DOCUMENTS)
def test_each_document_of_the_token_ledger_splices_the_wave2_tokens(document: str) -> None:
    assert f"wave2_tokens({document})" in spliced_calls("TOKENS")[document]
