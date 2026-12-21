"""S12 part 2, wave 1 (unit N7): importing the bridge is free, and the real extension loads late.

`yakiire.supplychain.bridge` fills `ctx.obj` for `scan`. The root callback pays for it on every
`scan` call, so it must cost the standard library and the seam only. What is pinned, in a fresh
interpreter (`python -I`, as IC-13 does, so nothing a test imported can hide a module):

- importing the bridge and calling `context_for(None)` loads none of the modules that hold the
  real work (the extension, the ledger, the store, the outside-scanner adapter, the output writer,
  the baseline reader, the home check), nor `core.proc`, the scanner, the YAML library or a
  database library;
- the factory has not run by then: `context_for` and the lazy value only hold it;
- laziness is real and not an accident of an unused import: the first `prepare` with the real
  factory does load the extension;
- in the source of the bridge, no import of those modules sits at the top level, the runtime
  imports of the top level are the standard library and the seam, and the only function that
  imports from this package is `default_factory`, and only the extension.
"""

import ast
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a_ast import matching_import
from tests.contracts.helpers_a_probe import loaded_modules
from tests.support.paths import SRC

PACKAGE: Final = "yakiire.supplychain"
BRIDGE: Final = f"{PACKAGE}.bridge"
EXTENSION: Final = f"{PACKAGE}.cli_scan_ext"
BRIDGE_FILE: Final = SRC / "yakiire" / "supplychain" / "bridge.py"
HEAVY: Final = (
    EXTENSION,
    f"{PACKAGE}.ledger",
    f"{PACKAGE}.store",
    f"{PACKAGE}.skillspector",
    f"{PACKAGE}.output",
    f"{PACKAGE}.baseline_event",
    f"{PACKAGE}.homecheck",
    "yakiire.core.proc",
    "yakiire.security.scanner",
    "ruamel",
    "sqlite3",
)
# the top level of the bridge may import these, and nothing else, at run time
RUNTIME_ALLOWED: Final = ("collections.abc", "typing", "yakiire.security.extension")
LAZY_IMPORTS: Final = {"default_factory": {EXTENSION}}

COLD_STATEMENT: Final = (
    "from yakiire.security.extension import EXTENSION_KEY\n"
    "from yakiire.supplychain.bridge import LazyScanExtension, context_for\n"
    "calls = []\n"
    "def spy():\n"
    "    calls.append(1)\n"
    "    raise RuntimeError('the factory must not run')\n"
    "held = context_for(None, factory=spy)\n"
    "assert isinstance(held[EXTENSION_KEY], LazyScanExtension)\n"
    "assert calls == []\n"
    "assert set(context_for(None)) == {EXTENSION_KEY}\n"
)
FIRST_USE_STATEMENT: Final = (
    "import sys\n"
    "from yakiire.security.extension import EXTENSION_KEY, ScanExtras\n"
    "from yakiire.supplychain.bridge import context_for\n"
    f"extension_name = {EXTENSION!r}\n"
    "extension = context_for(None)[EXTENSION_KEY]\n"
    "assert extension_name not in sys.modules\n"
    "prepared = extension.prepare(ScanExtras(), ruleset_version='probe')\n"
    "assert prepared.exit_floor == 0\n"
)


def _heavy(loaded: frozenset[str]) -> list[str]:
    return sorted(name for name in loaded if matching_import(name, HEAVY) is not None)


def test_the_bridge_and_a_context_load_none_of_the_heavy_modules(tmp_path: Path) -> None:
    loaded = loaded_modules(COLD_STATEMENT, cwd=tmp_path)
    assert _heavy(loaded) == []


def test_the_probe_sees_the_import_it_is_asked_about(tmp_path: Path) -> None:
    loaded = loaded_modules(COLD_STATEMENT, cwd=tmp_path)
    assert {"yakiire", PACKAGE, BRIDGE, "yakiire.security.extension"} <= loaded


def test_every_banned_name_is_a_real_module_that_a_fresh_interpreter_loads(tmp_path: Path) -> None:
    # Each name of the ban is imported on purpose in the same kind of interpreter, so a module that
    # was renamed or moved cannot leave the ban pointing at nothing.
    for name in HEAVY:
        loaded = loaded_modules(f"import {name}", cwd=tmp_path)
        assert name in loaded, name


def test_the_first_prepare_with_the_real_factory_loads_the_extension(tmp_path: Path) -> None:
    loaded = loaded_modules(FIRST_USE_STATEMENT, cwd=tmp_path)
    assert EXTENSION in loaded


def test_the_extension_is_not_loaded_before_the_first_use(tmp_path: Path) -> None:
    # the child asserts it before the call; here the same program without the call
    statement = FIRST_USE_STATEMENT.split("prepared = ")[0]
    loaded = loaded_modules(statement, cwd=tmp_path)
    assert EXTENSION not in loaded


def _top_level_imports(tree: ast.Module) -> list[tuple[str, bool]]:
    """(module, only for the type checker) for every import of the top level of the file."""
    found: list[tuple[str, bool]] = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            found.extend((alias.name, False) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.append((node.module or "", False))
        elif isinstance(node, ast.If) and ast.unparse(node.test) == "TYPE_CHECKING":
            for inner in ast.walk(node):
                if isinstance(inner, ast.Import):
                    found.extend((alias.name, True) for alias in inner.names)
                elif isinstance(inner, ast.ImportFrom):
                    found.append((inner.module or "", True))
    return found


def _bridge_tree() -> ast.Module:
    return ast.parse(BRIDGE_FILE.read_text(encoding="utf-8"))


def test_no_heavy_module_is_imported_at_the_top_level_of_the_bridge() -> None:
    names = [name for name, _ in _top_level_imports(_bridge_tree())]
    assert [name for name in names if matching_import(name, HEAVY) is not None] == []


def test_the_runtime_imports_of_the_bridge_are_the_standard_library_and_the_seam() -> None:
    runtime = [name for name, only_typing in _top_level_imports(_bridge_tree()) if not only_typing]
    assert runtime
    assert [name for name in runtime if name not in RUNTIME_ALLOWED] == []


def test_the_type_checker_imports_of_the_bridge_name_no_heavy_module_either() -> None:
    names = [name for name, only_typing in _top_level_imports(_bridge_tree()) if only_typing]
    assert [name for name in names if matching_import(name, HEAVY) is not None] == []


def _function_imports(tree: ast.Module) -> dict[str, set[str]]:
    """The modules of this package that each function (any depth) imports, by function name."""
    found: dict[str, set[str]] = {}
    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for node in ast.walk(function):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for name in names:
                if matching_import(name, (PACKAGE,)) is not None:
                    found.setdefault(function.name, set()).add(name)
    return found


def test_only_the_default_factory_imports_from_this_package_and_only_the_extension() -> None:
    assert _function_imports(_bridge_tree()) == LAZY_IMPORTS


@pytest.mark.parametrize("name", HEAVY)
def test_the_source_of_the_bridge_does_not_spell_a_heavy_module_in_an_import(name: str) -> None:
    # a belt for the two checks above: no import statement of any depth names the module, except
    # the one lazy import of the extension
    tree = _bridge_tree()
    spelled = {
        module
        for node in ast.walk(tree)
        for module in (
            [alias.name for alias in node.names]
            if isinstance(node, ast.Import)
            else [node.module or ""]
            if isinstance(node, ast.ImportFrom)
            else []
        )
        if matching_import(module, (name,)) is not None
    }
    assert spelled <= LAZY_IMPORTS["default_factory"]
