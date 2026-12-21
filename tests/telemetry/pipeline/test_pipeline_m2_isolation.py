"""S05 pipeline M2, unit U22: what the six M2 modules load, import and weigh (acceptance pins).

The six modules are `invocations`, `inv_ownership`, `inv_write`, `measures`, `measure_display` and
`rollup`. This file is the M2 twin of `test_import_isolation.py` (the M1 pin file may not be edited,
so the same measurement is repeated here for the new names). Each import case starts its own
interpreter (`python -I -c ...`: no PYTHON* variables, no user site, no current directory on the
path) and reads `sys.modules` at the end, so the answer is what a cold start loads and never what an
earlier test imported. Every baseline is measured the same way in the same run:

* `import yakiire.cli` and `import yakiire.telemetry.hook` load none of the six (the commands of
  this milestone are not registered, and the hook emitter keeps its own small import set);
* each module, imported alone, loads no network, process or HTTP module BEYOND what a fresh import
  of `yakiire.core.db`, `yakiire.core.safeio` and `yakiire.core.redact` loads (a RELATIVE check, as
  M1 measures it, because `core.db` already loads `sqlite3` and `importlib.resources`), loads
  pydantic, httpx, jinja2 and typer not at all (ABSOLUTE), and loads none of `yakiire.market`,
  `yakiire.supplychain` and `yakiire.security` (IC-07 for the pipeline);
* each source file is under 800 lines (strict, as the M1 pin is), holds no wildcard import, no
  `sqlite3.connect` call and no `print`, and imports nothing from the forbidden list (an AST scan,
  so an import inside a function is seen too, which a fresh interpreter would not load);
* `hook.py` imports none of the six (KU-S05-4: the hook path stays untouched). The test reads the
  imports of the file and never its bytes or its hash, so a later edit of the hook under its own
  owner rows does not turn this test red.

The scanners are checked on synthetic sources first, so a pass means absence and not blindness. No
conftest and no guard module is imported (this module is outside the four judge-guard families).
"""

from __future__ import annotations

import ast
import subprocess
import sys
from collections.abc import Iterable
from functools import cache
from pathlib import Path

import pytest

M2_MODULES = (
    "invocations",
    "inv_ownership",
    "inv_write",
    "measures",
    "measure_display",
    "rollup",
)
M2_FULL_NAMES = tuple(f"yakiire.telemetry.{name}" for name in M2_MODULES)
PACKAGE = "yakiire.telemetry"
#: What no M2 module may load beyond the core baseline: network, process start, HTTP.
NO_NETWORK_OR_PROCESS = ("http", "socket", "ssl", "urllib.request", "subprocess", "multiprocessing")
NEVER_LOADED = ("pydantic", "httpx", "jinja2", "typer")
#: The edges that IC-07 and the frozen contract (section 3) forbid, as module roots.
FORBIDDEN_EDGES = ("yakiire.market", "yakiire.supplychain", "yakiire.security")
FORBIDDEN_IMPORTS = (
    *FORBIDDEN_EDGES,
    "yakiire.cli",
    "yakiire.telemetry.hook",
    *NO_NETWORK_OR_PROCESS,
    *NEVER_LOADED,
)
CORE_BASELINE_CODE = "import yakiire.core.db, yakiire.core.safeio, yakiire.core.redact"
BASELINE_B0 = "import yakiire"
HOOK_IMPORT = "import yakiire.telemetry.hook"
MAX_SOURCE_LINES = 800
CHILD_TIMEOUT_SECONDS = 120
SOURCE_DIR = Path(__file__).resolve().parents[3] / "src" / "yakiire" / "telemetry"


@cache
def loaded_modules(code: str) -> frozenset[str]:
    """`sys.modules` of a fresh isolated interpreter after it ran `code`."""
    script = f"import sys\n{code}\nprint('\\n'.join(sorted(sys.modules)))"
    done = subprocess.run(
        [sys.executable, "-I", "-c", script],
        capture_output=True,
        text=True,
        check=False,
        timeout=CHILD_TIMEOUT_SECONDS,
    )
    assert done.returncode == 0, done.stderr
    return frozenset(done.stdout.split())


def matching(modules: Iterable[str], root: str) -> list[str]:
    """The modules that are `root` or live below it."""
    return sorted(name for name in modules if name == root or name.startswith(f"{root}."))


def after_importing(name: str) -> frozenset[str]:
    return loaded_modules(f"import {PACKAGE}.{name}")


def beyond_core_baseline(name: str) -> frozenset[str]:
    return after_importing(name) - loaded_modules(CORE_BASELINE_CODE)


# --- the AST scanners ---------------------------------------------------------------------------


def _resolve(node: ast.ImportFrom) -> str:
    """The absolute module of a `from` import (a relative one is resolved inside the package)."""
    if node.level == 0:
        return node.module or ""
    parts = PACKAGE.split(".")
    base = parts[: len(parts) - (node.level - 1)]
    return ".".join([*base, node.module] if node.module else base)


def imported_names(tree: ast.AST) -> set[str]:
    """Every module name an import statement of `tree` can bring in, at any depth."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = _resolve(node)
            names.add(module)
            names.update(f"{module}.{alias.name}" for alias in node.names)
    return names


def wildcard_imports(tree: ast.AST) -> list[int]:
    """The line numbers of every `from x import *`."""
    return [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names)
    ]


def sqlite_connect_calls(tree: ast.AST) -> list[int]:
    """The line numbers of `sqlite3.connect(...)` and of a bare `connect` taken from sqlite3."""
    bare = any(
        isinstance(node, ast.ImportFrom)
        and node.module == "sqlite3"
        and any(alias.name == "connect" for alias in node.names)
        for node in ast.walk(tree)
    )
    lines: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        is_attribute = (
            isinstance(func, ast.Attribute)
            and func.attr == "connect"
            and isinstance(func.value, ast.Name)
            and func.value.id == "sqlite3"
        )
        is_bare = bare and isinstance(func, ast.Name) and func.id == "connect"
        if is_attribute or is_bare:
            lines.append(node.lineno)
    return lines


def print_calls(tree: ast.AST) -> list[int]:
    """The line numbers of every call to the builtin `print`."""
    return [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "print"
    ]


def touches(names: Iterable[str], root: str) -> list[str]:
    return sorted(name for name in names if name == root or name.startswith(f"{root}."))


def parse_source(name: str) -> ast.Module:
    return ast.parse((SOURCE_DIR / f"{name}.py").read_text(encoding="utf-8"))


# --- the measurement and the scanners are live --------------------------------------------------


def test_the_baseline_is_the_bare_package_and_the_probes_see_what_they_should() -> None:
    bare = loaded_modules(BASELINE_B0)
    assert "yakiire" in bare
    assert matching(bare, PACKAGE) == []
    assert "yakiire.telemetry.hook" in loaded_modules(HOOK_IMPORT)
    assert "yakiire.telemetry.cli" in loaded_modules("import yakiire.cli")
    probe = loaded_modules("import socket, subprocess, sqlite3")
    for root in ("socket", "subprocess", "sqlite3"):
        assert root in matching(probe, root)


def test_the_core_baseline_is_clean_of_the_edges_the_modules_must_not_add() -> None:
    baseline = loaded_modules(CORE_BASELINE_CODE)
    assert [root for root in FORBIDDEN_EDGES if matching(baseline, root)] == []
    assert [root for root in NEVER_LOADED if matching(baseline, root)] == []


def test_the_import_scanner_sees_absolute_relative_nested_and_member_imports() -> None:
    source = (
        "import yakiire.telemetry.rollup as r\n"
        "from yakiire.telemetry import invocations\n"
        "from .measures import SkillMeasures\n"
        "from . import inv_write\n"
        "def late() -> None:\n"
        "    import subprocess\n"
    )
    names = imported_names(ast.parse(source))
    assert "yakiire.telemetry.rollup" in names
    assert "yakiire.telemetry.invocations" in names
    assert "yakiire.telemetry.measures" in names
    assert "yakiire.telemetry.inv_write" in names
    assert touches(names, "subprocess") == ["subprocess"]


def test_the_wildcard_connect_and_print_scanners_see_what_they_look_for() -> None:
    wildcard = ast.parse("from os.path import *\n")
    assert wildcard_imports(wildcard) == [1]
    attribute = ast.parse("import sqlite3\nconn = sqlite3.connect('x')\n")
    assert sqlite_connect_calls(attribute) == [2]
    bare = ast.parse("from sqlite3 import connect\nconnect('x')\n")
    assert sqlite_connect_calls(bare) == [2]
    assert sqlite_connect_calls(ast.parse("def connect(x): return x\nconnect(1)\n")) == []
    assert print_calls(ast.parse("print('x')\n")) == [1]
    assert print_calls(ast.parse("x = 1\n")) == []


# --- the root CLI and the hook emitter ----------------------------------------------------------


@pytest.mark.parametrize("name", M2_FULL_NAMES)
def test_yakiire_cli_import_loads_none_of_the_m2_modules(name: str) -> None:
    assert name not in loaded_modules("import yakiire.cli")


@pytest.mark.parametrize("name", M2_FULL_NAMES)
def test_hook_import_loads_none_of_the_m2_modules(name: str) -> None:
    assert name not in loaded_modules(HOOK_IMPORT)


# --- the six modules, each in its own interpreter ----------------------------------------------


@pytest.mark.parametrize("name", M2_MODULES)
def test_m2_modules_add_no_network_or_process_module_beyond_the_core_baseline(name: str) -> None:
    assert f"{PACKAGE}.{name}" in after_importing(name)
    added = beyond_core_baseline(name)
    leaked = {
        root: matching(added, root) for root in NO_NETWORK_OR_PROCESS if matching(added, root)
    }
    assert leaked == {}


@pytest.mark.parametrize("name", M2_MODULES)
def test_m2_modules_never_load_pydantic_httpx_jinja2_typer(name: str) -> None:
    after = after_importing(name)
    assert f"{PACKAGE}.{name}" in after
    loaded = {root: matching(after, root) for root in NEVER_LOADED if matching(after, root)}
    assert loaded == {}


@pytest.mark.parametrize("name", M2_MODULES)
def test_m2_modules_load_no_market_supplychain_or_security_module(name: str) -> None:
    added = beyond_core_baseline(name)
    loaded = {root: matching(added, root) for root in FORBIDDEN_EDGES if matching(added, root)}
    assert loaded == {}


def test_all_m2_modules_imported_together_stay_inside_the_same_limits() -> None:
    after = loaded_modules("import " + ", ".join(M2_FULL_NAMES))
    assert set(M2_FULL_NAMES) <= after
    added = after - loaded_modules(CORE_BASELINE_CODE)
    assert [root for root in NO_NETWORK_OR_PROCESS if matching(added, root)] == []
    assert [root for root in FORBIDDEN_EDGES if matching(added, root)] == []
    assert [root for root in NEVER_LOADED if matching(after, root)] == []
    assert "yakiire.cli" not in after
    assert "yakiire.telemetry.hook" not in after


# --- the source files ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", M2_MODULES)
def test_each_m2_source_file_is_under_800_lines(name: str) -> None:
    path = SOURCE_DIR / f"{name}.py"
    assert path.is_file(), path
    assert len(path.read_text(encoding="utf-8").splitlines()) < MAX_SOURCE_LINES


@pytest.mark.parametrize("name", M2_MODULES)
def test_m2_sources_import_nothing_from_the_forbidden_list(name: str) -> None:
    names = imported_names(parse_source(name))
    found = {root: touches(names, root) for root in FORBIDDEN_IMPORTS if touches(names, root)}
    assert found == {}


@pytest.mark.parametrize("name", M2_MODULES)
def test_m2_sources_have_no_wildcard_import_and_no_sqlite_connect_and_no_print(name: str) -> None:
    tree = parse_source(name)
    assert wildcard_imports(tree) == []
    assert sqlite_connect_calls(tree) == []
    assert print_calls(tree) == []


# --- KU-S05-4: the hook path stays untouched ----------------------------------------------------


def test_the_hook_source_imports_none_of_the_m2_modules() -> None:
    names = imported_names(parse_source("hook"))
    assert names, "the hook source was read but no import was found, so the scan is blind"
    assert [full for full in M2_FULL_NAMES if touches(names, full)] == []
