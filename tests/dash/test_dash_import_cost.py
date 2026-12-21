"""S05 pipeline M3, unit U7: what the dashboard modules load, import and weigh (acceptance pins).

The twin of `test_pipeline_m2_isolation.py` for the `yakiire.dash` package. Each import case starts
its own interpreter (`python -I -c ...`) and reads `sys.modules` at the end, so the answer is what a
cold start loads and never what an earlier test imported:

* `import yakiire.cli` and `import yakiire.telemetry.hook` load no module of the dashboard (the
  command is not registered and the hook emitter keeps its own small import set), and neither does
  `import yakiire.dash` itself (the package `__init__` imports nothing);
* each typer-free dash module, imported alone, loads no network or process module BEYOND what a
  fresh import of `yakiire.core.db`, `yakiire.core.safeio` and `yakiire.core.redact` loads, loads
  typer, pydantic, httpx and jinja2 not at all, and none of `yakiire.market`,
  `yakiire.supplychain` and `yakiire.security`;
* `yakiire.dash.cli` may load typer, so its roots are measured against `import typer` PLUS that
  baseline (typer loads `subprocess` itself) and its own imports are held by an AST scan;
* every dash source file stays under the hard size limit, has no wildcard import, no
  `sqlite3.connect` call (only `open_store_readonly` opens the database), no `open_store` and no
  `print`, and imports nothing from the forbidden list (the scan sees an import inside a function
  too, which a fresh interpreter would not load).

The scanners are checked on synthetic sources first, so a pass means absence and not blindness. No
conftest and no guard module is imported.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from collections.abc import Iterable
from functools import cache
from pathlib import Path
from typing import Final

import pytest

from tests.dash import support

PACKAGE: Final[str] = "yakiire.dash"
SOURCE_DIR: Final[Path] = Path(__file__).resolve().parents[2] / "src" / "yakiire" / "dash"
CLI_MODULE: Final[str] = "cli"
REQUIRED_MODULES: Final[tuple[str, ...]] = (
    "api",
    "health",
    "pages",
    "page_skill",
    "svg",
    "names",
    "read",
    "build",
)
#: Every typer-free module of the package, found on disk (a later `doctor` is measured too).
FREE_MODULES: Final[tuple[str, ...]] = tuple(
    sorted(
        path.stem for path in SOURCE_DIR.glob("*.py") if path.stem not in {"__init__", CLI_MODULE}
    )
)
ALL_SOURCES: Final[tuple[str, ...]] = (*FREE_MODULES, CLI_MODULE, "__init__")
#: What no dash module may load beyond its baseline: network, process start, HTTP.
NO_NETWORK_OR_PROCESS: Final[tuple[str, ...]] = (
    "http",
    "socket",
    "ssl",
    "urllib.request",
    "subprocess",
    "multiprocessing",
)
NEVER_LOADED_FREE: Final[tuple[str, ...]] = ("pydantic", "httpx", "jinja2", "typer")
NEVER_LOADED_CLI: Final[tuple[str, ...]] = ("pydantic", "httpx", "jinja2")
FORBIDDEN_EDGES: Final[tuple[str, ...]] = (
    "yakiire.market",
    "yakiire.supplychain",
    "yakiire.security",
)
#: Roots no dash source may import (R5), whatever it does with them.
FORBIDDEN_SOURCE_IMPORTS: Final[tuple[str, ...]] = (
    *FORBIDDEN_EDGES,
    "socket",
    "socketserver",
    "ssl",
    "http",
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "ftplib",
    "smtplib",
    "subprocess",
    "multiprocessing",
    "webbrowser",
    "importlib",
    "pickle",
    "jinja2",
    "pydantic",
    "yakiire.cli",
    "yakiire.telemetry.hook",
    "yakiire.telemetry.cli_pipeline",
)
#: The dashboard modules that the root CLI and the hook must never load.
OUTSIDE_ROOTS: Final[tuple[str, ...]] = (
    PACKAGE,
    "yakiire.telemetry.otel_env",
    "yakiire.telemetry.cli_pipeline",
)
CORE_BASELINE_CODE: Final[str] = "import yakiire.core.db, yakiire.core.safeio, yakiire.core.redact"
CLI_BASELINE_CODE: Final[str] = f"import typer\n{CORE_BASELINE_CODE}"
MAX_SOURCE_LINES: Final[int] = 800
CHILD_TIMEOUT_SECONDS: Final[int] = 120


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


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


def _name_of(node: ast.Name | ast.Attribute | ast.alias) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.name


def uses_of(tree: ast.AST, name: str) -> list[int]:
    """The lines that name `name` as a variable, an imported name or an attribute."""
    return [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Name | ast.Attribute | ast.alias) and _name_of(node) == name
    ]


def touches(names: Iterable[str], root: str) -> list[str]:
    return sorted(name for name in names if name == root or name.startswith(f"{root}."))


def source_path(name: str) -> Path:
    return SOURCE_DIR / f"{name}.py"


def parse_source(name: str) -> ast.Module:
    return ast.parse(source_path(name).read_text(encoding="utf-8"))


def forbidden_in(name: str) -> dict[str, list[str]]:
    """The forbidden roots a dash source touches; typer is allowed in `cli` only."""
    names = imported_names(parse_source(name))
    roots = FORBIDDEN_SOURCE_IMPORTS if name == CLI_MODULE else (*FORBIDDEN_SOURCE_IMPORTS, "typer")
    return {root: touches(names, root) for root in roots if touches(names, root)}


# --- the measurement and the scanners are live --------------------------------------------------


def test_the_baseline_is_the_bare_package_and_the_probes_see_what_they_should() -> None:
    assert "yakiire" in loaded_modules("import yakiire")
    assert matching(loaded_modules("import yakiire"), PACKAGE) == []
    assert "yakiire.telemetry.hook" in loaded_modules("import yakiire.telemetry.hook")
    assert "yakiire.telemetry.cli" in loaded_modules("import yakiire.cli")
    probe = loaded_modules("import socket, subprocess, sqlite3")
    for root in ("socket", "subprocess", "sqlite3"):
        assert root in matching(probe, root)


def test_the_probe_sees_typer_and_the_subprocess_it_loads_itself() -> None:
    cli_modules = loaded_modules(f"import {PACKAGE}.{CLI_MODULE}")
    assert f"{PACKAGE}.{CLI_MODULE}" in cli_modules
    assert matching(cli_modules, "typer") != []
    assert "subprocess" in loaded_modules(CLI_BASELINE_CODE)


def test_the_core_baseline_is_clean_of_the_edges_the_modules_must_not_add() -> None:
    baseline = loaded_modules(CORE_BASELINE_CODE)
    assert [root for root in FORBIDDEN_EDGES if matching(baseline, root)] == []
    assert [root for root in NEVER_LOADED_FREE if matching(baseline, root)] == []


def test_the_typer_baseline_holds_no_network_module_and_no_forbidden_edge() -> None:
    baseline = loaded_modules(CLI_BASELINE_CODE)
    assert [root for root in FORBIDDEN_EDGES if matching(baseline, root)] == []
    assert [root for root in NEVER_LOADED_CLI if matching(baseline, root)] == []


def test_the_import_scanner_sees_absolute_relative_nested_and_member_imports() -> None:
    source = (
        "import yakiire.dash.build as b\n"
        "from yakiire.dash import names\n"
        "from .read import read_windows\n"
        "from . import svg\n"
        "def late() -> None:\n"
        "    import subprocess\n"
    )
    names = imported_names(ast.parse(source))
    assert "yakiire.dash.build" in names
    assert "yakiire.dash.names" in names
    assert "yakiire.dash.read" in names
    assert "yakiire.dash.svg" in names
    assert touches(names, "subprocess") == ["subprocess"]


def test_the_wildcard_connect_print_and_use_scanners_see_what_they_look_for() -> None:
    assert wildcard_imports(ast.parse("from os.path import *\n")) == [1]
    attribute = ast.parse("import sqlite3\nconn = sqlite3.connect('x')\n")
    assert sqlite_connect_calls(attribute) == [2]
    bare = ast.parse("from sqlite3 import connect\nconnect('x')\n")
    assert sqlite_connect_calls(bare) == [2]
    assert sqlite_connect_calls(ast.parse("def connect(x): return x\nconnect(1)\n")) == []
    assert print_calls(ast.parse("print('x')\n")) == [1]
    assert print_calls(ast.parse("x = 1\n")) == []
    assert uses_of(ast.parse("from a import open_store\n"), "open_store") != []
    assert uses_of(ast.parse("import a\na.open_store()\n"), "open_store") == [2]
    assert uses_of(ast.parse("open_store_readonly()\n"), "open_store") == []


def test_the_forbidden_scan_sees_a_late_network_import_in_a_synthetic_source() -> None:
    names = imported_names(ast.parse("def f() -> None:\n    import urllib.request\n"))
    assert touches(names, "urllib") == ["urllib", "urllib.request"] or touches(names, "urllib")


def test_the_module_list_is_found_on_disk_and_holds_the_required_modules() -> None:
    assert set(REQUIRED_MODULES) <= set(FREE_MODULES)
    assert CLI_MODULE not in FREE_MODULES


# --- the root CLI, the hook emitter and the package itself --------------------------------------


@pytest.mark.parametrize("code", ["import yakiire.cli", "import yakiire.telemetry.hook"])
def test_the_root_cli_and_the_hook_load_no_dashboard_module(code: str) -> None:
    loaded = loaded_modules(code)
    leaked = {root: matching(loaded, root) for root in OUTSIDE_ROOTS if matching(loaded, root)}
    assert leaked == {}


def test_importing_the_package_loads_no_submodule_of_it() -> None:
    assert matching(loaded_modules(f"import {PACKAGE}"), PACKAGE) == [PACKAGE]


def test_the_package_init_imports_nothing_of_the_dashboard() -> None:
    assert [
        name for name in imported_names(parse_source("__init__")) if name.startswith(PACKAGE)
    ] == []


# --- the typer-free modules, each in its own interpreter ----------------------------------------


@pytest.mark.parametrize("name", FREE_MODULES)
def test_free_modules_add_no_network_or_process_module_beyond_the_core_baseline(name: str) -> None:
    assert f"{PACKAGE}.{name}" in after_importing(name)
    added = after_importing(name) - loaded_modules(CORE_BASELINE_CODE)
    leaked = {
        root: matching(added, root) for root in NO_NETWORK_OR_PROCESS if matching(added, root)
    }
    assert leaked == {}


@pytest.mark.parametrize("name", FREE_MODULES)
def test_free_modules_never_load_typer_pydantic_httpx_jinja2(name: str) -> None:
    after = after_importing(name)
    loaded = {root: matching(after, root) for root in NEVER_LOADED_FREE if matching(after, root)}
    assert loaded == {}


@pytest.mark.parametrize("name", FREE_MODULES)
def test_free_modules_load_no_market_supplychain_or_security_module(name: str) -> None:
    added = after_importing(name) - loaded_modules(CORE_BASELINE_CODE)
    loaded = {root: matching(added, root) for root in FORBIDDEN_EDGES if matching(added, root)}
    assert loaded == {}


@pytest.mark.parametrize("name", FREE_MODULES)
def test_free_modules_load_neither_the_root_cli_nor_the_hook_nor_the_dash_cli(name: str) -> None:
    after = after_importing(name)
    assert "yakiire.cli" not in after
    assert "yakiire.telemetry.hook" not in after
    assert f"{PACKAGE}.{CLI_MODULE}" not in after


def test_all_free_modules_imported_together_stay_inside_the_same_limits() -> None:
    after = loaded_modules("import " + ", ".join(f"{PACKAGE}.{name}" for name in FREE_MODULES))
    added = after - loaded_modules(CORE_BASELINE_CODE)
    assert [root for root in NO_NETWORK_OR_PROCESS if matching(added, root)] == []
    assert [root for root in FORBIDDEN_EDGES if matching(added, root)] == []
    assert [root for root in NEVER_LOADED_FREE if matching(after, root)] == []


# --- the dash cli: typer is allowed, the rest is not --------------------------------------------


def test_the_dash_cli_adds_no_network_or_process_module_beyond_typer_and_the_core() -> None:
    after = after_importing(CLI_MODULE)
    assert f"{PACKAGE}.{CLI_MODULE}" in after
    added = after - loaded_modules(CLI_BASELINE_CODE)
    leaked = {
        root: matching(added, root) for root in NO_NETWORK_OR_PROCESS if matching(added, root)
    }
    assert leaked == {}


def test_the_dash_cli_loads_no_html_engine_no_market_and_no_root_cli() -> None:
    after = after_importing(CLI_MODULE)
    added = after - loaded_modules(CLI_BASELINE_CODE)
    assert [root for root in NEVER_LOADED_CLI if matching(after, root)] == []
    assert [root for root in FORBIDDEN_EDGES if matching(added, root)] == []
    assert "yakiire.cli" not in after
    assert "yakiire.telemetry.hook" not in after


# --- the source files ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ALL_SOURCES)
def test_each_dash_source_file_is_under_the_hard_size_limit(name: str) -> None:
    assert source_path(name).is_file(), name
    assert len(source_path(name).read_text(encoding="utf-8").splitlines()) < MAX_SOURCE_LINES


@pytest.mark.parametrize("name", ALL_SOURCES)
def test_dash_sources_import_nothing_from_the_forbidden_list(name: str) -> None:
    assert forbidden_in(name) == {}


@pytest.mark.parametrize("name", ALL_SOURCES)
def test_dash_sources_have_no_wildcard_import_no_sqlite_connect_no_open_store_and_no_print(
    name: str,
) -> None:
    tree = parse_source(name)
    assert wildcard_imports(tree) == []
    assert sqlite_connect_calls(tree) == []
    assert print_calls(tree) == []
    assert uses_of(tree, "open_store") == []


def test_the_dash_cli_opens_the_database_through_the_read_only_opener() -> None:
    tree = parse_source(CLI_MODULE)
    assert uses_of(tree, "open_store_readonly") != []


# --- the root CLI and the hook sources do not import the dashboard ------------------------------


@pytest.mark.parametrize("module", ["hook", "cli"])
def test_the_telemetry_hook_and_cli_sources_import_no_dashboard_module(module: str) -> None:
    path = SOURCE_DIR.parent / "telemetry" / f"{module}.py"
    names = imported_names(ast.parse(path.read_text(encoding="utf-8")))
    assert names, "the source was read but no import was found, so the scan is blind"
    assert touches(names, PACKAGE) == []


def test_the_root_cli_source_does_not_import_the_dashboard() -> None:
    path = SOURCE_DIR.parent / "cli.py"
    names = imported_names(ast.parse(path.read_text(encoding="utf-8")))
    assert names, "the source was read but no import was found, so the scan is blind"
    assert touches(names, PACKAGE) == []
