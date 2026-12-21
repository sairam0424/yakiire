"""S05 pipeline M3, unit U11b: what the twelve M3 modules load, import and weigh (acceptance pins).

The twelve modules are `yakiire.telemetry.otel_env`, `yakiire.telemetry.cli_pipeline` and the ten
modules of the new `yakiire.dash` package (`names`, `svg`, `read`, `health`, `doctor`, `api`,
`pages`, `page_skill`, `build`, `cli`). This file is the M3 twin of `test_pipeline_m2_isolation.py`.
Each import case starts its own interpreter (`python -I -c ...`: no PYTHON* variables, no user
site, no current directory on the path) and reads `sys.modules` at the end, so the answer is what a
cold start loads and never what an earlier test imported. Every baseline is measured the same way
in the same run:

* `import yakiire.cli` and `import yakiire.telemetry.hook` load none of the twelve (IC-13: the
  commands of this milestone are not registered, and the hook emitter keeps its own import set);
* the ten TYPER-FREE modules (`otel_env` and every dash module but `dash.cli`) load no network,
  process or HTTP module BEYOND what a fresh import of `yakiire.core.db`, `yakiire.core.safeio` and
  `yakiire.core.redact` loads (a RELATIVE check, because `core.db` already loads `sqlite3`), and
  load typer, pydantic, httpx and jinja2 not at all (ABSOLUTE);
* the two TYPER-IMPORTING modules (`cli_pipeline`, `dash.cli`) are measured against `import typer`
  PLUS that same core baseline (typer itself loads `subprocess`, so the M2 rule "typer never loaded"
  cannot hold for them): nothing network, process or HTTP beyond it, and pydantic, httpx and jinja2
  not at all; their own SOURCES import none of socket, http, urllib, subprocess, multiprocessing
  or ssl (an AST scan, so an import inside a function is seen too, which a fresh interpreter would
  not load);
* none of the twelve loads `yakiire.market`, `yakiire.supplychain` or `yakiire.security` (IC-07
  for the pipeline), none imports one of them in its source;
* each source file is under 800 lines (`cli_pipeline.py` at most 780), holds no wildcard import,
  no `sqlite3.connect` call (only `store.open_store` and `open_store_readonly` open a database)
  and no `print`;
* `hook.py` imports none of the twelve (the test reads the imports of the file, never its bytes);
* importing `cli_pipeline` and `dash.cli` changes the command names of neither the root app nor the
  shipped telemetry app.

The scanners are checked on synthetic sources first, so a pass means absence and not blindness.
No conftest and no guard module is imported (this module is outside the four judge-guard families).
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from collections.abc import Iterable
from functools import cache
from pathlib import Path
from typing import Final

import pytest

from tests.telemetry.pipeline import support

M3_MODULES: Final[tuple[str, ...]] = (
    "yakiire.telemetry.otel_env",
    "yakiire.telemetry.cli_pipeline",
    "yakiire.dash.names",
    "yakiire.dash.svg",
    "yakiire.dash.read",
    "yakiire.dash.health",
    "yakiire.dash.doctor",
    "yakiire.dash.api",
    "yakiire.dash.pages",
    "yakiire.dash.page_skill",
    "yakiire.dash.build",
    "yakiire.dash.cli",
)
#: The two modules that build a Typer app: they load typer, so they get their own baseline.
TYPER_MODULES: Final[tuple[str, ...]] = ("yakiire.telemetry.cli_pipeline", "yakiire.dash.cli")
TYPER_FREE_MODULES: Final[tuple[str, ...]] = tuple(
    name for name in M3_MODULES if name not in TYPER_MODULES
)
#: What no M3 module may load beyond its baseline: network, process start, HTTP.
NO_NETWORK_OR_PROCESS: Final[tuple[str, ...]] = (
    "http",
    "socket",
    "ssl",
    "urllib.request",
    "subprocess",
    "multiprocessing",
)
#: Never loaded, baseline or not (typer is the one that the typer-importing modules need).
LIBRARIES_NEVER_LOADED: Final[tuple[str, ...]] = ("pydantic", "httpx", "jinja2")
TYPER_FREE_NEVER_LOADED: Final[tuple[str, ...]] = (*LIBRARIES_NEVER_LOADED, "typer")
#: The edges that IC-07 and the frozen contract forbid, as module roots.
FORBIDDEN_EDGES: Final[tuple[str, ...]] = (
    "yakiire.market",
    "yakiire.supplychain",
    "yakiire.security",
)
#: R5 of the contract: roots a source file of this milestone never imports (any depth).
FORBIDDEN_SOURCE_ROOTS: Final[tuple[str, ...]] = (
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
    *FORBIDDEN_EDGES,
    "yakiire.cli",
    "yakiire.telemetry.hook",
)
CORE_BASELINE_CODE: Final[str] = "import yakiire.core.db, yakiire.core.safeio, yakiire.core.redact"
TYPER_BASELINE_CODE: Final[str] = f"import typer\n{CORE_BASELINE_CODE}"
BARE_PACKAGE_CODE: Final[str] = "import yakiire"
HOOK_IMPORT_CODE: Final[str] = "import yakiire.telemetry.hook"
ROOT_IMPORT_CODE: Final[str] = "import yakiire.cli"
MAX_SOURCE_LINES: Final[int] = 800
MAX_CLI_PIPELINE_LINES: Final[int] = 780
CLI_PIPELINE: Final[str] = "yakiire.telemetry.cli_pipeline"
CHILD_TIMEOUT_SECONDS: Final[int] = 120
SOURCE_ROOT: Final[Path] = Path(__file__).resolve().parents[3] / "src"
#: Prints the command names of the root app and of the shipped telemetry app, before and after
#: the M3 modules are imported, from one fresh interpreter.
COMMAND_NAMES_CODE: Final[str] = """
import json
import typer.main
from yakiire.cli import app as root_app
from yakiire.telemetry.cli import app as shipped_app

def names(app):
    return sorted(typer.main.get_command(app).commands)

before = {"root": names(root_app), "telemetry": names(shipped_app)}
import yakiire.dash.cli, yakiire.telemetry.cli_pipeline
after = {"root": names(root_app), "telemetry": names(shipped_app)}
print(json.dumps({"before": before, "after": after}))
"""


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)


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


def present_roots(modules: Iterable[str], roots: Iterable[str]) -> dict[str, list[str]]:
    """Each root of `roots` that `modules` holds, with what was found below it."""
    held = frozenset(modules)
    return {root: matching(held, root) for root in roots if matching(held, root)}


def after_importing(name: str) -> frozenset[str]:
    return loaded_modules(f"import {name}")


def baseline_of(name: str) -> frozenset[str]:
    """What a fresh interpreter loads before `name` is imported (typer too when it needs it)."""
    return loaded_modules(TYPER_BASELINE_CODE if name in TYPER_MODULES else CORE_BASELINE_CODE)


def beyond_baseline(name: str) -> frozenset[str]:
    return after_importing(name) - baseline_of(name)


# --- the AST scanners ---------------------------------------------------------------------------


def _package_of(name: str) -> str:
    return name.rpartition(".")[0]


def _resolve(node: ast.ImportFrom, package: str) -> str:
    """The absolute module of a `from` import (a relative one is resolved inside `package`)."""
    if node.level == 0:
        return node.module or ""
    parts = package.split(".")
    base = parts[: len(parts) - (node.level - 1)]
    return ".".join([*base, node.module] if node.module else base)


def imported_names(tree: ast.AST, package: str) -> set[str]:
    """Every module name an import statement of `tree` can bring in, at any depth."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = _resolve(node, package)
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


def forbidden_in(names: Iterable[str], roots: Iterable[str]) -> dict[str, list[str]]:
    held = set(names)
    return {root: touches(held, root) for root in roots if touches(held, root)}


def source_path(name: str) -> Path:
    return SOURCE_ROOT.joinpath(*name.split(".")).with_suffix(".py")


def source_text(name: str) -> str:
    return source_path(name).read_text(encoding="utf-8")


def parse_source(name: str) -> ast.Module:
    return ast.parse(source_text(name))


def source_imports(name: str) -> set[str]:
    return imported_names(parse_source(name), _package_of(name))


def forbidden_roots_for(name: str) -> tuple[str, ...]:
    """The source roots `name` may not import: typer is allowed to the two modules that need it."""
    if name in TYPER_MODULES:
        return FORBIDDEN_SOURCE_ROOTS
    return (*FORBIDDEN_SOURCE_ROOTS, "typer")


# --- the measurement and the scanners are live --------------------------------------------------


def test_the_module_lists_are_the_twelve_of_the_contract() -> None:
    assert len(M3_MODULES) == 12
    assert len(set(M3_MODULES)) == 12
    assert set(TYPER_MODULES) < set(M3_MODULES)
    assert len(TYPER_FREE_MODULES) == 10
    for name in M3_MODULES:
        assert source_path(name).is_file(), source_path(name)


def test_the_baseline_is_the_bare_package_and_the_probes_see_what_they_should() -> None:
    bare = loaded_modules(BARE_PACKAGE_CODE)
    assert "yakiire" in bare
    assert matching(bare, "yakiire.telemetry") == []
    assert matching(bare, "yakiire.dash") == []
    assert "yakiire.telemetry.hook" in loaded_modules(HOOK_IMPORT_CODE)
    assert "yakiire.telemetry.cli" in loaded_modules(ROOT_IMPORT_CODE)
    probe = loaded_modules("import socket, subprocess, sqlite3, typer")
    for root in ("socket", "subprocess", "sqlite3", "typer"):
        assert root in matching(probe, root)


def test_typer_itself_loads_subprocess_which_is_why_it_has_its_own_baseline() -> None:
    typer_only = loaded_modules("import typer")
    assert matching(typer_only, "subprocess") == ["subprocess"]
    assert "subprocess" in baseline_of(CLI_PIPELINE)
    assert "typer" in baseline_of("yakiire.dash.cli")
    assert "typer" not in baseline_of("yakiire.dash.svg")


def test_the_baselines_are_clean_of_the_edges_the_modules_must_not_add() -> None:
    for code in (CORE_BASELINE_CODE, TYPER_BASELINE_CODE):
        baseline = loaded_modules(code)
        assert present_roots(baseline, FORBIDDEN_EDGES) == {}
        assert present_roots(baseline, LIBRARIES_NEVER_LOADED) == {}
    assert present_roots(loaded_modules(CORE_BASELINE_CODE), ("typer",)) == {}


def test_the_import_scanner_sees_absolute_relative_nested_and_member_imports() -> None:
    source = (
        "import yakiire.telemetry.rollup as r\n"
        "from yakiire.telemetry import invocations\n"
        "from .measures import SkillMeasures\n"
        "from . import inv_write\n"
        "from .. import core\n"
        "def late() -> None:\n"
        "    import subprocess\n"
    )
    names = imported_names(ast.parse(source), "yakiire.telemetry")
    assert "yakiire.telemetry.rollup" in names
    assert "yakiire.telemetry.invocations" in names
    assert "yakiire.telemetry.measures" in names
    assert "yakiire.telemetry.inv_write" in names
    assert "yakiire.core" in names
    assert touches(names, "subprocess") == ["subprocess"]


def test_the_forbidden_root_scan_sees_every_kind_of_import_and_ignores_look_alikes() -> None:
    source = (
        "import urllib.request\n"
        "from http import client\n"
        "from yakiire.market import thing\n"
        "from yakiire.cli_common import JsonOption\n"
        "import yakiire.telemetry.hook as hook\n"
        "def late() -> None:\n"
        "    import typer.main\n"
    )
    names = imported_names(ast.parse(source), "yakiire.dash")
    found = forbidden_in(names, (*FORBIDDEN_SOURCE_ROOTS, "typer"))
    assert sorted(found) == ["http", "typer", "urllib", "yakiire.market", "yakiire.telemetry.hook"]
    assert forbidden_in(names, ("yakiire.cli",)) == {}  # `yakiire.cli_common` is another module


def test_the_typer_allowance_is_for_the_two_typer_modules_only() -> None:
    assert "typer" not in forbidden_roots_for("yakiire.dash.cli")
    assert "typer" not in forbidden_roots_for(CLI_PIPELINE)
    for name in TYPER_FREE_MODULES:
        assert "typer" in forbidden_roots_for(name)


def test_the_wildcard_connect_and_print_scanners_see_what_they_look_for() -> None:
    wildcard = ast.parse("from os.path import *\n")
    assert wildcard_imports(wildcard) == [1]
    assert wildcard_imports(ast.parse("from os.path import join\n")) == []
    attribute = ast.parse("import sqlite3\nconn = sqlite3.connect('x')\n")
    assert sqlite_connect_calls(attribute) == [2]
    bare = ast.parse("from sqlite3 import connect\nconnect('x')\n")
    assert sqlite_connect_calls(bare) == [2]
    nested = ast.parse("import sqlite3\ndef f() -> None:\n    sqlite3.connect('x')\n")
    assert sqlite_connect_calls(nested) == [3]
    assert sqlite_connect_calls(ast.parse("def connect(x): return x\nconnect(1)\n")) == []
    assert print_calls(ast.parse("print('x')\n")) == [1]
    assert print_calls(ast.parse("def f() -> None:\n    print('x')\n")) == [2]
    assert print_calls(ast.parse("x = 1\n")) == []


def test_the_line_pins_see_one_line_too_many() -> None:
    assert len(("x = 1\n" * MAX_CLI_PIPELINE_LINES).splitlines()) <= MAX_CLI_PIPELINE_LINES
    assert len(("x = 1\n" * (MAX_CLI_PIPELINE_LINES + 1)).splitlines()) > MAX_CLI_PIPELINE_LINES
    assert len(("x = 1\n" * MAX_SOURCE_LINES).splitlines()) >= MAX_SOURCE_LINES


# --- the root CLI and the hook emitter (IC-13) --------------------------------------------------


@pytest.mark.parametrize("name", M3_MODULES)
def test_yakiire_cli_import_loads_none_of_the_m3_modules(name: str) -> None:
    assert name not in loaded_modules(ROOT_IMPORT_CODE)


@pytest.mark.parametrize("name", M3_MODULES)
def test_hook_import_loads_none_of_the_m3_modules(name: str) -> None:
    assert name not in loaded_modules(HOOK_IMPORT_CODE)


@pytest.mark.parametrize("code", (ROOT_IMPORT_CODE, HOOK_IMPORT_CODE))
def test_the_dash_package_is_not_loaded_by_the_root_cli_or_the_hook(code: str) -> None:
    assert matching(loaded_modules(code), "yakiire.dash") == []


# --- the twelve modules, each in its own interpreter --------------------------------------------


@pytest.mark.parametrize("name", M3_MODULES)
def test_m3_modules_add_no_network_or_process_module_beyond_their_baseline(name: str) -> None:
    assert name in after_importing(name)
    assert present_roots(beyond_baseline(name), NO_NETWORK_OR_PROCESS) == {}


@pytest.mark.parametrize("name", TYPER_FREE_MODULES)
def test_typer_free_modules_never_load_typer_pydantic_httpx_jinja2(name: str) -> None:
    after = after_importing(name)
    assert name in after
    assert present_roots(after, TYPER_FREE_NEVER_LOADED) == {}


@pytest.mark.parametrize("name", TYPER_MODULES)
def test_typer_modules_never_load_pydantic_httpx_jinja2_and_do_load_typer(name: str) -> None:
    after = after_importing(name)
    assert name in after
    assert present_roots(after, LIBRARIES_NEVER_LOADED) == {}
    assert "typer" in after


@pytest.mark.parametrize("name", M3_MODULES)
def test_m3_modules_load_no_market_supplychain_or_security_module(name: str) -> None:
    assert present_roots(beyond_baseline(name), FORBIDDEN_EDGES) == {}


def test_all_m3_modules_imported_together_stay_inside_the_same_limits() -> None:
    after = loaded_modules("import " + ", ".join(M3_MODULES))
    assert set(M3_MODULES) <= after
    added = after - loaded_modules(TYPER_BASELINE_CODE)
    assert present_roots(added, NO_NETWORK_OR_PROCESS) == {}
    assert present_roots(added, FORBIDDEN_EDGES) == {}
    assert present_roots(after, LIBRARIES_NEVER_LOADED) == {}
    assert "yakiire.cli" not in after
    assert "yakiire.telemetry.hook" not in after


def test_importing_the_m3_modules_leaves_the_command_names_of_both_shipped_apps_alone() -> None:
    script = f"import sys\n{COMMAND_NAMES_CODE}"
    done = subprocess.run(
        [sys.executable, "-I", "-c", script],
        capture_output=True,
        text=True,
        check=False,
        timeout=CHILD_TIMEOUT_SECONDS,
    )
    assert done.returncode == 0, done.stderr
    names = json.loads(done.stdout.splitlines()[-1])
    assert names["before"] == names["after"]
    assert names["before"]["root"], "the root app lists no command, so the probe is blind"
    assert names["before"]["telemetry"], "the telemetry app lists no command, so the probe is blind"


# --- the source files ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", M3_MODULES)
def test_each_m3_source_file_is_under_800_lines(name: str) -> None:
    assert len(source_text(name).splitlines()) < MAX_SOURCE_LINES


def test_cli_pipeline_is_at_most_780_lines() -> None:
    assert len(source_text(CLI_PIPELINE).splitlines()) <= MAX_CLI_PIPELINE_LINES


@pytest.mark.parametrize("name", M3_MODULES)
def test_m3_sources_import_nothing_from_the_forbidden_list(name: str) -> None:
    names = source_imports(name)
    assert names, f"{name} has no import, so the scan is blind"
    assert forbidden_in(names, forbidden_roots_for(name)) == {}


@pytest.mark.parametrize("name", TYPER_MODULES)
def test_typer_module_sources_name_the_network_and_process_roots_not_at_all(name: str) -> None:
    names = source_imports(name)
    roots = ("socket", "http", "urllib", "subprocess", "multiprocessing", "ssl")
    assert forbidden_in(names, roots) == {}
    assert "typer" in names


@pytest.mark.parametrize("name", M3_MODULES)
def test_m3_sources_have_no_wildcard_import_and_no_sqlite_connect_and_no_print(name: str) -> None:
    tree = parse_source(name)
    assert wildcard_imports(tree) == []
    assert sqlite_connect_calls(tree) == []
    assert print_calls(tree) == []


# --- the hook path stays untouched --------------------------------------------------------------


def test_the_hook_source_imports_none_of_the_m3_modules() -> None:
    names = source_imports("yakiire.telemetry.hook")
    assert names, "the hook source was read but no import was found, so the scan is blind"
    assert [full for full in M3_MODULES if touches(names, full)] == []
    assert touches(names, "yakiire.dash") == []
