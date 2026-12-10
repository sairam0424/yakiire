"""What the source of rule batch 2 must never contain (S01 7, IC-01, IC-14 and IC-15 in spirit).

Three things are held by reading the source with `ast`, not by running it. No string constant under
`core/lint` or `core/skillfmt` is exactly the name of a file that installs an MCP server: the one
detector is `core.mcpsurfaces`, and a second spelling of its names would be a second detector.
SK-SEC-001 imports nothing from that module but the two functions the plan names. And a rule module
never opens, reads or executes anything itself: the files of a skill are read through
`core.skillfmt.tree` (and so `core.safeio`) and the scanned text is only ever matched, never run.
"""

import ast
from pathlib import Path

import pytest

from tests.support.paths import SRC

LINT = SRC / "yakiire" / "core" / "lint"
SKILLFMT = SRC / "yakiire" / "core" / "skillfmt"
RULES_DIR = LINT / "rules"
BATCH2_MODULES = [
    "paths",
    "bounded",
    "links",
    "spans",
    "refs",
    "portability",
    "security",
    "config_rule",
    "plugin",
]
BANNED_NAMES = frozenset({"eval", "exec", "compile", "__import__", "open", "input"})
BANNED_ATTRIBUTES = frozenset({"read_text", "read_bytes", "write_text", "write_bytes", "open"})
BANNED_MODULES = frozenset(
    {"subprocess", "socket", "urllib.request", "http", "pickle", "marshal", "shelve", "runpy"}
)
MCP_NAMES = {"." + "mcp" + ".json", "mcp" + ".json"}


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _modules() -> list[Path]:
    return [RULES_DIR / f"{name}.py" for name in BATCH2_MODULES]


def test_every_module_of_the_batch_exists() -> None:
    assert all(path.is_file() for path in _modules()), [
        path.name for path in _modules() if not path.is_file()
    ]


def test_no_string_under_lint_or_skillfmt_is_the_name_of_an_mcp_file() -> None:
    offenders = [
        f"{path.relative_to(SRC)}:{node.lineno}"
        for folder in (LINT, SKILLFMT)
        for path in sorted(folder.rglob("*.py"))
        for node in ast.walk(_tree(path))
        if isinstance(node, ast.Constant) and node.value in MCP_NAMES
    ]
    assert offenders == []


def test_the_security_rules_take_two_functions_from_the_one_detector_and_nothing_else() -> None:
    tree = _tree(RULES_DIR / "security.py")
    imported = [
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "yakiire.core.mcpsurfaces"
        for alias in node.names
    ]
    assert sorted(imported) == ["error_surfaces", "find_mcp_surfaces"]
    whole_module = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Import) and any("mcpsurfaces" in alias.name for alias in node.names)
    ]
    assert whole_module == []


@pytest.mark.parametrize("name", BATCH2_MODULES)
def test_a_rule_module_neither_opens_reads_nor_runs_what_it_is_given(name: str) -> None:
    tree = _tree(RULES_DIR / f"{name}.py")
    called = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    attributes = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    imported = {
        alias.name if isinstance(node, ast.Import) else str(node.module)
        for node in ast.walk(tree)
        if isinstance(node, ast.Import | ast.ImportFrom)
        for alias in (node.names if isinstance(node, ast.Import) else node.names[:1])
    }
    assert called & BANNED_NAMES == set()
    assert attributes & BANNED_ATTRIBUTES == set()
    assert imported & BANNED_MODULES == set()


@pytest.mark.parametrize("name", BATCH2_MODULES)
def test_a_rule_module_imports_neither_the_yaml_nor_the_markdown_library(name: str) -> None:
    tree = _tree(RULES_DIR / f"{name}.py")
    top_level = {
        (alias.name if isinstance(node, ast.Import) else str(node.module)).split(".")[0]
        for node in tree.body
        if isinstance(node, ast.Import | ast.ImportFrom)
        for alias in (node.names if isinstance(node, ast.Import) else node.names[:1])
    }
    assert top_level & {"ruamel", "markdown_it", "typer", "pydantic"} == set()
