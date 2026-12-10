"""IC-07, the import graph of the two lanes.

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-07 No import edge security <-> core.lint; shared edges only the L0 modules, core.terminal,
    core.folderhash, core.redact, core.errors.

The lead's reading of the scope: an import-graph test over the syntax trees of `core/lint`,
`core/skillfmt` and `security`. The plan adds the reason (part L2 of the scope): the scanner may
import no `core.lint` module and no `core.skillfmt` module but the three stdlib-only leaves
(`split`, `allowed_tools`, `ignore_grammar`), "so that scan never loads ruamel".

The lanes are:

- the LINT lane: every module of `yakiire.core.lint` and of `yakiire.core.skillfmt`, except the
  three leaves, which belong to the shared base;
- the SCAN lane: every module of `yakiire.security`.

What is pinned: no edge from one lane into the other (in either direction, however deep the
import sits); the three leaves import neither lane; and the modules outside both lanes that the
two lanes BOTH import, the shared edges, are only the allow-list the contract names: the L0
modules (`exitcodes`, `events`, `canonical_json`, `clock`, `displaypath`, `safeio`, `mcpsurfaces`,
`cli_common` and the three leaves), `core.terminal`, `core.folderhash`, `core.redact` and
`core.errors`. A module only one lane imports (the store of lint uses `core.db` and `core.ids`) is
not a shared edge. An import is an edge wherever it sits in the file (inside a function, under
`TYPE_CHECKING`); a relative import is resolved. The walker has its own tests on a small package
built here.
"""

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import (
    import_edges,
    module_name_of,
    source_modules,
    top_level_imports,
)

LINT_PACKAGES: Final = ("yakiire.core.lint", "yakiire.core.skillfmt")
SCAN_PACKAGE: Final = "yakiire.security"
LEAVES: Final = frozenset(
    {
        "yakiire.core.skillfmt.split",
        "yakiire.core.skillfmt.allowed_tools",
        "yakiire.core.skillfmt.ignore_grammar",
    }
)
SHARED_ALLOWED: Final = frozenset(
    {
        # the L0 modules
        "yakiire.core.exitcodes",
        "yakiire.core.events",
        "yakiire.core.canonical_json",
        "yakiire.core.clock",
        "yakiire.core.displaypath",
        "yakiire.core.safeio",
        "yakiire.core.mcpsurfaces",
        "yakiire.cli_common",
        # the repository modules the contract names
        "yakiire.core.terminal",
        "yakiire.core.folderhash",
        "yakiire.core.redact",
        "yakiire.core.errors",
    }
    | LEAVES
)
THIRD_PARTY_PARSERS: Final = frozenset({"ruamel", "markdown_it"})


def within(module: str, package: str) -> bool:
    return module == package or module.startswith(package + ".")


def in_lint_lane(module: str) -> bool:
    return module not in LEAVES and any(within(module, package) for package in LINT_PACKAGES)


def in_scan_lane(module: str) -> bool:
    return within(module, SCAN_PACKAGE)


MODULES: Final = source_modules()
EDGES: Final = import_edges(MODULES)
LINT_MODULES: Final = tuple(name for name in MODULES if in_lint_lane(name))
SCAN_MODULES: Final = tuple(name for name in MODULES if in_scan_lane(name))


def targets_of(modules: tuple[str, ...]) -> frozenset[str]:
    return frozenset(target for name in modules for target in EDGES[name])


def edges_into(modules: tuple[str, ...], reaches: Mapping[str, bool]) -> list[tuple[str, str]]:
    """The edges (module, target) from `modules` to any target `reaches` marks True."""
    return sorted((name, target) for name in modules for target in EDGES[name] if reaches[target])


def marks(predicate: Callable[[str], bool]) -> Mapping[str, bool]:
    every = {target for targets in EDGES.values() for target in targets} | set(MODULES)
    return {name: predicate(name) for name in every}


# --- the walker ---------------------------------------------------------------------------------


def write_package(root: Path, files: Mapping[str, str]) -> Mapping[str, Path]:
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return source_modules(root)


def test_the_walker_resolves_absolute_relative_nested_and_from_imports(tmp_path: Path) -> None:
    modules = write_package(
        tmp_path,
        {
            "demo/__init__.py": "",
            "demo/a.py": (
                "import demo.b\n"
                "from demo import c\n"
                "from . import d\n"
                "from .e import thing\n"
                "import os\n"
                "def f() -> None:\n"
                "    from demo.sub import g\n"
            ),
            "demo/b.py": "",
            "demo/c.py": "",
            "demo/d.py": "",
            "demo/e.py": "thing = 1\n",
            "demo/sub/__init__.py": "from ..b import x\n",
            "demo/sub/g.py": (
                "from .. import b\nimport typing\nif typing.TYPE_CHECKING:\n    import demo.c\n"
            ),
        },
    )
    edges = import_edges(modules, "demo")
    assert edges["demo.a"] == {"demo.b", "demo.c", "demo.d", "demo.e", "demo.sub.g"}
    assert edges["demo.sub"] == {"demo.b"}
    assert edges["demo.sub.g"] == {"demo.b", "demo.c"}
    assert edges["demo.b"] == frozenset()


def test_the_module_names_follow_the_file_names(tmp_path: Path) -> None:
    modules = write_package(tmp_path, {"p/__init__.py": "", "p/q/__init__.py": "", "p/q/r.py": ""})
    assert sorted(modules) == ["p", "p.q", "p.q.r"]
    assert module_name_of(tmp_path / "p" / "q" / "r.py", tmp_path) == "p.q.r"


def test_the_walk_covers_the_three_trees_and_finds_edges_in_both_lanes() -> None:
    assert len(LINT_MODULES) > 20
    assert len(SCAN_MODULES) > 20
    assert set(MODULES) >= LEAVES
    assert any(target in LEAVES for target in targets_of(LINT_MODULES))
    assert any(target in LEAVES for target in targets_of(SCAN_MODULES))
    assert any(target.startswith("yakiire.core.") for target in targets_of(LINT_MODULES))
    assert any(target.startswith("yakiire.core.") for target in targets_of(SCAN_MODULES))


# --- no edge between the lanes ------------------------------------------------------------------


def test_no_security_module_imports_core_lint_or_a_core_skillfmt_module_but_the_leaves() -> None:
    reaches = marks(in_lint_lane)
    assert edges_into(SCAN_MODULES, reaches) == []


def test_no_lint_module_imports_a_security_module() -> None:
    reaches = marks(in_scan_lane)
    assert edges_into(LINT_MODULES, reaches) == []


def test_the_three_leaves_import_neither_lane() -> None:
    leaves = tuple(sorted(LEAVES))
    assert edges_into(leaves, marks(in_lint_lane)) == []
    assert edges_into(leaves, marks(in_scan_lane)) == []


def test_the_scanner_imports_no_yaml_or_markdown_library() -> None:
    for name in SCAN_MODULES:
        found = top_level_imports(MODULES[name]) & THIRD_PARTY_PARSERS
        assert found == frozenset(), f"{name} imports {sorted(found)}"
    for name in sorted(LEAVES):
        found = top_level_imports(MODULES[name]) & THIRD_PARTY_PARSERS
        assert found == frozenset(), f"{name} imports {sorted(found)}"


# --- the shared edges ---------------------------------------------------------------------------


def outside_the_lanes(targets: frozenset[str]) -> frozenset[str]:
    return frozenset(
        target for target in targets if not in_lint_lane(target) and not in_scan_lane(target)
    )


def test_what_both_lanes_import_is_only_the_allow_list() -> None:
    shared = outside_the_lanes(targets_of(LINT_MODULES)) & outside_the_lanes(
        targets_of(SCAN_MODULES)
    )
    assert shared, "the two lanes share nothing: the walk is blind"
    assert shared - SHARED_ALLOWED == frozenset()


def test_everything_the_scanner_imports_from_the_repository_is_allowed_or_its_own() -> None:
    outside = outside_the_lanes(targets_of(SCAN_MODULES))
    assert outside - SHARED_ALLOWED == frozenset()


@pytest.mark.parametrize("module", sorted(SHARED_ALLOWED))
def test_each_allowed_module_exists(module: str) -> None:
    assert module in MODULES
