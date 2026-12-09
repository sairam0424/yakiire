"""The wave B1 base module core.stats imports nothing but the standard library.

New file (wave B1, lane S, step 6): tests/core/test_stdlib_only.py and
tests/core/test_stdlib_only_wave_a.py keep their fixed lists and are not edited. The module is
imported in a fresh interpreter started with -S, which hides site-packages, so a third-party
import (typer, ruamel, markdown_it, pydantic, scipy, numpy, statsmodels, scikit-learn) would fail
the import. BUILD-SPEC section 7 (the standard-library-only rule), D-S08-32 and EDITOR-X21 are the
sources; PLAN-B1 OD11 bans scipy, statsmodels, numpy and scikit-learn from src and tests.

Two things go beyond the two-test pattern of wave A, each because a one-line change of core/stats.py
got past it (a mutation sweep, 11 of 29 mutants survived):

* An import inside a function body runs only when the function does, so the import-time tests
  never see it. The module source is read as a syntax tree and every import at any depth, and
  every ``__import__`` or ``import_module`` call, must name the standard library. core.stats is a
  leaf: it imports nothing of the package either, so a sibling import is refused too.
* A deny-list that nothing can trigger is not a test (scipy, numpy, statsmodels and scikit-learn
  are not installed here). Each name in it is therefore loaded on purpose, from an empty stub
  package (every name but yakiire.cli, which is real), to show that the probe reports it; and the
  -S interpreter is shown to really hide an installed library.
"""

import ast
import subprocess
import sys
from pathlib import Path

import pytest

from tests.support.paths import SRC

MODULE = "stats"
STATS_SOURCE = SRC / "yakiire" / "core" / f"{MODULE}.py"
# Libraries and packages that core.stats must never pull in, even where they are installed.
FORBIDDEN_LOADS = (
    "typer",
    "ruamel",
    "markdown_it",
    "pydantic",
    "yakiire.cli",
    "scipy",
    "numpy",
    "statsmodels",
    "sklearn",
)
DYNAMIC_IMPORT_CALLS = frozenset({"__import__", "import_module"})
DYNAMIC_IMPORT = "<dynamic import call>"
INSTALLED_THIRD_PARTY_LIBRARY = "pytest"  # the test run itself needs it, so it is always installed


def _python(code: str, *, isolated: bool = False) -> subprocess.CompletedProcess[str]:
    """Run ``code`` in a fresh interpreter in src/; ``isolated`` adds -S (no site-packages)."""
    flags = ["-S"] if isolated else []
    return subprocess.run(
        [sys.executable, *flags, "-c", code],
        capture_output=True,
        text=True,
        cwd=SRC,
        check=False,
    )


def _forbidden_loaded(before_the_import: str = "") -> list[str]:
    """The names of FORBIDDEN_LOADS that are in sys.modules once core.stats has been imported."""
    probe = (
        "import sys\n"
        f"{before_the_import}\n"
        f"import yakiire.core.{MODULE}\n"
        f"print(','.join(m for m in {FORBIDDEN_LOADS!r} if m in sys.modules))\n"
    )
    result = _python(probe)
    assert result.returncode == 0, result.stderr
    return [name for name in result.stdout.strip().split(",") if name]


def _is_standard_library(module: str) -> bool:
    return module.partition(".")[0] in sys.stdlib_module_names


def _calls_a_dynamic_import(call: ast.Call) -> bool:
    function = call.func
    if isinstance(function, ast.Name):
        return function.id in DYNAMIC_IMPORT_CALLS
    return isinstance(function, ast.Attribute) and function.attr in DYNAMIC_IMPORT_CALLS


def _imports_beyond_the_standard_library(source: str) -> list[str]:
    """Every import at any depth that is not an absolute standard library import, in source order.

    A dynamic import call is listed as DYNAMIC_IMPORT: its target is not known from the text.
    """
    offenders: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            offenders.extend(a.name for a in node.names if not _is_standard_library(a.name))
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0 or not _is_standard_library(node.module or ""):
                offenders.append("." * node.level + (node.module or ""))
        elif isinstance(node, ast.Call) and _calls_a_dynamic_import(node):
            offenders.append(DYNAMIC_IMPORT)
    return offenders


def test_the_deny_list_is_the_one_the_plan_names() -> None:
    """PLAN-B1 step 6 names these nine; a name that quietly leaves the tuple is not probed."""
    named_by_the_plan = [
        "typer",
        "ruamel",
        "markdown_it",
        "pydantic",
        "yakiire.cli",
        "scipy",
        "numpy",
        "statsmodels",
        "sklearn",
    ]
    assert sorted(FORBIDDEN_LOADS) == sorted(named_by_the_plan)


def test_the_stats_module_imports_with_only_the_standard_library() -> None:
    result = _python(f"import yakiire.core.{MODULE}", isolated=True)
    assert result.returncode == 0, result.stderr


def test_importing_the_stats_module_loads_no_parser_command_line_or_numerics_library() -> None:
    """Even where the libraries are installed, this leaf must not pull them in."""
    assert _forbidden_loaded() == []


def test_the_stats_source_imports_the_standard_library_only_at_every_depth() -> None:
    source = STATS_SOURCE.read_text(encoding="utf-8")
    assert _imports_beyond_the_standard_library(source) == []


def test_the_isolated_interpreter_cannot_see_an_installed_library() -> None:
    """Without this, a -S flag that was lost would leave the import test below it passing."""
    result = _python(f"import {INSTALLED_THIRD_PARTY_LIBRARY}", isolated=True)
    assert result.returncode != 0
    assert "ModuleNotFoundError" in result.stderr
    assert _python(f"import {INSTALLED_THIRD_PARTY_LIBRARY}").returncode == 0


@pytest.mark.parametrize("name", FORBIDDEN_LOADS)
def test_the_probe_reports_every_forbidden_name_that_is_loaded(name: str, tmp_path: Path) -> None:
    """Load the name first (a stub package where it is not installed) and expect it reported."""
    if "." not in name:
        stub = tmp_path / name
        stub.mkdir()
        (stub / "__init__.py").write_text("", encoding="utf-8")
    loaded = _forbidden_loaded(f"sys.path.insert(0, {str(tmp_path)!r})\nimport {name}")
    assert name in loaded


@pytest.mark.parametrize(
    ("source", "offenders"),
    [
        pytest.param("import typer", ["typer"], id="plain-third-party-import"),
        pytest.param("import numpy as np, math", ["numpy"], id="aliased-import-beside-stdlib"),
        pytest.param("def f() -> None:\n    import typer\n", ["typer"], id="inside-a-function"),
        pytest.param("class C:\n    from scipy import stats\n", ["scipy"], id="inside-a-class"),
        pytest.param("from ruamel.yaml import YAML", ["ruamel.yaml"], id="from-import"),
        pytest.param("from yakiire.cli import app", ["yakiire.cli"], id="the-command-line"),
        pytest.param("from yakiire import cli", ["yakiire"], id="the-package-itself"),
        pytest.param("import yakiire.core.errors", ["yakiire.core.errors"], id="a-sibling"),
        pytest.param("from . import errors", ["."], id="relative-import"),
        pytest.param("from .errors import X", [".errors"], id="relative-from-import"),
        pytest.param(
            "from .statistics import mean", [".statistics"], id="relative-stdlib-looking-name"
        ),
        pytest.param("x = __import__('numpy')", [DYNAMIC_IMPORT], id="dunder-import"),
        pytest.param(
            "import importlib\ny = importlib.import_module('typer')",
            [DYNAMIC_IMPORT],
            id="import-module",
        ),
        pytest.param(
            "from importlib import import_module\nz = import_module('typer')",
            [DYNAMIC_IMPORT],
            id="bare-import-module",
        ),
        pytest.param(
            "from __future__ import annotations\nimport math\nimport os.path\n"
            "from collections.abc import Sequence\nfrom statistics import mean\n",
            [],
            id="standard-library-only",
        ),
    ],
)
def test_the_source_walk_names_every_import_that_is_not_standard_library(
    source: str, offenders: list[str]
) -> None:
    assert _imports_beyond_the_standard_library(source) == offenders
