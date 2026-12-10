"""The score, features and derived-rule modules use only what the scanner may use.

Same contract as `test_stdlib_only_rules_code.py`, for the three modules of this step
(`security.score`, `security.features` and `security.rules.derived`): each imports in a fresh
interpreter started with -S (so a third-party import fails), loads nothing the scanner may not (no
ruamel, markdown-it, typer, the linter; from `core.skillfmt` only the three base leaves), and
compiles no regex while it is imported. These modules handle what untrusted text made the rules
report, so a static check adds that none imports a module that could run, load, fetch or unpack
anything, calls `eval`, `exec`, `compile` or `__import__` by name, or opens a file.

The extension of `rules.deps` (the names of dependencies) is covered by the existing checks of that
module, which this step does not change: `test_stdlib_only_rules_code.py`.
"""

import ast
import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest

from tests.security.test_stdlib_only_rules import (
    ALLOWED_SKILLFMT,
    DEPENDENCIES,
    FORBIDDEN_PREFIXES,
    STDLIB,
)
from tests.security.test_stdlib_only_rules_code import FORBIDDEN_CALLS, FORBIDDEN_MODULES
from tests.support.paths import SRC

MODULES: Final = [
    "security.score",
    "security.features",
    "security.rules.derived",
]
# Imported before the count of compiled regexes starts: the standard library modules compile
# patterns of their own when they are imported (`fractions` and `shlex` do), and so do the modules
# these three import.
EXTRA_PRE_IMPORTS: Final = (
    "fractions",
    "math",
    "shlex",
    "ast",
    "warnings",
    "yakiire.security.rules.view",
    "yakiire.security.rules.lines",
    "yakiire.security.rules.code",
    "yakiire.security.rules.deps",
    "yakiire.security.rules.instruction",
)
PACKAGE: Final = SRC / "yakiire"


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, cwd=SRC, check=False)


def _source(module: str) -> Path:
    return PACKAGE.joinpath(*module.split(".")).with_suffix(".py")


@pytest.mark.parametrize("module", MODULES)
def test_the_module_imports_with_only_the_standard_library(module: str) -> None:
    result = _run([sys.executable, "-S", "-c", f"import yakiire.{module}"])
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("module", MODULES)
def test_importing_the_module_loads_nothing_the_scanner_may_not_use(module: str) -> None:
    probe = f"import sys\nimport yakiire.{module}\nprint('\\n'.join(sorted(sys.modules)))\n"
    result = _run([sys.executable, "-c", probe])
    assert result.returncode == 0, result.stderr
    loaded = set(result.stdout.split())
    forbidden = sorted(
        name
        for name in loaded
        if any(name == prefix or name.startswith(prefix + ".") for prefix in FORBIDDEN_PREFIXES)
    )
    assert forbidden == []
    skillfmt = {name for name in loaded if name.startswith("yakiire.core.skillfmt")}
    assert skillfmt <= ALLOWED_SKILLFMT, sorted(skillfmt - ALLOWED_SKILLFMT)


@pytest.mark.parametrize("module", MODULES)
def test_importing_the_module_compiles_no_regex(module: str) -> None:
    pre_imports = ", ".join((*STDLIB, *EXTRA_PRE_IMPORTS, *DEPENDENCIES))
    probe = (
        f"import {pre_imports}\n"
        "import re\n"
        "calls = []\n"
        "real = re._compile\n"
        "def counting(pattern, flags):\n"
        "    calls.append(pattern)\n"
        "    return real(pattern, flags)\n"
        "re._compile = counting\n"
        f"import yakiire.{module}\n"
        "print(len(calls))\n"
    )
    result = _run([sys.executable, "-c", probe])
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "0"


def _imported_names(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


@pytest.mark.parametrize("module", MODULES)
def test_the_module_imports_nothing_that_could_run_load_fetch_or_unpack_what_it_reads(
    module: str,
) -> None:
    imported = _imported_names(ast.parse(_source(module).read_text(encoding="utf-8")))
    clash = sorted(
        name
        for name in imported
        if name in FORBIDDEN_MODULES or name.partition(".")[0] in FORBIDDEN_MODULES
    )
    assert clash == []


@pytest.mark.parametrize("module", MODULES)
def test_the_module_never_calls_eval_exec_compile_import_or_open_by_name(module: str) -> None:
    tree = ast.parse(_source(module).read_text(encoding="utf-8"))
    called = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert called & FORBIDDEN_CALLS == set()


@pytest.mark.parametrize("module", MODULES)
def test_no_string_constant_of_the_module_is_exactly_the_name_of_an_mcp_file(module: str) -> None:
    """Contract IC-01: the detector of `core.mcpsurfaces` is the one place that knows the names."""
    tree = ast.parse(_source(module).read_text(encoding="utf-8"))
    names = {".mcp.json", "mcp.json"}
    found = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in names
    ]
    assert found == []


def test_the_dependency_names_reader_of_the_deps_module_still_opens_no_file() -> None:
    """`rules.deps` gained a reader of `requirements*.txt` and `package.json` text: it is given
    the text, never a path, and the check of the module above (no `open`, no `os`) still holds."""
    tree = ast.parse(_source("security.rules.deps").read_text(encoding="utf-8"))
    imported = _imported_names(tree)
    assert not {"os", "pathlib", "io"} & {name.partition(".")[0] for name in imported}
