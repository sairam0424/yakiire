"""The code, Python, dependency and secret rule modules use only what the scanner may use.

Same contract as `test_stdlib_only_rules.py`, for the four modules of this step: each imports in a
fresh interpreter started with -S (so a third-party import fails), loads nothing the scanner may
not (no ruamel, markdown-it, typer, the linter; from `core.skillfmt` only the three base leaves),
and compiles no regex while it is imported. Added here, because these modules handle the text of
untrusted code: a static check that none of them imports a module that could run, load, fetch or
unpack what it reads, calls `eval`, `exec`, `compile` or `__import__` by name, or opens a file.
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
from tests.support.paths import SRC

MODULES: Final = [
    "security.rules.code",
    "security.rules.pyast",
    "security.rules.deps",
    "security.rules.secret",
]
# Modules a module of this step imports, built before the count of compiled regexes starts: the
# standard library ones compile patterns of their own when they are imported (`shlex` does).
EXTRA_PRE_IMPORTS: Final = (
    "ast",
    "shlex",
    "warnings",
    "yakiire.security.rules.view",
    "yakiire.security.rules.lines",
)
FORBIDDEN_MODULES: Final = frozenset(
    {
        "socket",
        "http",
        "urllib.request",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "subprocess",
        "importlib",
        "runpy",
        "pickle",
        "marshal",
        "shelve",
        "tempfile",
        "shutil",
        "zipfile",
        "tarfile",
        "gzip",
        "bz2",
        "lzma",
        "zlib",
        "os",
        "pathlib",
    }
)
FORBIDDEN_CALLS: Final = frozenset({"eval", "exec", "compile", "__import__", "open"})
RULES_FOLDER: Final = SRC / "yakiire" / "security" / "rules"


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, cwd=SRC, check=False)


def _source(module: str) -> Path:
    return RULES_FOLDER / f"{module.rsplit('.', 1)[-1]}.py"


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


def test_the_python_rule_reads_source_with_the_parser_of_the_standard_library_only() -> None:
    tree = ast.parse(_source("pyast").read_text(encoding="utf-8"))
    attribute_calls = {
        f"{node.func.value.id}.{node.func.attr}"
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
    }
    assert "ast.parse" in attribute_calls
