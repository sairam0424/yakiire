"""The rule modules of the scanner import only the standard library and the stdlib-only core.

Same contract as `test_stdlib_only_scan_pipeline.py`, for the modules that hold the rules: each is
imported in a fresh interpreter started with -S (which hides site-packages, so a third-party import
fails the import), a second interpreter lists what got loaded (no ruamel, markdown-it, typer, the
linter or the lint parser; from `core.skillfmt` only the three base leaves), and a third counts the
regexes a module compiles while it is imported: none, because every pattern is built on first use
by `patterns.compiled`, so importing the scanner costs nothing.
"""

import subprocess
import sys
from typing import Final

import pytest

from tests.support.paths import SRC

MODULES: Final = [
    "security.rules.view",
    "security.rules.lines",
    "security.rules.platform",
    "security.rules.instruction",
    "security.rules.layout",
]
ALLOWED_SKILLFMT: Final = {
    "yakiire.core.skillfmt",
    "yakiire.core.skillfmt.split",
    "yakiire.core.skillfmt.allowed_tools",
    "yakiire.core.skillfmt.ignore_grammar",
}
FORBIDDEN_PREFIXES: Final = (
    "typer",
    "ruamel",
    "markdown_it",
    "pydantic",
    "yakiire.cli",
    "yakiire.core.lint",
)
# The standard library modules and the other modules the ones above import: imported before the
# count starts, so that a regex compiled by a dependency (`urllib.parse` and the redaction patterns
# of the core each build one) is not counted here.
STDLIB: Final = (
    "collections.abc",
    "dataclasses",
    "functools",
    "hashlib",
    "itertools",
    "json",
    "pathlib",
    "types",
    "typing",
    "urllib.parse",
)
DEPENDENCIES: Final = (
    "yakiire.core.mcpsurfaces",
    "yakiire.core.safeio",
    "yakiire.core.terminal",
    "yakiire.core.redact",
    "yakiire.core.skillfmt.allowed_tools",
    "yakiire.security.models",
    "yakiire.security.display",
    "yakiire.security.text",
    "yakiire.security.frontmatter",
    "yakiire.security.classify",
    "yakiire.security.tree",
    "yakiire.security.rules",
    "yakiire.security.rules.patterns",
)


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, cwd=SRC, check=False)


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
    probe = (
        f"import {', '.join((*STDLIB, *DEPENDENCIES))}\n"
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
