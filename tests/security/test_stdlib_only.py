"""The scanner package imports nothing but the standard library (and the stdlib-only core).

Each module is imported in a fresh interpreter started with -S, which hides site-packages, so a
third-party import (typer, ruamel, markdown_it, pydantic) would fail the import. `security.cli`
is the one module that needs typer, so it is not listed. Scanning must never load ruamel: that is
why this lane may use only the three base leaves of `core.skillfmt`.
"""

import subprocess
import sys

import pytest

from tests.support.paths import SRC

MODULES = [
    "security",
    "security.errors",
    "security.models",
    "security.catalog",
    "security.catalog_examples",
    "security.display",
    "security.rules",
    "security.rules.patterns",
    "security.rules_view",
]


@pytest.mark.parametrize("module", MODULES)
def test_the_module_imports_with_only_the_standard_library(module: str) -> None:
    result = subprocess.run(
        [sys.executable, "-S", "-c", f"import yakiire.{module}"],
        capture_output=True,
        text=True,
        cwd=SRC,
        check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("module", MODULES)
def test_importing_the_module_loads_no_yaml_markdown_or_command_line_library(module: str) -> None:
    probe = (
        "import sys\n"
        f"import yakiire.{module}\n"
        "heavy = [m for m in ('typer', 'ruamel', 'markdown_it', 'pydantic', 'yakiire.cli',"
        " 'yakiire.core.lint', 'yakiire.core.skillfmt.parser') if m in sys.modules]\n"
        "print(','.join(heavy))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""
