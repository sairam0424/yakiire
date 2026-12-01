"""The wave A base modules import nothing but the standard library.

New file: tests/core/test_stdlib_only.py keeps its fixed list and is not edited. Each module is
imported in a fresh interpreter started with -S, which hides site-packages, so a third-party
import (typer, ruamel, markdown_it, pydantic) would fail the import.
"""

import subprocess
import sys

import pytest

from tests.support.paths import SRC

MODULES = [
    "exitcodes",
    "events",
    "canonical_json",
    "clock",
    "displaypath",
    "safeio",
    "mcpsurfaces",
    "skillfmt.split",
    "skillfmt.allowed_tools",
    "skillfmt.ignore_grammar",
]


@pytest.mark.parametrize("module", MODULES)
def test_the_module_imports_with_only_the_standard_library(module: str) -> None:
    result = subprocess.run(
        [sys.executable, "-S", "-c", f"import yakiire.core.{module}"],
        capture_output=True,
        text=True,
        cwd=SRC,
        check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("module", MODULES)
def test_importing_the_module_loads_no_parser_or_command_line_library(module: str) -> None:
    """Even where the libraries are installed, these leaves must not pull them in."""
    probe = (
        "import sys\n"
        f"import yakiire.core.{module}\n"
        "heavy = [m for m in ('typer', 'ruamel', 'markdown_it', 'pydantic', 'yakiire.cli')"
        " if m in sys.modules]\n"
        "print(','.join(heavy))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        cwd=SRC,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""
