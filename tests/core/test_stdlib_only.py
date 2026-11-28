"""The core modules import nothing but the standard library (S05 4.5, S12 4.4).

Each module is imported in a fresh interpreter started with -S, which hides site-packages, so a
third-party import (pydantic, typer, httpx, ...) would fail the import.
"""

import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parent.parent.parent / "src"
MODULES = ["errors", "clock", "ids", "config", "db", "folderhash", "redact", "terminal"]


@pytest.mark.parametrize("module", MODULES)
def test_core_module_imports_with_only_the_standard_library(module: str) -> None:
    result = subprocess.run(
        [sys.executable, "-S", "-c", f"import yakiire.core.{module}"],
        capture_output=True,
        text=True,
        cwd=SRC,
    )
    assert result.returncode == 0, result.stderr
