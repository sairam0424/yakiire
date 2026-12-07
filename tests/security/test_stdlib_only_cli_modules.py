"""The modules behind the scan commands import only the standard library and the stdlib-only core.

`security.cli` is the one module that needs typer, so it is not listed: it imports these inside the
body of a command and they, in turn, must never pull in the command line, YAML, Markdown or the
linter. Each module is imported in a fresh interpreter started with -S, which hides site-packages,
so a third-party import would fail the import. The text report (`security.report`) and the input
of `scan text` (`security.textinput`) are the two that read a scan; the exit policy is the third.
"""

import subprocess
import sys
from typing import Final

import pytest

from tests.support.paths import SRC

MODULES: Final = ["security.exit_policy", "security.textinput", "security.report"]
FORBIDDEN: Final = (
    "typer",
    "ruamel",
    "markdown_it",
    "pydantic",
    "yakiire.cli",
    "yakiire.core.lint",
    "yakiire.core.skillfmt.parser",
)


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
def test_importing_the_module_loads_no_command_line_yaml_markdown_or_linter(module: str) -> None:
    probe = (
        "import sys\n"
        f"import yakiire.{module}\n"
        f"heavy = [m for m in {FORBIDDEN!r} if m in sys.modules]\n"
        "print(','.join(heavy))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_the_exit_policy_does_not_load_the_scanner() -> None:
    """It is imported by the command line, which must stay cheap to import."""
    probe = (
        "import sys\n"
        "import yakiire.security.exit_policy\n"
        "print('yakiire.security.scanner' in sys.modules)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "False"
