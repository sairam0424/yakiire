"""The scan pipeline's four modules (tree, classify, text, frontmatter) import only the standard
library and the stdlib-only core, and from `core.skillfmt` only its three base leaves.

Each module is imported in a fresh interpreter started with -S, which hides site-packages, so a
third-party import would fail the import. A second interpreter lists what got loaded: scanning must
never pull in ruamel, markdown-it, typer, the linter or the lint parser (decision D13 and the lane
rules: the scanner and the linter share the splitter, the tool tokens and the ignore grammar, and
nothing else).
"""

import subprocess
import sys

import pytest

from tests.support.paths import SRC

MODULES = [
    "security.tree",
    "security.classify",
    "security.text",
    "security.frontmatter",
]

ALLOWED_SKILLFMT = {
    "yakiire.core.skillfmt",
    "yakiire.core.skillfmt.split",
    "yakiire.core.skillfmt.allowed_tools",
    "yakiire.core.skillfmt.ignore_grammar",
}
FORBIDDEN_PREFIXES = (
    "typer",
    "ruamel",
    "markdown_it",
    "pydantic",
    "yakiire.cli",
    "yakiire.core.lint",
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
def test_importing_the_module_loads_nothing_the_scanner_may_not_use(module: str) -> None:
    probe = f"import sys\nimport yakiire.{module}\nprint('\\n'.join(sorted(sys.modules)))\n"
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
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
