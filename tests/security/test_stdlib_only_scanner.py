"""The scanner, its per-file runner, the report and the name helpers import only the stdlib
and the stdlib-only core, load nothing the scanner may not use, and compile no regex at import.

Same contract as `test_stdlib_only_rules.py` for the modules that run the rules over a folder: each
is imported in a fresh interpreter started with -S (which hides site-packages, so a third-party
import fails the import), a second interpreter lists what got loaded (no ruamel, markdown-it,
typer, the linter or the lint parser; from `core.skillfmt` only the three base leaves), and a
third counts the regexes a module compiles while it is imported: none, because every pattern is
built on first use. `python -S -c 'import yakiire.security.scanner'` is the gate of the lane.
"""

import subprocess
import sys
from typing import Final

import pytest

from tests.support.paths import SRC

MODULES: Final = [
    "security.names",
    "security.report",
    "security.filescan",
    "security.scanner",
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
STDLIB: Final = (
    "base64",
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
# What the modules above import and what compiles a regex on import: loaded before the count.
DEPENDENCIES: Final = (
    "yakiire.core.canonical_json",
    "yakiire.core.displaypath",
    "yakiire.core.folderhash",
    "yakiire.core.mcpsurfaces",
    "yakiire.core.redact",
    "yakiire.core.safeio",
    "yakiire.core.terminal",
    "yakiire.core.skillfmt.allowed_tools",
    "yakiire.security.models",
    "yakiire.security.display",
    "yakiire.security.text",
    "yakiire.security.frontmatter",
    "yakiire.security.classify",
    "yakiire.security.tree",
    "yakiire.security.features",
    "yakiire.security.score",
    "yakiire.security.rules",
    "yakiire.security.rules.patterns",
    "yakiire.security.rules.view",
    "yakiire.security.rules.lines",
    "yakiire.security.rules.code",
    "yakiire.security.rules.deps",
    "yakiire.security.rules.derived",
    "yakiire.security.rules.instruction",
    "yakiire.security.rules.layout",
    "yakiire.security.rules.platform",
    "yakiire.security.rules.pyast",
    "yakiire.security.rules.secret",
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


def test_the_scanner_is_the_only_module_that_loads_the_scan_pipeline_for_a_caller() -> None:
    probe = (
        "import sys\nimport yakiire.security\nprint('yakiire.security.scanner' in sys.modules)\n"
    )
    result = _run([sys.executable, "-c", probe])
    assert result.stdout.strip() == "False"


def test_asking_the_package_for_the_scan_functions_loads_the_scanner_then() -> None:
    probe = (
        "import sys\n"
        "import yakiire.security as package\n"
        "print('yakiire.security.scanner' in sys.modules)\n"
        "scan_skill = package.scan_skill\n"
        "print('yakiire.security.scanner' in sys.modules)\n"
        "from yakiire.security import scanner\n"
        "print(scan_skill is scanner.scan_skill, package.scan_text is scanner.scan_text)\n"
    )
    result = _run([sys.executable, "-c", probe])
    assert result.returncode == 0, result.stderr
    assert result.stdout.split("\n")[:3] == ["False", "True", "True True"]


def test_the_package_does_not_know_a_name_it_does_not_export() -> None:
    probe = (
        "import yakiire.security as package\n"
        "try:\n"
        "    package.no_such_thing\n"
        "except AttributeError as error:\n"
        "    print(error)\n"
        "print('scan_skill' in dir(package), 'scan_text' in dir(package))\n"
    )
    result = _run([sys.executable, "-c", probe])
    assert result.returncode == 0, result.stderr
    first, second = result.stdout.strip().split("\n")
    assert "no_such_thing" in first
    assert second == "True True"
