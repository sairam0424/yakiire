"""The complete import table of the market package (contract C2): stdlib plus named prefixes.

Every module of `src/yakiire/market` may import the standard library and the PURE prefixes
below. Three modules are impure and each has one row of extra prefixes: `gitexec` (the only
caller of `core.proc`), `discover` (the folder hasher and the skill reader) and
`signal_adapters` (the lint, the folder hasher, the skill reader and the security scanner). A
module that is not in the table gets the pure rule, so a new module is judged before anyone
thinks to add it here. Prefixes match on dotted boundaries: `yakiire.core.errors_extra` is not
`yakiire.core.errors`, and `yakiire.marketplace` is not `yakiire.market`.

The imports come from `scan.imported_modules`: every statement at any depth, `TYPE_CHECKING`
blocks and `importlib.import_module("x")` literals included, a computed name as `<dynamic>`, and
a relative import resolved. The table is complete: no later unit edits this file.

Mutation check: dropping the `signal_adapters` row turns its control red, and a planted module
of another name that imports `yakiire.security` must fail the pure rule.
"""

import sys
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, scan

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PURE_PREFIXES: Final = (
    "yakiire.market",
    "yakiire.core.errors",
    "yakiire.core.stats",
    "yakiire.core.canonical_json",
    "yakiire.core.strictyaml",
    "yakiire.core.clock",
    "yakiire.core.redact",
)
IMPURE_ROWS: Final[dict[str, tuple[str, ...]]] = {
    "gitexec": ("yakiire.core.proc",),
    "discover": ("yakiire.core.folderhash", "yakiire.core.skillfmt"),
    "signal_adapters": (
        "yakiire.core.lint",
        "yakiire.core.skillfmt",
        "yakiire.core.folderhash",
        "yakiire.security",
    ),
}


def allowed_for(module: str) -> tuple[str, ...]:
    """The internal prefixes a module may import: the pure ones, plus its row if it has one."""
    return PURE_PREFIXES + IMPURE_ROWS.get(module, ())


def is_standard_library(name: str) -> bool:
    return name.partition(".")[0] in sys.stdlib_module_names


def is_under(name: str, prefix: str) -> bool:
    return name == prefix or name.startswith(f"{prefix}.")


def violations(module: str, imported: frozenset[str]) -> list[str]:
    """The imported names that are neither standard library nor under an allowed prefix."""
    allowed = allowed_for(module)
    return sorted(
        name
        for name in imported
        if not is_standard_library(name) and not any(is_under(name, prefix) for prefix in allowed)
    )


def check_folder(folder: Path) -> dict[str, list[str]]:
    """Module name (path below the folder without `.py`) -> its violations, for every module."""
    found = {}
    for path in scan.python_files(folder):
        module = path.relative_to(folder).with_suffix("").as_posix()
        found[module] = violations(module, scan.imported_modules(path))
    return {module: names for module, names in found.items() if names}


def _plant(folder: Path, files: dict[str, str]) -> None:
    for name, source in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")


# --- the real package ------------------------------------------------------------------------


def test_every_market_module_imports_only_what_its_row_allows() -> None:
    assert scan.market_sources() != []
    assert check_folder(scan.MARKET_DIR) == {}


def test_the_table_has_the_three_impure_rows_and_the_pure_prefixes_of_the_contract() -> None:
    assert sorted(IMPURE_ROWS) == ["discover", "gitexec", "signal_adapters"]
    assert len(PURE_PREFIXES) == len(set(PURE_PREFIXES)) == 7
    assert all(prefix.startswith("yakiire.") for prefix in PURE_PREFIXES)


# --- controls: what a row lets through and what it does not ----------------------------------

ALLOWED_SOURCES: Final = {
    "pure module": (
        "models",
        "from __future__ import annotations\nimport hashlib\nimport re\nimport sys\n"
        "from collections.abc import Mapping\nfrom dataclasses import dataclass\n"
        "import urllib.parse\n"
        "from yakiire.market import errors\n"
        "from yakiire.market.models import Plugin\n"
        "from yakiire.core.errors import ConfigError\n"
        "from yakiire.core import stats\n"
        "from yakiire.core.canonical_json import canonical_sha256\n"
        "from yakiire.core.strictyaml import load_mapping\n"
        "from yakiire.core.clock import utc_now\n",
    ),
    "gitexec reads the process runner": (
        "gitexec",
        "from yakiire.core import proc\nfrom yakiire.core.proc import run\n"
        "from yakiire.market.errors import GitError\n",
    ),
    "discover reads the hasher and the skill reader": (
        "discover",
        "from yakiire.core import folderhash, skillfmt\n"
        "from yakiire.core.folderhash import tree_manifest\n"
        "from yakiire.core.skillfmt.parser import read_stage1\n",
    ),
    "signal_adapters reads lint, hasher, skills and the scanner": (
        "signal_adapters",
        "from yakiire.core.lint.engine import lint_paths\n"
        "from yakiire.core import skillfmt\n"
        "from yakiire.core.folderhash import tree_manifest\n"
        "from yakiire.security.scanner import PluginScanner\n"
        "import yakiire.security\n",
    ),
    "a type-checking import of a pure prefix": (
        "ports",
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n"
        "    from yakiire.market.models import X\n",
    ),
}


@pytest.mark.parametrize(("module", "source"), ALLOWED_SOURCES.values(), ids=ALLOWED_SOURCES.keys())
def test_a_module_may_import_what_its_row_allows(tmp_path: Path, module: str, source: str) -> None:
    _plant(tmp_path, {f"{module}.py": source})
    assert check_folder(tmp_path) == {}


REFUSED_SOURCES: Final = {
    "third-party package": ("models", "import pydantic\n", ["pydantic"]),
    "httpx": ("models", "import httpx\n", ["httpx"]),
    "security scanner in a pure module": (
        "models",
        "from yakiire.security import scanner\n",
        ["yakiire.security.scanner"],
    ),
    "security scanner in a module that is not in the table": (
        "newmodule",
        "import yakiire.security\n",
        ["yakiire.security"],
    ),
    "process runner in a pure module": (
        "models",
        "from yakiire.core.proc import run\n",
        ["yakiire.core.proc.run"],
    ),
    "process runner in signal_adapters": (
        "signal_adapters",
        "from yakiire.core import proc\n",
        ["yakiire.core.proc"],
    ),
    "lint in a pure module": ("models", "from yakiire.core import lint\n", ["yakiire.core.lint"]),
    "lint in discover": (
        "discover",
        "from yakiire.core.lint import engine\n",
        ["yakiire.core.lint.engine"],
    ),
    "security scanner in discover": (
        "discover",
        "from yakiire.security.scanner import PluginScanner\n",
        ["yakiire.security.scanner.PluginScanner"],
    ),
    "folder hasher in gitexec": (
        "gitexec",
        "from yakiire.core import folderhash\n",
        ["yakiire.core.folderhash"],
    ),
    "the bare package": ("models", "import yakiire\n", ["yakiire"]),
    "a sibling of an allowed prefix": (
        "models",
        "from yakiire.core import errors_extra\n",
        ["yakiire.core.errors_extra"],
    ),
    "a prefix that only starts like market": (
        "models",
        "import yakiire.marketplace\n",
        ["yakiire.marketplace"],
    ),
    "function-local import": (
        "models",
        "def f() -> None:\n    import pydantic\n",
        ["pydantic"],
    ),
    "type-checking import": (
        "models",
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import jinja2\n",
        ["jinja2"],
    ),
    "relative import": ("models", "from . import sibling\n", [".sibling"]),
    "computed import": (
        "models",
        "import importlib\nimportlib.import_module(name)\n",
        [scan.DYNAMIC_IMPORT],
    ),
    "literal import by importlib": (
        "models",
        "import importlib\nimportlib.import_module('yaml')\n",
        ["yaml"],
    ),
}


@pytest.mark.parametrize(
    ("module", "source", "expected"), REFUSED_SOURCES.values(), ids=REFUSED_SOURCES.keys()
)
def test_a_module_may_not_import_what_its_row_does_not_allow(
    tmp_path: Path, module: str, source: str, expected: list[str]
) -> None:
    _plant(tmp_path, {f"{module}.py": source})
    assert check_folder(tmp_path) == {module: expected}


def test_a_row_belongs_to_the_top_level_module_of_that_name_only(tmp_path: Path) -> None:
    _plant(tmp_path, {"sub/gitexec.py": "from yakiire.core import proc\n"})
    assert check_folder(tmp_path) == {"sub/gitexec": ["yakiire.core.proc"]}


def test_comments_and_strings_import_nothing(tmp_path: Path) -> None:
    _plant(tmp_path, {"models.py": "# import pydantic\nTEXT = 'import httpx'\n"})
    assert check_folder(tmp_path) == {}
