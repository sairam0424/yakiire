"""S12 part 2, wave 1 (unit N1): `yakiire.security.extension` stays a pure, import-free seam.

The scanner package may not know that a database, a ledger or a child process exists, and importing
the seam must cost nothing. Two views pin that. The syntax tree of the module: no import of the
supplychain package, sqlite3, subprocess, importlib, os, shutil or tempfile (nor of `re`, and no
`compile` call, so no regular expression is built at import), no call that opens, writes or runs
anything, and the baseline and model types only under `TYPE_CHECKING`. And a fresh interpreter:
importing the module after `yakiire.security` loads none of the heavy modules that package did not
already load, and asking `extension_from` for an extension that is not there does not go looking
for one in supplychain.
"""

import ast
import json
import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest

from tests.support.paths import SRC

MODULE_PATH: Final = SRC / "yakiire" / "security" / "extension.py"
MODULE: Final = "yakiire.security.extension"
BANNED_IMPORTS: Final = (
    "yakiire.supplychain",
    "sqlite3",
    "subprocess",
    "importlib",
    "os",
    "shutil",
    "tempfile",
    "re",
    "socket",
    "urllib",
    "runpy",
)
TYPE_ONLY_MODULES: Final = ("yakiire.security.baseline", "yakiire.security.models")
RUNTIME_IMPORTS: Final = frozenset(
    {
        "unicodedata",
        "collections.abc",
        "dataclasses",
        "pathlib",
        "typing",
        "yakiire.security.errors",
    }
)
FORBIDDEN_FUNCTIONS: Final = frozenset(
    {"open", "exec", "eval", "compile", "__import__", "input", "print"}
)
FORBIDDEN_METHODS: Final = frozenset(
    {
        "compile",
        "open",
        "read_text",
        "read_bytes",
        "write_text",
        "write_bytes",
        "mkdir",
        "unlink",
        "touch",
        "chmod",
        "rename",
        "replace",
        "stat",
        "lstat",
        "exists",
        "resolve",
        "environ",
        "getenv",
    }
)
HEAVY: Final = (
    "yakiire.supplychain",
    "sqlite3",
    "subprocess",
    "yakiire.security.scanner",
    "ruamel",
)

# The child imports the scanner package alone, notes what it loaded, imports the seam, and reports
# what is new, which heavy modules are among it, and whether a refused lookup loaded supplychain.
PROBE: Final = (
    "import json, sys\n"
    "import yakiire.security\n"
    "before = frozenset(sys.modules)\n"
    "import yakiire.security.extension as seam\n"
    "after = frozenset(sys.modules)\n"
    "new = sorted(after - before)\n"
    "heavy = {heavy!r}\n"
    "bad = [m for m in new if m in heavy or m.startswith(tuple(h + '.' for h in heavy))]\n"
    "try:\n"
    "    seam.extension_from(None)\n"
    "except seam.ExtensionUnavailable:\n"
    "    refused = True\n"
    "else:\n"
    "    refused = False\n"
    "loaded_after_lookup = sorted(m for m in sys.modules if m.startswith('yakiire.supplychain'))\n"
    "print(json.dumps({{'new': new, 'bad': bad, 'refused': refused,\n"
    "                   'supplychain': loaded_after_lookup}}))\n"
)


def parsed() -> ast.Module:
    return ast.parse(MODULE_PATH.read_text(encoding="utf-8"))


def import_nodes(tree: ast.AST) -> list[ast.Import | ast.ImportFrom]:
    return [node for node in ast.walk(tree) if isinstance(node, ast.Import | ast.ImportFrom)]


def names_of(node: ast.Import | ast.ImportFrom) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    assert node.level == 0 and node.module is not None, "a relative import hides its target"
    return [node.module] + [f"{node.module}.{alias.name}" for alias in node.names]


def under_type_checking(tree: ast.Module) -> set[int]:
    """The ids of every node inside an `if TYPE_CHECKING:` body."""
    inside: set[int] = set()
    for node in ast.walk(tree):
        guarded = isinstance(node, ast.If) and ast.unparse(node.test) == "TYPE_CHECKING"
        if guarded:
            assert isinstance(node, ast.If)
            for child in node.body:
                inside.update(id(sub) for sub in ast.walk(child))
    return inside


def runtime_import_modules(tree: ast.Module) -> set[str]:
    inside = under_type_checking(tree)
    modules: set[str] = set()
    for node in import_nodes(tree):
        if id(node) in inside:
            continue
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        else:
            assert node.module is not None
            modules.add(node.module)
    return modules


def matches(name: str, banned: str) -> bool:
    return name == banned or name.startswith(banned + ".")


def test_the_module_file_exists_where_the_probe_expects_it() -> None:
    assert MODULE_PATH.is_file()


def test_no_import_anywhere_in_the_module_reaches_a_banned_module() -> None:
    hits = sorted(
        (banned, name)
        for node in import_nodes(parsed())
        for name in names_of(node)
        for banned in BANNED_IMPORTS
        if matches(name, banned)
    )
    assert hits == []


def test_the_runtime_imports_are_exactly_the_five_standard_modules_and_the_errors() -> None:
    assert runtime_import_modules(parsed()) == RUNTIME_IMPORTS


@pytest.mark.parametrize("target", TYPE_ONLY_MODULES)
def test_the_baseline_and_model_modules_are_imported_only_under_type_checking(
    target: str,
) -> None:
    tree = parsed()
    inside = under_type_checking(tree)
    found = [node for node in import_nodes(tree) if any(matches(n, target) for n in names_of(node))]
    assert found, f"{target} is no longer imported for the type checker, update the contract"
    assert all(id(node) in inside for node in found)


def test_the_module_calls_nothing_that_opens_writes_runs_or_compiles() -> None:
    functions: set[str] = set()
    methods: set[str] = set()
    for node in ast.walk(parsed()):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                functions.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                methods.add(node.func.attr)
    assert functions & FORBIDDEN_FUNCTIONS == set()
    assert methods & FORBIDDEN_METHODS == set()


def test_the_module_never_names_re_compile_or_the_environment() -> None:
    attributes = {
        (node.value.id, node.attr)
        for node in ast.walk(parsed())
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
    }
    assert ("re", "compile") not in attributes
    assert not {pair for pair in attributes if pair[0] in {"os", "sys"}}


def run_probe(flag: str) -> dict[str, object]:
    code = PROBE.format(heavy=HEAVY)
    result = subprocess.run(
        [sys.executable, flag, "-c", code],
        capture_output=True,
        text=True,
        cwd=Path(SRC),
        check=False,
    )
    assert result.returncode == 0, result.stderr
    loaded = json.loads(result.stdout)
    assert isinstance(loaded, dict)
    return loaded


def test_a_fresh_interpreter_loads_nothing_heavy_by_importing_the_seam() -> None:
    loaded = run_probe("-I")
    new = loaded["new"]
    assert isinstance(new, list)
    assert MODULE in new, "the probe did not import the seam, so it proves nothing"
    assert loaded["bad"] == []


def test_importing_the_seam_loads_no_other_module_of_the_package() -> None:
    new = run_probe("-I")["new"]
    assert isinstance(new, list)
    assert [name for name in new if name.startswith("yakiire")] == [MODULE]


def test_a_refused_lookup_does_not_go_and_load_the_supplychain_package() -> None:
    loaded = run_probe("-I")
    assert loaded["refused"] is True
    assert loaded["supplychain"] == []
