"""S12 step 2: `import yakiire.supplychain` is free, and its public names are lazy (PEP 562).

What is pinned:

- a bare import, in a fresh interpreter (`python -I`, IC-13 style), loads no module of the package
  below it, none of the engine modules (policy, gate, ledger, lockfile, store, revocation,
  skillspector, verify) and no database library (`sqlite3`); the probe sees the import it is asked
  about;
- reading a public name imports the one module that holds it and the modules of the package that
  module itself imports, and nothing else of the package: `EXPORTS` and `IMPORTS` are the oracle of
  that table, written here and not derived from the package (a step that adds a public name adds
  its row, and the modules the new module itself imports);
- the lazy lookup gives the very object of its module, caches it, lists it in `dir` (read in a
  fresh interpreter: in this process an earlier test has cached every name already, which would
  hide a `dir` that leaves the lazy names out), and raises `AttributeError` that names the package
  for any other name;
- the file of the package imports only the standard library at the top level (the type checker
  names go under `TYPE_CHECKING`) and runs no call at import.

The package is imported inside the test bodies, so that each test fails on its own while it is
absent.
"""

import ast
import importlib
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Final

import pytest

from tests.contracts.helpers_a_ast import matching_import
from tests.contracts.helpers_a_probe import loaded_modules
from tests.support.adversarial import CLI_TIMEOUT_S, cli_environment

PACKAGE: Final = "yakiire.supplychain"
# public name -> the one module of the package that holds it
EXPORTS: Final = {
    "ApprovalRequiresTerminal": "errors",
    "ApprovalSource": "views",
    "LedgerEventView": "views",
    "LedgerTampered": "errors",
    "LockCorrupt": "errors",
    "LockVersionUnsupported": "errors",
    "PolicyError": "errors",
    "REVOCATION_KINDS": "views",
    "RevocationHit": "views",
    "RevocationView": "views",
    "StoreError": "errors",
    "SupplychainError": "errors",
    "evaluate_install": "gate",
    "InstallCandidate": "gate",
    "GateDecision": "gate",
    "provenance_level": "provenance",
    "ProvenanceResult": "provenance",
}
# module -> the modules of the package it imports at its top level (step 4: the gate)
IMPORTS: Final = {
    "errors": (),
    "views": (),
    "policy": ("errors",),
    "provenance": ("policy",),
    "gate": ("errors", "policy", "provenance", "views"),
}
ENGINE_MODULES: Final = (
    "policy",
    "gate",
    "ledger",
    "lockfile",
    "store",
    "revocation",
    "skillspector",
    "verify",
)


def _package() -> ModuleType:
    return importlib.import_module(PACKAGE)


def _below(loaded: frozenset[str]) -> list[str]:
    return sorted(name for name in loaded if name.startswith(PACKAGE + "."))


def _with_imports(module: str) -> list[str]:
    """The module and, transitively, the modules of the package that `IMPORTS` says it imports."""
    seen: set[str] = set()
    pending = [module]
    while pending:
        current = pending.pop()
        if current not in seen:
            seen.add(current)
            pending.extend(IMPORTS[current])
    return sorted(f"{PACKAGE}.{name}" for name in seen)


def _dir_in_a_fresh_interpreter(cwd: Path) -> tuple[list[str], list[str]]:
    """`dir(yakiire.supplychain)` of a fresh interpreter (`-I`, nothing read yet, so no lazy name is
    cached in the namespace) and the modules below the package that the call left loaded."""
    code = (
        "import json, sys\n"
        f"import {PACKAGE} as package\n"
        "names = dir(package)\n"
        f"below = sorted(n for n in sys.modules if n.startswith({PACKAGE + '.'!r}))\n"
        "print(json.dumps([names, below]))\n"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=cwd,
        env=cli_environment(None, home=cwd),
        capture_output=True,
        timeout=CLI_TIMEOUT_S,
        check=False,
    )
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    names, below = json.loads(done.stdout.splitlines()[-1])
    return names, below


def test_a_bare_import_loads_no_module_of_the_package_below_it(tmp_path: Path) -> None:
    loaded = loaded_modules(f"import {PACKAGE}", cwd=tmp_path)
    assert {"yakiire", PACKAGE} <= loaded
    assert _below(loaded) == []


def test_a_bare_import_loads_none_of_the_engine_modules_and_no_database_library(
    tmp_path: Path,
) -> None:
    loaded = loaded_modules(f"import {PACKAGE}", cwd=tmp_path)
    banned = [f"{PACKAGE}.{name}" for name in ENGINE_MODULES] + ["sqlite3"]
    assert sorted(name for name in loaded if matching_import(name, banned)) == []


@pytest.mark.parametrize("name", sorted(EXPORTS))
def test_reading_a_public_name_loads_only_the_module_that_holds_it_and_what_it_imports(
    tmp_path: Path, name: str
) -> None:
    statement = f"import {PACKAGE}\nvalue = getattr({PACKAGE}, {name!r})"
    loaded = loaded_modules(statement, cwd=tmp_path)
    assert _below(loaded) == _with_imports(EXPORTS[name])


def test_the_all_list_is_the_table_of_public_names() -> None:
    assert sorted(_package().__all__) == sorted(EXPORTS)


def test_a_public_name_is_the_object_of_its_module() -> None:
    package = _package()
    for name, module in EXPORTS.items():
        holder = importlib.import_module(f"{PACKAGE}.{module}")
        assert getattr(package, name) is getattr(holder, name)


def test_a_lazy_read_is_cached_in_the_namespace_of_the_package() -> None:
    package = _package()
    value = package.PolicyError
    assert vars(package)["PolicyError"] is value


def test_dir_lists_every_public_name(tmp_path: Path) -> None:
    names, below = _dir_in_a_fresh_interpreter(tmp_path)
    assert set(EXPORTS) <= set(names)
    assert below == []


def test_a_star_import_resolves_every_public_name() -> None:
    namespace: dict[str, object] = {}
    exec(f"from {PACKAGE} import *", namespace)
    assert set(EXPORTS) <= set(namespace)


def test_an_unknown_name_is_an_attribute_error_that_names_the_package() -> None:
    package = _package()
    missing = "no_such_name_at_all"
    with pytest.raises(AttributeError, match=PACKAGE.replace(".", r"\.")) as caught:
        getattr(package, missing)
    assert missing in str(caught.value)
    assert not hasattr(package, missing)


def test_the_package_file_imports_only_the_standard_library_and_runs_no_call() -> None:
    package = _package()
    assert package.__file__ is not None
    body = ast.parse(Path(package.__file__).read_text(encoding="utf-8")).body
    for position, node in enumerate(body):
        if isinstance(node, ast.Import):
            roots = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            roots = [node.module or ""]
        elif isinstance(node, ast.If):
            assert ast.unparse(node.test) == "TYPE_CHECKING"
            continue
        elif isinstance(node, ast.Expr):
            assert position == 0
            assert isinstance(node.value, ast.Constant)
            continue
        else:
            continue
        assert all(root.split(".")[0] in sys.stdlib_module_names for root in roots), ast.dump(node)
    calls = [
        node
        for statement in body
        if not isinstance(statement, ast.FunctionDef)
        for node in ast.walk(statement)
        if isinstance(node, ast.Call)
    ]
    assert calls == []
