"""S05 pipeline M3, unit U2: meta-test, every tests/dash/test_*.py binds the isolation.

No conftest may exist, so each module of tests/dash carries its own autouse fixture `_bound`
that calls `support.bind(tmp_path, monkeypatch)`. The checker below reads the modules as syntax
trees; it is first checked on synthetic sources (one that binds, several that do not), then it is
applied to the real folder, so a later module that forgets the binding turns this test red.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from tests.dash import support

HERE = Path(__file__).parent

BOUND_SOURCE = """
import pytest
from tests.dash import support

@pytest.fixture(autouse=True)
def _bound(tmp_path, monkeypatch):
    support.bind(tmp_path, monkeypatch)

def test_x():
    pass
"""

# each of these breaks exactly one part of the binding
BROKEN_SOURCES = {
    "no fixture at all": "from tests.dash import support\n\ndef test_x():\n    pass\n",
    "fixture not autouse": BOUND_SOURCE.replace("(autouse=True)", ""),
    "autouse false": BOUND_SOURCE.replace("autouse=True", "autouse=False"),
    "fixture does not call bind": BOUND_SOURCE.replace(
        "support.bind(tmp_path, monkeypatch)", "monkeypatch.chdir(tmp_path)"
    ),
    "bind from another module": BOUND_SOURCE.replace("support.bind", "other.bind"),
    "bind with other arguments": BOUND_SOURCE.replace(
        "support.bind(tmp_path, monkeypatch)", "support.bind(Path('/x'), monkeypatch)"
    ),
    "bind with swapped arguments": BOUND_SOURCE.replace(
        "support.bind(tmp_path, monkeypatch)", "support.bind(monkeypatch, tmp_path)"
    ),
    "support not imported": BOUND_SOURCE.replace("from tests.dash import support\n", ""),
    "another fixture name": BOUND_SOURCE.replace("def _bound(", "def _other("),
    "bind in a nested function only": BOUND_SOURCE.replace(
        "    support.bind(tmp_path, monkeypatch)",
        "    def inner():\n        support.bind(tmp_path, monkeypatch)",
    ),
}


def _is_autouse_fixture(decorator: ast.expr) -> bool:
    """`@pytest.fixture(autouse=True)` or `@fixture(autouse=True)`."""
    if not isinstance(decorator, ast.Call):
        return False
    func = decorator.func
    named = (isinstance(func, ast.Attribute) and func.attr == "fixture") or (
        isinstance(func, ast.Name) and func.id == "fixture"
    )
    return named and any(
        keyword.arg == "autouse"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is True
        for keyword in decorator.keywords
    )


def _calls_support_bind(function: ast.FunctionDef) -> bool:
    """True when a top-level statement of the body is `support.bind(<arg0>, <arg1>)` with the
    two parameters of the function in order."""
    names = [argument.arg for argument in function.args.args]
    for statement in function.body:
        if not (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)):
            continue
        call = statement.value
        func = call.func
        is_bind = (
            isinstance(func, ast.Attribute)
            and func.attr == "bind"
            and isinstance(func.value, ast.Name)
            and func.value.id == "support"
        )
        passed = [arg.id for arg in call.args if isinstance(arg, ast.Name)]
        if is_bind and len(call.args) == 2 and passed == names and not call.keywords:
            return True
    return False


def _imports_support(tree: ast.Module) -> bool:
    return any(
        isinstance(node, ast.ImportFrom)
        and node.module == "tests.dash"
        and any(alias.name == "support" and alias.asname is None for alias in node.names)
        for node in tree.body
    )


def binds_isolation(source: str) -> bool:
    """True when the module imports support and has the autouse `_bound` fixture calling bind."""
    tree = ast.parse(source)
    if not _imports_support(tree):
        return False
    return any(
        isinstance(node, ast.FunctionDef)
        and node.name == "_bound"
        and len(node.args.args) == 2
        and any(_is_autouse_fixture(decorator) for decorator in node.decorator_list)
        and _calls_support_bind(node)
        for node in tree.body
    )


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


def test_the_checker_accepts_a_bound_module() -> None:
    assert binds_isolation(BOUND_SOURCE) is True


@pytest.mark.parametrize("reason", sorted(BROKEN_SOURCES))
def test_the_checker_reports_a_module_that_does_not_bind(reason: str) -> None:
    assert binds_isolation(BROKEN_SOURCES[reason]) is False, reason


def test_every_test_module_of_tests_dash_binds_the_isolation() -> None:
    modules = sorted(HERE.glob("test_*.py"))
    assert modules, "no test module found in tests/dash"
    unbound = [
        path.name for path in modules if not binds_isolation(path.read_text(encoding="utf-8"))
    ]
    assert unbound == [], f"these modules do not bind support.bind through _bound: {unbound}"


def test_this_module_is_among_the_checked_modules() -> None:
    assert Path(__file__).name in {path.name for path in HERE.glob("test_*.py")}
