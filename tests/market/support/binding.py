"""Find the test modules of a folder that do not bind the no-network fixture (contract C6).

A module is bound when its top level holds both of these, read from the syntax tree and not
from the text, so a comment or a string that mentions the name counts for nothing:

    no_network = fixtures.no_network
    pytestmark = pytest.mark.usefixtures("no_network")      # bare, or inside a list or tuple

When a name is assigned more than once, the last top-level assignment is the one that counts,
as it is for Python itself. A binding inside an `if`, a `def` or a class does not count.
"""

import ast
from pathlib import Path
from typing import Final

FIXTURE_NAME: Final = "no_network"
FIXTURE_SOURCE: Final = "fixtures.no_network"
MARK_NAME: Final = "pytestmark"
MARK_CALL: Final = "pytest.mark.usefixtures"


def find_test_modules(folder: Path) -> list[Path]:
    """Every `test_*.py` below the folder, however deep."""
    return sorted(folder.rglob("test_*.py"))


def _last_value(body: list[ast.stmt], name: str) -> ast.expr | None:
    value: ast.expr | None = None
    for statement in body:
        if isinstance(statement, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name for target in statement.targets
        ):
            value = statement.value
    return value


def _is_the_fixture(value: ast.expr | None) -> bool:
    return value is not None and ast.unparse(value) == FIXTURE_SOURCE


def _marks_with_the_fixture(value: ast.expr | None) -> bool:
    if isinstance(value, ast.List | ast.Tuple):
        return any(_marks_with_the_fixture(item) for item in value.elts)
    if not isinstance(value, ast.Call) or ast.unparse(value.func) != MARK_CALL:
        return False
    return any(isinstance(arg, ast.Constant) and arg.value == FIXTURE_NAME for arg in value.args)


def binds_no_network(source: str) -> bool:
    """True when the module text binds the fixture and marks every test with it.

    A text that does not parse is not bound; it would not collect either.
    """
    try:
        body = ast.parse(source).body
    except (SyntaxError, ValueError):
        return False
    return _is_the_fixture(_last_value(body, FIXTURE_NAME)) and _marks_with_the_fixture(
        _last_value(body, MARK_NAME)
    )


def unbound_modules(folder: Path) -> list[str]:
    """Sorted relative names (posix form) of the test modules below the folder not bound."""
    return sorted(
        path.relative_to(folder).as_posix()
        for path in find_test_modules(folder)
        if not binds_no_network(path.read_text(encoding="utf-8"))
    )
