"""LOW note: the `roots.py` exemption of the no-real-home scan is keyed on the file name.

`test_no_real_home_static.outside_default_roots` lets a real-home or ambient read through when the
file is NAMED `roots.py` and the function is `default_roots`, so a nested
`install/<pkg>/roots.py::default_roots` would read the real home unseen. That scan is not edited.
The hole is made unreachable instead: exactly one file named `roots.py` exists below `install/`, its
path is `install/roots.py`, and a function named `default_roots` is defined only there.

Mutation check: add `install/sub/roots.py` holding `def default_roots(): ...` and the first two
tests turn red. The name-keyed scan is not designed to catch a nested `roots.py`: it can go red or
stay green by accident (it keys its table on the bare file name, so the nested file may overwrite
the top entry), which is why the two tests here are the real guard and not that scan. The last
tests run the same helpers over a synthetic tree so that they are known to fail on such a file.
"""

import ast
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.support.paths import SRC

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

INSTALL_ROOT: Final = SRC / "yakiire" / "install"
ROOTS_FILE: Final = "roots.py"
EXEMPT_FUNCTION: Final = "default_roots"


def roots_files(root: Path) -> list[str]:
    """POSIX paths below `root` of every file named `roots.py` (any letter case), sorted."""
    return sorted(
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and path.name.lower() == ROOTS_FILE
    )


def definitions_of(root: Path, function: str) -> list[str]:
    """One entry per definition (function, async function or method) of `function` below `root`."""
    found: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        found.extend(
            path.relative_to(root).as_posix()
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == function
        )
    return found


def synthetic_install(base: Path, nested: str) -> Path:
    """An `install/` tree with the top `roots.py` and one more file at `nested` that reads home."""
    root = base / "install"
    (root / Path(nested).parent).mkdir(parents=True)
    (root / ROOTS_FILE).write_text(f"def {EXEMPT_FUNCTION}():\n    return 1\n", encoding="utf-8")
    (root / nested).write_text(
        f"class Reader:\n    def {EXEMPT_FUNCTION}(self):\n        return 2\n", encoding="utf-8"
    )
    return root


def test_exactly_one_file_named_roots_py_exists_below_install_and_it_is_the_top_one() -> None:
    assert INSTALL_ROOT.is_dir()
    assert roots_files(INSTALL_ROOT) == [ROOTS_FILE]


def test_default_roots_is_defined_once_and_only_in_the_top_roots_py() -> None:
    assert definitions_of(INSTALL_ROOT, EXEMPT_FUNCTION) == [ROOTS_FILE]


def test_a_nested_roots_py_is_seen_by_the_file_check(tmp_path: Path) -> None:
    root = synthetic_install(tmp_path, "sub/roots.py")
    assert roots_files(root) == [ROOTS_FILE, "sub/roots.py"]
    assert roots_files(root) != [ROOTS_FILE]


def test_a_second_definition_of_default_roots_is_seen_wherever_it_hides(tmp_path: Path) -> None:
    root = synthetic_install(tmp_path, "sub/other.py")
    assert definitions_of(root, EXEMPT_FUNCTION) == [ROOTS_FILE, "sub/other.py"]
    assert roots_files(root) == [ROOTS_FILE]


def test_a_shouting_spelling_of_the_file_name_is_seen_too(tmp_path: Path) -> None:
    root = synthetic_install(tmp_path, "sub/Roots.py")
    assert len(roots_files(root)) == 2
