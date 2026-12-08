"""IC-09, the docstring of the matrix file must not contradict the tests of the clause.

A review of step 1 found the module docstring of test_ic_09_exit_code_matrix.py saying that the
internal-error clause does NOT hold for `lint check`, `lint stages` and `scan hash`, that its test
"joins this file when main() maps them", and pointing at a scratch file outside the repository.
`main()` maps them since commit 672ab66 and the clause is tested, green, in
test_ic_09_internal_error.py. A doc-fact that says the opposite of the tests sends a reader after
a defect that is closed, so the docstring must carry no hold-back notice, no path outside the
repository, and must point at the file that holds the clause.
"""

import ast
from pathlib import Path
from typing import Final

CONTRACTS: Final = Path(__file__).resolve().parent
MATRIX_FILE: Final = CONTRACTS / "test_ic_09_exit_code_matrix.py"
INTERNAL_ERROR_FILE_NAME: Final = "test_ic_09_internal_error.py"
HELD_BACK_NOTICE: Final = "HELD BACK"
SCRATCH_FOLDER: Final = "/tmp/"


def module_docstring(path: Path) -> str:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    docstring = ast.get_docstring(tree)
    assert docstring is not None, f"{path.name} has no module docstring"
    return docstring


def test_the_matrix_docstring_holds_back_nothing_and_names_no_scratch_file() -> None:
    docstring = module_docstring(MATRIX_FILE)
    assert HELD_BACK_NOTICE not in docstring
    assert SCRATCH_FOLDER not in docstring


def test_the_matrix_docstring_points_at_the_file_that_holds_the_internal_error_clause() -> None:
    assert INTERNAL_ERROR_FILE_NAME in module_docstring(MATRIX_FILE)
    assert (CONTRACTS / INTERNAL_ERROR_FILE_NAME).is_file()
