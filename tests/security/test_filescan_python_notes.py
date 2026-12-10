"""Only a Python file is read with the syntax tree, so only it can have a note about one.

A code file that is not Python (a shell script, a JavaScript file) is read by the regexes alone and
says nothing about a tree; a `.py` file that is not code (a prose file with that name) is not read
with the tree either. The suffix is matched in any letter case, like every name the scanner reads.
"""

import pytest

from tests.security.code_helpers import code_view
from tests.security.rule_helpers import make_ctx, make_view
from yakiire.security.filescan import scan_view


@pytest.mark.parametrize(
    "rel", ["scripts/run.sh", "scripts/run.js", "scripts/run.py.txt", "scripts/py", "scripts/x.pyc"]
)
def test_a_code_file_that_is_not_python_has_no_note_about_a_tree(rel: str) -> None:
    found = scan_view(code_view("eval(x\n", rel), make_ctx())
    assert found.notes == ()
    assert found.reasons == ()


@pytest.mark.parametrize("rel", ["scripts/r.py", "scripts/R.PY", "scripts/r.Py", "a/b/c.pY"])
def test_a_python_file_that_does_not_parse_is_noted_whatever_the_case_of_its_suffix(
    rel: str,
) -> None:
    found = scan_view(code_view("eval(x\n", rel), make_ctx())
    assert found.notes == (f"{rel}: not parsed (syntax_error)",)


def test_a_python_named_file_that_is_prose_is_not_read_with_the_tree() -> None:
    found = scan_view(make_view("eval(x\n", "docs/notes.py"), make_ctx())
    assert found.notes == ()


EXEC_002 = "SCAN-EXEC-002"
EXEC_003 = "SCAN-EXEC-003"


def test_the_tree_is_read_when_only_one_of_its_two_rules_is_wanted() -> None:
    text = "import pickle\neval(x)\ny = pickle.loads(z)\n"
    both = scan_view(code_view(text, "scripts/r.py"), make_ctx())
    assert {(each.rule_id, each.line) for each in both.findings} >= {(EXEC_002, 2), (EXEC_003, 3)}

    no_exec_002 = scan_view(
        code_view(text, "scripts/r.py"), make_ctx(), without=frozenset({EXEC_002})
    )
    assert {each.rule_id for each in no_exec_002.findings} == {EXEC_003}

    no_exec_003 = scan_view(
        code_view(text, "scripts/r.py"), make_ctx(), without=frozenset({EXEC_003})
    )
    assert {(each.rule_id, each.confidence) for each in no_exec_003.findings} == {(EXEC_002, 0.8)}


def test_a_python_file_is_not_parsed_when_neither_of_the_two_rules_is_wanted() -> None:
    both_off = frozenset({EXEC_002, EXEC_003})
    found = scan_view(code_view("eval(x\n", "scripts/r.py"), make_ctx(), without=both_off)
    assert found.notes == () and not {each.rule_id for each in found.findings} & both_off


def test_a_python_file_is_parsed_for_the_one_rule_that_is_wanted() -> None:
    rel = "scripts/r.py"
    for off in (EXEC_002, EXEC_003):
        found = scan_view(code_view("eval(x\n", rel), make_ctx(), without=frozenset({off}))
        assert found.notes == (f"{rel}: not parsed (syntax_error)",), off
