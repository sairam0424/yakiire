"""A Python file that starts with a byte order mark is read with the syntax tree like any other.

Python runs such a file (the tokenizer drops one mark at the start of the bytes it reads), but
`ast.parse` of a string refuses the same mark as an invalid character. The rule gave such a file no
tree, and the regex form that then reads it knows `eval` and nothing else: `os.system`, `exec` and
`subprocess` with a shell were invisible, so a script saved by an editor that writes a mark, or by
an attacker who wants the rule blind, had no SCAN-EXEC-002 at all. One mark at the very start is
now left out of what is parsed; the finding is anchored where the view has the text, so the mark
still counts as the first column of the first line. Only that one mark is dropped, as Python does:
a second one, or one anywhere else, is still an invalid character and the file is read by regex.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.security.code_helpers import code_view
from tests.security.rule_helpers import make_ctx
from tests.support.trees import write_tree
from yakiire.security.models import ScanOptions, Severity
from yakiire.security.rules.pyast import ERROR_SYNTAX, PyScan, scan_python
from yakiire.security.scanner import scan_skill

BOM: Final = "\ufeff"
EXEC_002: Final = "SCAN-EXEC-002"
EXEC_003: Final = "SCAN-EXEC-003"
SKILL_MD: Final = b"---\nname: demo\ndescription: Demo skill. Use when testing.\n---\n# Demo\n"

type Spot = tuple[str, int, int, str]  # rule, line, column, note


def scan(source: str) -> PyScan:
    return scan_python(code_view(source), make_ctx())


def spots(source: str) -> list[Spot]:
    return [(f.rule_id, f.line, f.col, f.note) for f in scan(source).findings]


def test_a_file_with_a_leading_mark_is_parsed_and_its_shell_call_is_found() -> None:
    result = scan(f"{BOM}import os\nos.system(cmd)\n")
    assert (result.parsed, result.error) == (True, None)
    (found,) = result.findings
    assert (found.rule_id, found.severity, found.confidence) == (EXEC_002, Severity.HIGH, 0.8)
    assert (found.line, found.col, found.note) == (2, 1, "os.system")


@pytest.mark.parametrize(
    "source",
    [
        "import os\nos.system(cmd)\n",
        "x = 1\nexec(payload)\n",
        "import os\n\nx = os.popen(cmd)\n",
        "import subprocess\nsubprocess.run(cmd, shell=True)\n",
        "from os import system as run\nrun(cmd)\n",
        "value = 'A' * 1\nblob = '" + "A" * 200 + "'\n",
        "a = 1\r\nb = 2\r\neval(x)\r\n",
    ],
    ids=["os-system", "exec", "os-popen", "subprocess-shell", "alias", "long-literal", "crlf"],
)
def test_a_leading_mark_changes_no_finding_of_the_file_below_its_first_line(source: str) -> None:
    assert spots(BOM + source) == spots(source)
    assert spots(source) != []


@pytest.mark.parametrize(
    ("source", "column"),
    [
        ("eval(x)\n", 1),
        ("x = 1; eval(y)\n", 8),
        ("x = 'é€'; eval(y)\n", 11),
        ("x = '\U0001f600'; eval(y)\n", 10),
    ],
    ids=["start", "after-a-statement", "after-wide-characters", "after-an-emoji"],
)
def test_the_mark_is_a_column_of_the_first_line_as_it_is_in_the_view(
    source: str, column: int
) -> None:
    assert spots(source) == [(EXEC_002, 1, column, "eval")]
    assert spots(BOM + source) == [(EXEC_002, 1, column + 1, "eval")]


def test_the_view_and_the_finding_agree_on_the_column_of_the_first_line() -> None:
    source = f"{BOM}x = 'é€'; eval(y)\n"
    view = code_view(source)
    (found,) = scan_python(view, make_ctx()).findings
    assert view.lines[found.line - 1][found.col - 1 :].startswith("eval(y)")


def test_a_file_that_is_only_a_mark_is_parsed_and_has_nothing_to_say() -> None:
    assert scan(BOM) == PyScan((), True, None)
    assert scan(f"{BOM}\n") == PyScan((), True, None)


def test_a_second_mark_or_a_mark_further_in_is_an_invalid_character_as_it_is_for_python() -> None:
    for source in (f"{BOM}{BOM}eval(x)\n", f"x = 1\n{BOM}eval(x)\n", f"x = 1; {BOM}\neval(x)\n"):
        result = scan(source)
        assert (result.parsed, result.error, result.findings) == (False, ERROR_SYNTAX, ())


def test_a_file_with_a_mark_and_a_syntax_error_is_still_read_by_regex() -> None:
    result = scan(f"{BOM}def (:\n")
    assert (result.parsed, result.error, result.findings) == (False, ERROR_SYNTAX, ())


def test_a_long_literal_is_found_on_the_first_line_after_the_mark() -> None:
    source = f"{BOM}payload = '{'A' * 200}'\n"
    assert spots(source) == [(EXEC_003, 1, 12, "")]


def test_a_scan_of_a_folder_finds_the_call_in_a_script_that_starts_with_a_mark(
    tmp_path: Path,
) -> None:
    script = f"{BOM}import os\nos.system(cmd)\n".encode()
    root = write_tree(tmp_path / "s", {"SKILL.md": SKILL_MD, "scripts/run.py": script})
    result = scan_skill(root, ScanOptions())
    found = [(f.rule_id, f.file, f.line, f.col, f.note) for f in result.findings]
    assert (EXEC_002, "scripts/run.py", 2, 1, "os.system") in found
    assert result.completeness.notes == ()
    assert result.completeness.is_complete
