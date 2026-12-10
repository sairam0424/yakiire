"""The reference rules on blanks inside names and in front of text (S01 5.4, SK-REF-001 to 004).

A blank is a character of a name like any other: a folder can be called ` refs` and a file
`a.md `, and the rules read, find and name them by that name, never trimmed. A line, and the lines
before it, are placed where they are: blank lines and blanks in front of a line move its line and
its column, never what it says. The edges of the two patterns that decide whether a long reference
opens with its contents (a Contents heading, a list item) are held for every blank they take and
every marker they stop at.
"""

from pathlib import Path

import pytest

from tests.core.lint.folders import Files, lines_of, lint_body
from tests.core.lint.helpers import shape

BLANKS = [" ", "\t", " \t "]
BLANK_IDS = ["a space", "a tab", "mixed"]
NESTED_HINT = "link every reference from SKILL.md itself"
CONTENTS_HINT = "start the file with a Contents heading or a list of its sections"
LONG = 101


# --- nested references: blanks in names --------------------------------------------------------


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_folder_with_a_blank_in_its_name_is_read_and_its_links_are_taken_from_it(
    tmp_path: Path, blank: str
) -> None:
    folder = f"{blank}refs"
    files: Files = {f"{folder}/a.md": "see [b](b.md)\n", f"{folder}/b.md": "# B\n"}
    result = lint_body(tmp_path, f"read [a](<{folder}/a.md>)\n", "SK-REF", files=files)
    (item,) = result.findings
    assert shape(item) == (
        "SK-REF-002",
        "warn",
        f"{folder}/a.md links {folder}/b.md, a second level of references",
        1,
        9,
        NESTED_HINT,
        {"reason": "nested_reference", "ref": f"{folder}/b.md"},
    )
    assert item.file == f"skill/{folder}/a.md"


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_reference_in_a_folder_with_a_blank_in_its_name_that_links_itself_is_not_nested(
    tmp_path: Path, blank: str
) -> None:
    folder = f"{blank}refs{blank}"
    files: Files = {f"{folder}/a.md": "see [me](a.md) and [me again](./a.md)\n"}
    result = lint_body(tmp_path, f"read [a](<{folder}/a.md>)\n", "SK-REF", files=files)
    assert result.findings == ()


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_file_whose_name_ends_in_a_blank_is_no_markdown_file(tmp_path: Path, blank: str) -> None:
    name = f"references/a.md{blank}"
    files: Files = {name: "see [b](b.md)\n", "references/b.md": "# B\n"}
    result = lint_body(tmp_path, f"read [a](<{name}>)\n", "SK-REF", files=files)
    assert result.findings == ()


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_link_to_a_file_with_blanks_around_its_name_is_not_the_file_without_them(
    tmp_path: Path, blank: str
) -> None:
    files: Files = {"references/a.md": "# A\n"}
    result = lint_body(tmp_path, f"read [a](<references/a.md{blank}>)\n", "SK-REF-001", files=files)
    (item,) = result.findings
    assert dict(item.data) == {"reason": "missing_target", "ref": f"references/a.md{blank}"}


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_script_whose_name_ends_in_a_blank_is_read_by_that_name(
    tmp_path: Path, blank: str
) -> None:
    files: Files = {f"scripts/run.py{blank}": "name = input()\n"}
    result = lint_body(tmp_path, "nothing to link\n", "SK-SCRIPT-001", files=files)
    (item,) = result.findings
    assert item.file == f"skill/scripts/run.py{blank}"
    assert dict(item.data)["file"] == f"scripts/run.py{blank}"


# --- nested references: blanks in front of text -----------------------------------------------


@pytest.mark.parametrize(
    "lead", ["\n\n", "\t\n \n", "   ", "\n\n\t  "], ids=["lines", "mixed", "indent", "both"]
)
def test_the_blanks_before_a_link_of_a_nested_file_move_its_line_and_column(
    tmp_path: Path, lead: str
) -> None:
    files: Files = {"references/a.md": f"{lead}see [b](b.md)\n", "references/b.md": "# B\n"}
    result = lint_body(tmp_path, "read [a](references/a.md)\n", "SK-REF-002", files=files)
    (item,) = result.findings
    line = lead.count("\n") + 1
    indent = len(lead.rpartition("\n")[2])
    assert (item.line, item.col) == (line, indent + 9)


@pytest.mark.parametrize("indent", ["    ", "     ", "\t", " \t", "  \t"])
def test_a_definition_indented_by_four_columns_or_a_tab_on_the_first_line_names_no_file(
    tmp_path: Path, indent: str
) -> None:
    files: Files = {"docs/my notes.md": "see [b](b.md)\n", "docs/b.md": "# B\n"}
    body = f"{indent}[a]: <docs/my notes.md>\n"
    assert lint_body(tmp_path, body, "SK-REF", files=files).findings == ()


@pytest.mark.parametrize("indent", ["", " ", "  ", "   "])
def test_a_definition_indented_by_up_to_three_spaces_on_the_first_line_names_its_file(
    tmp_path: Path, indent: str
) -> None:
    files: Files = {"docs/my notes.md": "see [b](b.md)\n", "docs/b.md": "# B\n"}
    body = f"{indent}[a]: <docs/my notes.md>\n"
    (item,) = lint_body(tmp_path, body, "SK-REF", files=files).findings
    assert item.rule_id == "SK-REF-002"


# --- a long reference: where its contents are --------------------------------------------------


def _long(tmp_path: Path, text: str) -> list[str]:
    result = lint_body(
        tmp_path, "nothing to link\n", "SK-REF-003", files={"references/big.md": text}
    )
    return [str(dict(item.data)["reason"]) for item in result.findings]


def _filled(head: str) -> str:
    return head + lines_of(LONG - head.count("\n"))


@pytest.mark.parametrize(
    "lead", ["\n" * 5, "\t\n \n\n\n\n", " \n" * 5], ids=["newlines", "mixed", "blank lines"]
)
def test_blank_lines_before_a_fence_do_not_move_it_off_the_list_inside_it(
    tmp_path: Path, lead: str
) -> None:
    fenced = "```\n" + "".join(f"- item {number}\n" for number in range(8)) + "```\n"
    assert _long(tmp_path, _filled(lead + fenced)) == ["no_contents"]
