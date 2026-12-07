"""The rows of the spec-parity table must be text the reference validator can read.

`skills-ref validate` reads the frontmatter with strictyaml, which refuses flow style: a value that
opens with `[` or `{` (`metadata: [a, b]`) is "Invalid YAML in frontmatter", so the reference would
say invalid for a reason that has nothing to do with the rule the row is about. A row that wants a
list or a mapping writes it in block style. These tests hold the table to that, and the helper that
finds a flow-style value is pinned on its own so that it cannot go blind.
"""

from collections.abc import Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.spec_parity_rows import (
    ALL_ROWS,
    DELIMITER,
    METADATA_LIST,
    SKILL_FILE,
    Row,
    materialize,
)
from yakiire.core.skillfmt import spec_errors

FLOW_OPENERS: Final = ("[", "{")
LIST_MARK: Final = "- "
LONG_VALUE_LENGTH: Final = 5000


def flow_style_lines(text: str) -> list[str]:
    """The frontmatter lines of `text` whose value opens a flow collection, in file order.

    The frontmatter runs from a first line that is exactly `---` to the next such line (or to the
    end of the text when it is never closed); a text that does not start that way has none.
    """
    lines = text.splitlines()
    if not lines or lines[0] != DELIMITER:
        return []
    found: list[str] = []
    for line in lines[1:]:
        if line == DELIMITER:
            break
        if _value_of(line).startswith(FLOW_OPENERS):
            found.append(line)
    return found


def _value_of(line: str) -> str:
    """What follows the key of a `key: value` line, or the mark of a `- item` line, trimmed."""
    stripped = line.strip()
    if stripped.startswith(LIST_MARK):
        return stripped[len(LIST_MARK) :].strip()
    return stripped.partition(":")[2].strip()


def _ids(rows: Sequence[Row]) -> list[str]:
    return [row.id for row in rows]


def _skill_texts(folder: Path) -> list[str]:
    return [
        path.read_text(encoding="utf-8")
        for path in sorted(folder.iterdir())
        if path.name.casefold() == SKILL_FILE.casefold()
    ]


# --- the table ---------------------------------------------------------------------------------


@pytest.mark.parametrize("row", ALL_ROWS, ids=_ids(ALL_ROWS))
def test_no_row_writes_a_flow_style_value_the_reference_cannot_read(
    row: Row, tmp_path: Path
) -> None:
    texts = _skill_texts(materialize(row, tmp_path))
    assert [line for text in texts for line in flow_style_lines(text)] == []


@pytest.mark.parametrize("row_id", ["clean-fixture", "skill-file-in-lower-case", "name-uppercase"])
def test_the_scan_reads_the_skill_file_of_a_written_row_a_fixture_row_and_a_lower_case_file(
    row_id: str, tmp_path: Path
) -> None:
    row = next(row for row in ALL_ROWS if row.id == row_id)
    assert len(_skill_texts(materialize(row, tmp_path))) == 1


def test_the_row_with_no_skill_file_has_nothing_to_scan(tmp_path: Path) -> None:
    row = next(row for row in ALL_ROWS if row.id == "skill-file-missing")
    assert _skill_texts(materialize(row, tmp_path)) == []


def test_the_metadata_row_writes_its_list_in_block_style(tmp_path: Path) -> None:
    text = METADATA_LIST.files[SKILL_FILE]
    assert "metadata:\n  - a\n  - b\n" in text
    assert "[" not in text
    assert spec_errors(materialize(METADATA_LIST, tmp_path)) == [
        "SK-FM-006: metadata must be a mapping, found a list"
    ]


# --- the helper that finds them -----------------------------------------------------------------


def _skill(*frontmatter: str) -> str:
    return "\n".join([DELIMITER, *frontmatter, DELIMITER, "body", ""])


@pytest.mark.parametrize(
    "line",
    [
        "metadata: [a, b]",
        "metadata: {a: b}",
        "metadata:   [a]",
        "  - [a, b]",
        "- {a: b}",
        "-   [a]",
        "-a: [b]",
    ],
)
def test_a_value_that_opens_a_flow_collection_is_found(line: str) -> None:
    assert flow_style_lines(_skill("name: x", line)) == [line]


@pytest.mark.parametrize(
    "line",
    [
        "metadata:",
        "metadata:\n  - a\n  - b",
        'description: "[a, b]"',
        "description: 'x {y}'",
        "description: a [b] c",
        "description: (a)",
        "description: <a>",
        "description: *a",
        "description: &a",
        "description: !a",
        "description: |",
        "description: >",
        "  - a",
        "  a: b",
        "-[a]",
        "-{a}",
        "[",
    ],
)
def test_a_value_that_does_not_open_a_flow_collection_is_not_found(line: str) -> None:
    assert flow_style_lines(_skill("name: x", line)) == []


@pytest.mark.parametrize("blank", [" ", "\t", "\n", "  \t  "])
def test_a_blank_only_text_or_line_has_nothing_to_find(blank: str) -> None:
    assert flow_style_lines(blank) == []
    assert flow_style_lines(_skill(blank)) == []
    assert flow_style_lines(_skill(f"key:{blank}")) == []
    assert flow_style_lines(_skill(f"- {blank}")) == []


def test_an_empty_text_has_nothing_to_find() -> None:
    assert flow_style_lines("") == []


def test_the_lines_found_come_back_in_the_order_of_the_file() -> None:
    first, second, third = "a: [1]", "b: {2: 3}", "- [4]"
    text = _skill(first, "c: plain", second, "d: [", third)
    assert flow_style_lines(text) == [first, second, "d: [", third]


def test_a_long_value_is_found_whole() -> None:
    line = "metadata: [" + "a, " * LONG_VALUE_LENGTH + "b]"
    assert flow_style_lines(_skill(line)) == [line]


def test_only_the_frontmatter_is_looked_at() -> None:
    body_only = f"{DELIMITER}\nname: x\n{DELIMITER}\nmetadata: [a]\n- [b]\n"
    assert flow_style_lines(body_only) == []
    assert flow_style_lines(f"intro\n{DELIMITER}\nmetadata: [a]\n{DELIMITER}\n") == []
    assert flow_style_lines(f" {DELIMITER}\nmetadata: [a]\n{DELIMITER}\n") == []


def test_a_frontmatter_that_is_never_closed_is_looked_at_to_the_end() -> None:
    assert flow_style_lines(f"{DELIMITER}\nname: x\nmetadata: [a]\n") == ["metadata: [a]"]


def test_a_delimiter_with_a_trailing_blank_does_not_close_the_frontmatter() -> None:
    text = f"{DELIMITER}\nname: x\n{DELIMITER} \nmetadata: [a]\n{DELIMITER}\n"
    assert flow_style_lines(text) == ["metadata: [a]"]
