"""The frontmatter reader on a block that is indented as a whole (S12 5.2 step 3, contract IC-06).

YAML reads `  name: x` and its sisters as one mapping whose keys all sit in column 2, so a skill
written that way loads in Claude with its hooks and its allowed tools. A reader that looked for
keys in column 0 only would find none, and PERM-001 and PERM-002 would stay silent on a skill that
the linter (S01, which reads the same keys with a YAML parser) reports. The key column is the
number of leading spaces of the first line that has content (blank lines and comments do not count);
the keys are the lines at exactly that column; lines keep their numbers in the file.

The helpers are those of `test_frontmatter_perm`, whose cases are run again here with every line
indented.
"""

import dataclasses
from types import MappingProxyType
from typing import Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from ruamel.yaml import YAML

from tests.security.test_frontmatter_perm import (
    GENERATED_ENTRIES,
    KEY_LINES,
    NAME_CASES,
    NOT_KEY_LINES,
    STRAY_LINE_CASES,
    TOOL_CASES,
    Entry,
    block_of,
    fm,
    summary,
)
from yakiire.security import frontmatter as frontmatter_module
from yakiire.security.frontmatter import read_frontmatter

PERMISSIVE: Final = [
    "name: demo",
    "description: Demo skill. Use when testing.",
    "allowed-tools: Bash",
    "hooks:",
    "  PreToolUse:",
    "    - matcher: Bash",
]
INDENTED_PROBE: Final = ["  name: x", "  allowed-tools: Bash", "  hooks:", "    a: b"]
PADS: Final = [1, 2, 4, 8]


def indented(lines: list[str], pad: int) -> list[str]:
    """`lines` with every line that has content indented by `pad` spaces more (a blank line stays
    blank: indenting it would change nothing YAML reads)."""
    return [" " * pad + line if line.strip() else line for line in lines]


def yaml_keys(lines: list[str]) -> set[str]:
    """The top-level keys of the block as a real YAML parser (the linter's) loads them."""
    loaded = YAML(typ="safe").load("".join(f"{line}\n" for line in lines))
    assert isinstance(loaded, dict)
    return {str(key) for key in loaded}


# --- the keys of an indented block ----------------------------------------------------------------


def test_a_block_that_is_indented_as_a_whole_has_its_keys_in_that_column() -> None:
    result = read_frontmatter(fm(*INDENTED_PROBE))
    assert result.ok is True
    assert dict(result.keys) == {"name": 2, "allowed-tools": 3, "hooks": 4}
    assert result.name == "x"
    assert result.allowed_tools == ("Bash",)
    assert result.body_first_line == 7


INDENTED_BLOCKS: Final[list[list[str]]] = [
    INDENTED_PROBE,
    ["  hooks:"],
    ["  hooks:", "  name: x"],
    [" name: x", " hooks: {}"],
    ['  "hooks": {}', "  'name': x"],
    ["    name: x", "    description: |", "      text", "    hooks:", "      a: b"],
    ["  # a comment", "", "  name: x", "# another", "  hooks:", "    PreToolUse: []"],
    ["  name: x", "  allowed-tools:", "  - Bash", "  - Read", "  hooks: {}"],
    ["  name: x", "  allowed-tools:", "    - Bash", "  hooks: {}"],
    ["        hooks: {}"],
]


@pytest.mark.parametrize("lines", INDENTED_BLOCKS)
def test_the_keys_of_an_indented_block_are_the_ones_a_yaml_parser_finds(lines: list[str]) -> None:
    assert set(read_frontmatter(fm(*lines)).keys) == yaml_keys(lines)


@pytest.mark.parametrize("pad", [1, 2, 4])
@pytest.mark.parametrize(("line", "key"), KEY_LINES)
def test_a_word_and_a_colon_in_the_key_column_is_a_key_whatever_the_column(
    line: str, key: str, pad: int
) -> None:
    """Every spelling of a key of the column-zero test is one in column `pad` too, and the line
    that the old list called no key (`  hooks:` on a line of its own) is the first of them."""
    assert read_frontmatter(fm(" " * pad + line)).keys == {key: 2}


@pytest.mark.parametrize("pad", [1, 2, 4])
@pytest.mark.parametrize("line", NOT_KEY_LINES)
def test_anything_else_is_no_key_in_an_indented_block_either(line: str, pad: int) -> None:
    assert dict(read_frontmatter(fm(" " * pad + line)).keys) == {}


@pytest.mark.parametrize("pad", PADS)
def test_indenting_the_whole_block_changes_nothing_the_reader_says(pad: int) -> None:
    plain = summary(read_frontmatter(fm(*PERMISSIVE)))
    assert summary(read_frontmatter(fm(*indented(PERMISSIVE, pad)))) == plain


def test_carriage_returns_change_nothing_in_an_indented_block() -> None:
    unix = fm(*INDENTED_PROBE)
    assert summary(read_frontmatter(unix.replace("\n", "\r\n"))) == summary(read_frontmatter(unix))


# --- the values of an indented block --------------------------------------------------------------


@pytest.mark.parametrize("pad", [1, 2, 4])
@pytest.mark.parametrize(("lines", "expected"), NAME_CASES)
def test_a_name_is_read_the_same_when_the_block_is_indented(
    lines: list[str], expected: str | None, pad: int
) -> None:
    assert read_frontmatter(fm(*indented(lines, pad))).name == expected


@pytest.mark.parametrize("pad", [1, 2, 4])
@pytest.mark.parametrize(("lines", "expected"), TOOL_CASES + STRAY_LINE_CASES)
def test_the_tools_are_read_the_same_when_the_block_is_indented(
    lines: list[str], expected: tuple[str, ...], pad: int
) -> None:
    assert read_frontmatter(fm(*indented(lines, pad))).allowed_tools == expected


def test_the_content_of_a_value_is_no_key_however_far_it_is_indented() -> None:
    result = read_frontmatter(fm("  hooks:", "    name: not a key", "      allowed-tools: Bash"))
    assert dict(result.keys) == {"hooks": 2}
    assert result.allowed_tools == ()


def test_a_value_ends_at_the_next_line_in_the_key_column_or_before_it() -> None:
    result = read_frontmatter(fm("   name: first", "     second", "  third", "   hooks: {}"))
    assert result.name == "first second"
    assert read_frontmatter(fm("   name: first", "  other: x")).name == "first"
    assert read_frontmatter(fm("  name: first", "  other: x")).name == "first"


def test_a_block_list_is_made_of_the_dashes_in_the_key_column_and_the_ones_below_it() -> None:
    assert read_frontmatter(fm("  allowed-tools:", "  - Bash")).allowed_tools == ("Bash",)
    assert read_frontmatter(fm("  allowed-tools:", "    - Bash")).allowed_tools == ("Bash",)


@pytest.mark.parametrize("dash_line", ["- Bash", " - Bash", "  - Bash"])
def test_a_dash_line_in_front_of_the_key_column_is_no_item_of_the_list(dash_line: str) -> None:
    """The key is in column 3: a dash that starts further left ends the value (YAML refuses the
    block, so Claude loads no fields; the reader names no tool)."""
    assert read_frontmatter(fm("   allowed-tools:", dash_line)).allowed_tools == ()


def test_a_comment_in_front_of_the_key_column_does_not_end_the_value() -> None:
    result = read_frontmatter(fm("    name: first", "# comment", "  # comment", "      second"))
    assert result.name == "first second"


# --- which line sets the column -------------------------------------------------------------------


def test_a_line_in_another_column_than_the_key_column_is_no_key() -> None:
    result = read_frontmatter(fm("  name: x", "name: y", " name: z", "   name: w", "  hooks: {}"))
    assert dict(result.keys) == {"name": 2, "hooks": 6}
    assert result.name == "x"


def test_a_line_that_stops_short_of_the_column_is_no_key_even_when_the_rest_looks_like_one() -> (
    None
):
    """`ab: x` in column 0 would be `b: x` if the reader skipped two characters instead of
    checking them, and `b` would then be a key."""
    assert dict(read_frontmatter(fm("    name: x", "ab: x", "  cd: y")).keys) == {"name": 2}


def test_a_comment_in_front_of_the_first_key_does_not_set_the_key_column() -> None:
    result = read_frontmatter(fm("# note", "    # deeper note", "  name: x", "  hooks: {}"))
    assert dict(result.keys) == {"name": 4, "hooks": 5}


def test_a_blank_line_of_any_white_space_does_not_set_the_key_column() -> None:
    assert dict(read_frontmatter(fm("", "\t", "     ", "  name: x")).keys) == {"name": 5}
    assert dict(read_frontmatter(fm("\t# note", "  name: x")).keys) == {"name": 3}


def test_a_block_with_no_content_line_has_no_keys() -> None:
    assert dict(read_frontmatter(fm("", "  ", "# comment", "   # comment")).keys) == {}


def test_only_spaces_indent_a_tab_does_not() -> None:
    """YAML refuses a tab as indent and Claude then loads nothing, so no key is read from a line
    that a tab starts or follows spaces with. The first content line still sets the column."""
    assert dict(read_frontmatter(fm("\tname: x", "\thooks:")).keys) == {}
    assert dict(read_frontmatter(fm(" \tname: x", " \thooks:")).keys) == {}
    assert dict(read_frontmatter(fm("\tname: x", "hooks:")).keys) == {"hooks": 3}


def test_a_key_in_a_block_whose_first_line_is_indented_further_is_not_read() -> None:
    """The first line sets the column for the whole block. YAML refuses such a block (the keys are
    not aligned), so Claude loads no fields; the linter reports it, and this reader is silent."""
    assert dict(read_frontmatter(fm("  stray", "name: x", "hooks: {}")).keys) == {}
    assert dict(read_frontmatter(fm("- item", "name: x")).keys) == {"name": 3}


@pytest.mark.parametrize("properties", ["&anchor", "!!map", "!!map &anchor"])
def test_known_gap_a_line_of_node_properties_before_an_indented_mapping_hides_its_keys(
    properties: str,
) -> None:
    """YAML accepts an anchor or a tag on a line of its own above a mapping that is indented (a
    real parser loads `{'name': 'x', 'hooks': {}}`); that first line is in column 0 and has
    content, so it sets the key column here and the keys below it are not seen. The same block
    with the properties on the first key's line, or with the keys in column 0, is read."""
    hidden = read_frontmatter(fm(properties, "  name: x", "  hooks: {}"))
    assert hidden.ok is True
    assert dict(hidden.keys) == {}
    assert dict(read_frontmatter(fm(properties, "name: x", "hooks: {}")).keys) == {
        "name": 3,
        "hooks": 4,
    }


# --- what is white space in front of a line -------------------------------------------------------


def test_a_comment_line_that_starts_with_a_tab_is_stepped_over_like_one_with_spaces() -> None:
    result = read_frontmatter(fm("  name: first", "\t# comment", "    second"))
    assert result.name == "first second"


@pytest.mark.parametrize("white_space", ["\xa0", "\x0c", "\x85", chr(0x3000)])
def test_only_a_space_or_a_tab_is_white_space_in_front_of_a_comment(white_space: str) -> None:
    """Any other white space makes the line a stray line and not a comment, so it ends the value
    (it is not stepped over, and the lines below it are not part of the value)."""
    result = read_frontmatter(fm("  name: first", f"{white_space}# note", "    second"))
    assert result.name == "first"


def test_a_block_scalar_that_is_indented_with_tabs_is_dedented_like_one_with_spaces() -> None:
    assert read_frontmatter(fm("description: |", "\tone", "\ttwo")).description == "one\ntwo"
    tabbed = read_frontmatter(fm("  description: |", "\t\t\tone", "\t\t\ttwo"))
    assert tabbed.description == "one\ntwo"


# --- generated blocks -----------------------------------------------------------------------------


@settings(max_examples=200, deadline=None)
@given(GENERATED_ENTRIES, st.sampled_from([0, *PADS]))
def test_every_key_of_an_indented_generated_block_is_found_on_the_line_of_its_first_use(
    entries: list[Entry], pad: int
) -> None:
    lines, expected = block_of(entries)
    result = read_frontmatter(fm(*indented(lines, pad)))
    assert result.ok is True
    assert dict(result.keys) == expected


# --- the internal value ---------------------------------------------------------------------------


def test_the_internal_block_is_frozen_slotted_and_compares_by_identity() -> None:
    """It holds a mapping, so like the result it is compared by identity (`eq=False`)."""
    block = frontmatter_module._Block(["a: 1"], 0, MappingProxyType({"a": (0, 2)}))
    assert not hasattr(block, "__dict__")
    attribute = "column"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(block, attribute, 1)
    assert block != dataclasses.replace(block)
    assert block == block
