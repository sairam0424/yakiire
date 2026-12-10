"""A mapping line that ends at its colon is a mapping line, not a tool.

`allowed-tools` holds a list or a plain string; a value that is a mapping, or a list item that is
one, names no tool. A mapping line is one with a colon that is followed by a blank *or by the end
of the line*, and the second form (a key whose value is on the lines below it) is the one the
other tests do not use: every example there has a value after the colon.
"""

import pytest

from yakiire.security.frontmatter import read_frontmatter


def tools_of(block: str) -> tuple[str, ...]:
    return read_frontmatter(f"---\nname: demo\nallowed-tools:\n{block}---\nbody\n").allowed_tools


@pytest.mark.parametrize(
    ("block", "expected"),
    [
        ("  - key:\n      sub: x\n  - Bash\n", ("Bash",)),
        ("  - Read\n  - key:\n      sub: x\n", ("Read",)),
        ("  - key: x\n  - Bash\n", ("Bash",)),
        ("  - key:\t\n  - Bash\n", ("Bash",)),
    ],
    ids=[
        "mapping item then tool",
        "tool then mapping item",
        "item with a value",
        "tab after colon",
    ],
)
def test_a_list_item_that_is_a_mapping_is_not_a_tool(block: str, expected: tuple[str, ...]) -> None:
    assert tools_of(block) == expected


@pytest.mark.parametrize(
    "block",
    ["  Bash:\n", "  Bash: x\n", "  Bash:\t\n"],
    ids=["colon at the end", "colon then a value", "colon then a tab"],
)
def test_a_value_that_is_a_mapping_names_no_tool(block: str) -> None:
    assert tools_of(block) == ()


def test_a_plain_scalar_with_a_colon_inside_a_word_is_still_a_tool_string() -> None:
    assert tools_of("  Bash(git:*)\n") == ("Bash(git:*)",)


def test_known_gap_a_mapping_whose_value_is_a_list_gives_that_list_as_the_tools() -> None:
    # the reader takes the first list it finds under the key; the mapping key in front is dropped
    assert tools_of("  Bash:\n    - x\n") == ("x",)
