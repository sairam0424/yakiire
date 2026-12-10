"""SK-REF-003: the shapes that count as the contents of a long reference (S01 5.4, oracle 19).

A long reference opens, in its first 20 lines, with a Contents heading (an ATX heading of one to six
hashes, `Contents` or `Table of Contents` in any case, an optional colon and closing hashes) or with
three list items (a bullet, or one to nine digits and a dot or a parenthesis), each followed by a
blank and a word. The edges are held here one at a time: each blank the two patterns take, as a
space and as a tab, and each marker they stop at.
"""

from pathlib import Path

import pytest

from tests.core.lint.folders import lines_of, lint_body

LONG = 101
WINDOW = 20
ITEMS = 3


def _opens(tmp_path: Path, head: str) -> bool:
    """Whether a reference that starts with `head` and goes on to 101 lines of filler is taken as
    one that opens with its contents."""
    filler = lines_of(LONG - head.count("\n"))
    result = lint_body(
        tmp_path, "nothing to link\n", "SK-REF-003", files={"references/big.md": head + filler}
    )
    return result.findings == ()


def _items(marker: str, count: int = ITEMS) -> str:
    return "".join(f"{marker}item {number}\n" for number in range(count))


# --- the Contents heading ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "heading",
    [
        "# Contents",
        "## Table of Contents",
        "###### contents",
        "# CONTENTS",
        "# table of contents",
        "   # Contents",
        "# Contents:",
        "# Contents #",
        "# Contents ##",
        "# Contents: ##",
        "# Contents ###### ",
        "#\tContents",
        "# Contents\t",
        "# Contents\t:",
        "# Contents :",
        "# Contents:\t##",
        "# Contents: ##\t",
        "#  \t Contents",
    ],
)
def test_a_contents_heading_in_the_first_lines_is_the_contents(
    tmp_path: Path, heading: str
) -> None:
    assert _opens(tmp_path, f"{heading}\n")


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["spaces", "tabs"])
def test_every_blank_of_a_contents_heading_may_be_a_space_or_a_tab(
    tmp_path: Path, blank: str
) -> None:
    assert _opens(tmp_path, f"#{blank}Contents{blank}:{blank}##{blank}\n")
    assert _opens(tmp_path, f"#{blank * 3}Contents{blank * 3}:{blank * 3}##{blank * 3}\n")


@pytest.mark.parametrize(
    "heading",
    [
        "Contents",
        " Contents",
        "#Contents",
        "####### Contents",
        "    # Contents",
        "\t# Contents",
        "# Contents of the file",
        "# Table  of Contents",
        "# Tableof Contents",
        "# Table of  Contents",
        "# Contents; ##",
        "# Contents #x",
        "# Contents:: ##",
        "-# Contents",
        "# Content",
    ],
)
def test_a_line_that_is_no_contents_heading_is_not_the_contents(
    tmp_path: Path, heading: str
) -> None:
    assert not _opens(tmp_path, f"{heading}\n")


def test_the_contents_heading_must_be_among_the_first_twenty_lines(tmp_path: Path) -> None:
    assert _opens(tmp_path, "x\n" * (WINDOW - 1) + "# Contents\n")
    assert not _opens(tmp_path / "late", "x\n" * WINDOW + "# Contents\n")


# --- three list items --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "marker",
    ["- ", "* ", "+ ", "1. ", "2) ", "123456789. ", "123456789) ", "0. ", "-\t", "1.\t", "- \t"],
)
def test_three_list_items_in_the_first_lines_are_the_contents(tmp_path: Path, marker: str) -> None:
    assert _opens(tmp_path, _items(marker))


@pytest.mark.parametrize("lead", [" ", "  ", "    ", "\t", " \t", "\t\t"])
def test_an_indented_list_item_is_a_list_item(tmp_path: Path, lead: str) -> None:
    assert _opens(tmp_path, _items(f"{lead}- "))


@pytest.mark.parametrize(
    "marker",
    [
        "1234567890. ",
        "1234567890) ",
        ". ",
        ") ",
        "-",
        "1.",
        "1.x ",
        "-x ",
        "a. ",
        "1; ",
        "-1 ",
    ],
)
def test_lines_that_are_no_list_items_are_not_the_contents(tmp_path: Path, marker: str) -> None:
    assert not _opens(tmp_path, _items(marker))


def test_a_list_item_needs_a_word_after_its_marker(tmp_path: Path) -> None:
    assert not _opens(tmp_path, "- \n" * ITEMS)
    assert not _opens(tmp_path / "tab", "-\t\n" * ITEMS)


def test_two_list_items_are_not_enough_and_three_are(tmp_path: Path) -> None:
    assert not _opens(tmp_path, _items("- ", ITEMS - 1))
    assert _opens(tmp_path / "three", _items("- ", ITEMS))
    assert _opens(tmp_path / "many", _items("- ", ITEMS * 3))


def test_the_items_may_be_apart_but_must_be_among_the_first_twenty_lines(tmp_path: Path) -> None:
    spread = "- a\ntext\n- b\ntext\n- c\n"
    assert _opens(tmp_path, spread)
    last_three = "x\n" * (WINDOW - ITEMS) + _items("- ")
    assert _opens(tmp_path / "edge", last_three)
    too_late = "x\n" * (WINDOW - ITEMS + 1) + _items("- ")
    assert not _opens(tmp_path / "late", too_late)


def test_items_inside_a_fence_are_not_the_contents_whatever_comes_before_the_fence(
    tmp_path: Path,
) -> None:
    fenced = "```\n" + _items("- ", ITEMS * 3) + "```\n"
    assert not _opens(tmp_path, fenced)
    for number, lead in enumerate(("\n" * 5, "\t\n \n\n\n\n", " \n" * 5)):
        assert not _opens(tmp_path / str(number), lead + fenced)
