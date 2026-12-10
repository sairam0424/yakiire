"""allowed-tools: a paren-aware tokenizer, and the two questions the rules ask of a token."""

from typing import cast

import pytest

from yakiire.core.skillfmt.allowed_tools import (
    bash_prefix_tool,
    is_bare_bash,
    split_allowed_tools,
)

RENDER = "Bash(${CLAUDE_SKILL_DIR}/scripts/render.sh *)"


def test_oracle_15_a_space_inside_parentheses_does_not_split() -> None:
    assert split_allowed_tools(f"{RENDER} Read") == (RENDER, "Read")


def test_a_single_tool() -> None:
    assert split_allowed_tools("Bash") == ("Bash",)


@pytest.mark.parametrize(
    "value",
    [
        "Read Write",
        "Read,Write",
        "Read, Write",
        "Read ,Write",
        "Read\tWrite",
        "Read\nWrite",
        "  Read   Write  ",
        ",Read,,Write,",
        "Read , , Write",
    ],
)
def test_whitespace_and_commas_outside_parentheses_separate_tokens(value: str) -> None:
    assert split_allowed_tools(value) == ("Read", "Write")


@pytest.mark.parametrize("value", ["", "   ", ",", " , , ", "\n\t"])
def test_nothing_but_separators_is_no_tokens(value: str) -> None:
    assert split_allowed_tools(value) == ()


def test_commas_inside_parentheses_are_kept() -> None:
    assert split_allowed_tools("Bash(a, b) Read") == ("Bash(a, b)", "Read")
    assert split_allowed_tools("Bash(git add, git commit),Read") == (
        "Bash(git add, git commit)",
        "Read",
    )


def test_nested_parentheses_are_balanced() -> None:
    assert split_allowed_tools("Bash(echo (x y)) Read") == ("Bash(echo (x y))", "Read")


def test_an_unclosed_parenthesis_makes_the_rest_one_token() -> None:
    assert split_allowed_tools("Read Bash(git status") == ("Read", "Bash(git status")
    assert split_allowed_tools("Bash(a b, c d) Bash(e f, g") == ("Bash(a b, c d)", "Bash(e f, g")


def test_the_unclosed_remainder_loses_only_its_trailing_whitespace() -> None:
    assert split_allowed_tools("Bash(git status  \n") == ("Bash(git status",)


def test_a_stray_closing_parenthesis_is_an_ordinary_character() -> None:
    assert split_allowed_tools("Read) Write") == ("Read)", "Write")
    assert split_allowed_tools(") Read") == (")", "Read")


def test_a_list_is_tokenised_item_by_item() -> None:
    assert split_allowed_tools(["Bash(git *)", "Read"]) == ("Bash(git *)", "Read")
    assert split_allowed_tools(("Read Write", "Bash(x y)")) == ("Read", "Write", "Bash(x y)")
    assert split_allowed_tools([]) == ()


def test_a_list_item_cannot_close_the_parenthesis_of_another() -> None:
    assert split_allowed_tools(["Bash(a", "b)"]) == ("Bash(a", "b)")


def test_a_list_item_that_is_not_a_string_is_ignored_not_an_error() -> None:
    """A wrong type is the frontmatter rule's finding; the tokenizer must not raise on it."""
    mixed = cast(list[str], [1, "Read", None, ["x"], "Write"])
    assert split_allowed_tools(mixed) == ("Read", "Write")


@pytest.mark.parametrize(
    "token", ["Bash", "Bash(*)", "Bash( * )", "Bash(  *)", "Bash(*   )", "Bash(\t*)"]
)
def test_bare_bash_is_bash_with_no_restriction(token: str) -> None:
    assert is_bare_bash(token)


@pytest.mark.parametrize(
    "token",
    [
        "",
        "bash",
        "BASH",
        "Bash(git *)",
        "Bash(**)",
        "Bash()",
        "Bash(*",
        "Bash(*))",
        "Bashful",
        " Bash",
        "Bash ",
        "Bash(*)\n",
        "Read",
        "Bash(* *)",
        "Bash(*x)",
    ],
)
def test_anything_else_is_not_bare_bash(token: str) -> None:
    assert not is_bare_bash(token)


@pytest.mark.parametrize(
    ("token", "tool"),
    [
        ("Bash(curl *)", "curl"),
        ("Bash(curl:*)", "curl"),
        ("Bash(curl)", "curl"),
        ("Bash( curl * )", "curl"),
        ("Bash(python3 *)", "python3"),
        ("Bash(sudo:*)", "sudo"),
        ("Bash(node *)", "node"),
    ],
)
def test_a_command_prefix_names_its_tool(token: str, tool: str) -> None:
    assert bash_prefix_tool(token) == tool


@pytest.mark.parametrize(
    "token",
    [
        "Bash",
        "Bash(*)",
        "Bash()",
        "Bash(curl -s *)",
        "Bash(git status)",
        "Bash(./run.sh *)",
        "bash(curl *)",
        "Bash(curl:*:x)",
        "Bash(a/b *)",
        "Bash(curl*)",
        "Bash(curl *",
        "Read",
        "Bash(curl *) ",
        "",
        "Bash(* curl)",
    ],
)
def test_anything_else_has_no_prefix_tool(token: str) -> None:
    assert bash_prefix_tool(token) is None


def test_a_token_from_the_tokenizer_feeds_both_questions() -> None:
    tokens = split_allowed_tools("Bash, Bash(curl *), Bash(git status), Read")
    assert [is_bare_bash(t) for t in tokens] == [True, False, False, False]
    assert [bash_prefix_tool(t) for t in tokens] == [None, "curl", None, None]
