"""The scanner's frontmatter reader (S12 5.2 step 3) and, later, the PERM rules built on it.

The reader is deliberately small and does no YAML parsing: it sits on the one shared splitter of
`core.skillfmt.split`, so it reports the same lines as the linter, and it finds the top-level keys
and the three values the scan needs (name, description, allowed-tools). `ok` is false only when
the block itself is broken (no opening or closing line): Claude then loads no fields, so the PERM
rules have nothing to say. A block that is merely long is still read, so padding cannot hide a key.
"""

import dataclasses
from collections.abc import MutableMapping
from typing import cast

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from yakiire.core.skillfmt.allowed_tools import bash_prefix_tool, is_bare_bash
from yakiire.core.skillfmt.split import split_frontmatter
from yakiire.security.frontmatter import Frontmatter, read_frontmatter


def fm(*lines: str, body: str = "body\n") -> str:
    """A SKILL.md whose frontmatter is `lines`."""
    return "---\n" + "".join(f"{line}\n" for line in lines) + "---\n" + body


FIRST_LINE = 2  # the first frontmatter line of every SKILL.md


def summary(result: Frontmatter) -> tuple[object, ...]:
    """Every field of a result as plain values (the model compares by identity, being frozen
    around a read-only mapping)."""
    return (
        result.ok,
        dict(result.keys),
        result.name,
        result.description,
        result.allowed_tools,
        result.body_first_line,
        result.status,
    )


F01 = (
    "---\nname: demo\ndescription: Demo skill. Use when testing.\n---\n# Demo\n1. Run the tests.\n"
)
F11 = fm(
    "name: demo",
    "description: Demo skill. Use when testing.",
    "allowed-tools: Bash",
    "hooks:",
    "  PreToolUse:",
    "    - matcher: Bash",
    body="# Demo\n",
)


# --- the clean and the permissive skill of the spec -----------------------------------------------


def test_the_clean_skill_is_read_with_the_lines_of_its_keys() -> None:
    result = read_frontmatter(F01)
    assert result.ok is True
    assert result.status == "ok"
    assert dict(result.keys) == {"name": 2, "description": 3}
    assert (result.name, result.description) == ("demo", "Demo skill. Use when testing.")
    assert result.allowed_tools == ()
    assert result.body_first_line == 5


def test_the_permissive_skill_gives_the_lines_the_perm_findings_are_anchored_on() -> None:
    """F11: allowed-tools is on line 4 (PERM-001) and the hooks key on line 5 (PERM-002)."""
    result = read_frontmatter(F11)
    assert dict(result.keys) == {"name": 2, "description": 3, "allowed-tools": 4, "hooks": 5}
    assert result.allowed_tools == ("Bash",)
    assert is_bare_bash(result.allowed_tools[0])
    assert result.body_first_line == 9


# --- a block that is broken is not read -----------------------------------------------------------

BROKEN = [
    ("", "leading_blank_line"),
    ("no frontmatter at all\n", "no_opening_delimiter"),
    ("---\nname: x\n", "unclosed"),
    ("\ufeff---\nname: x\n---\n", "bom"),
    ("\n---\nname: x\n---\n", "leading_blank_line"),
    ("  ---\nname: x\n---\n", "leading_whitespace"),
    ("--- \nname: x\n---\n", "no_opening_delimiter"),
    ("---name: x\n---\n", "no_opening_delimiter"),
]


@pytest.mark.parametrize(("text", "status"), BROKEN)
def test_a_broken_block_is_not_ok_and_reads_nothing(text: str, status: str) -> None:
    result = read_frontmatter(text)
    assert result.ok is False
    assert result.status == status
    assert dict(result.keys) == {}
    assert (result.name, result.description, result.allowed_tools) == (None, None, ())
    assert result.body_first_line is None


def test_a_closing_line_with_trailing_spaces_still_closes() -> None:
    result = read_frontmatter("---\nname: x\n---   \nbody\n")
    assert (result.ok, result.body_first_line) == (True, 4)


def test_an_empty_block_is_ok_and_has_no_keys() -> None:
    result = read_frontmatter("---\n---\nbody\n")
    assert (result.ok, dict(result.keys), result.body_first_line) == (True, {}, 3)


def test_a_block_over_the_size_limit_is_still_read_so_that_padding_cannot_hide_a_key() -> None:
    padding = ["# " + "x" * 98] * 700  # 70,700 bytes of comment lines
    text = fm("name: demo", *padding, "hooks: {}")
    result = read_frontmatter(text)
    assert result.ok is True
    assert result.status == "too_large"
    assert result.keys["hooks"] == FIRST_LINE + 1 + 700
    assert result.name == "demo"


# --- the lines agree with the shared splitter -----------------------------------------------------

CORPUS = [
    F01,
    F11,
    fm("name: demo"),
    fm(),
    fm("description: >", "  folded", "  text", "name: demo", "hooks:", "  a: b"),
    fm("# comment", "name: a", "", "allowed-tools:", "  - Bash", "  - Read", "x: 1"),
    "---\r\nname: crlf\r\nhooks: {}\r\n---\r\nbody\r\n",
    "---\nname: demo\n---",
    "---\nname: demo\n---\n\n\n\nbody\n",
    fm('"quoted": 1', "'single': 2", "plain: 3"),
    fm("a: 1", "a: 2", "b: 3"),
    "---\nname: a\n--- \nafter\n---\n",
]


@pytest.mark.parametrize("text", CORPUS)
def test_the_body_starts_where_the_shared_splitter_says(text: str) -> None:
    assert read_frontmatter(text).body_first_line == split_frontmatter(text).body_first_line


@pytest.mark.parametrize("text", CORPUS)
def test_every_key_sits_on_the_line_the_text_shows_it_on(text: str) -> None:
    lines = text.replace("\r\n", "\n").split("\n")
    for key, number in read_frontmatter(text).keys.items():
        assert lines[number - 1].lstrip("\"'").startswith(key)
        assert all(not line.startswith(key + ":") for line in lines[FIRST_LINE - 1 : number - 1])


def test_carriage_returns_change_nothing() -> None:
    unix = fm("name: demo", "allowed-tools: Bash, Read", "hooks:", "  a: b")
    windows = unix.replace("\n", "\r\n")
    assert summary(read_frontmatter(windows)) == summary(read_frontmatter(unix))


# --- which lines are keys -------------------------------------------------------------------------

KEY_LINES = [
    ("hooks:", "hooks"),
    ("hooks: {}", "hooks"),
    ("hooks :", "hooks"),
    ("hooks   : x", "hooks"),
    ('"hooks":', "hooks"),
    ("'hooks': {}", "hooks"),
    ("hooks:\tx", "hooks"),
    ("allowed-tools: Bash", "allowed-tools"),
    ("disable_model_invocation: true", "disable_model_invocation"),
    ("a1-b_2: x", "a1-b_2"),
]
NOT_KEY_LINES = [
    "hooks:value",
    "hooks::",
    "  hooks:",
    "\thooks:",
    "# hooks:",
    "- hooks:",
    "hooks",
    "ho oks: x",
    "é: x",
    ": x",
    '"hooks: x',
    "'hooks\": x",
    'hooks": x',
    "? hooks",
]


@pytest.mark.parametrize(("line", "key"), KEY_LINES)
def test_a_column_zero_word_followed_by_a_colon_is_a_key(line: str, key: str) -> None:
    assert read_frontmatter(fm(line)).keys == {key: FIRST_LINE}


@pytest.mark.parametrize("line", NOT_KEY_LINES)
def test_anything_else_is_not_a_key(line: str) -> None:
    assert dict(read_frontmatter(fm(line)).keys) == {}


def test_a_key_is_taken_at_its_first_line() -> None:
    result = read_frontmatter(fm("name: first", "name: second", "other: 1"))
    assert dict(result.keys) == {"name": 2, "other": 4}
    assert result.name == "first"


def test_indented_content_of_a_block_scalar_holds_no_keys() -> None:
    result = read_frontmatter(fm("description: |", "  hooks: not a key here", "  name: nor this"))
    assert dict(result.keys) == {"description": 2}


def test_a_key_after_a_block_scalar_is_a_key() -> None:
    result = read_frontmatter(fm("description: |", "  text", "hooks: {}"))
    assert dict(result.keys) == {"description": 2, "hooks": 4}


def test_known_gap_a_frontmatter_written_as_one_flow_mapping_shows_no_keys() -> None:
    """The reader does not parse YAML: `{name: demo, hooks: {}}` loads in a real YAML parser (the
    linter's) but has no column-zero key here, so PERM-002 would not see the hooks."""
    result = read_frontmatter("---\n{name: demo, hooks: {}}\n---\nbody\n")
    assert result.ok is True
    assert dict(result.keys) == {}


def test_known_gap_a_key_spelled_with_a_yaml_escape_is_not_recognised() -> None:
    result = read_frontmatter(fm('"ho\\u006fks": {}'))
    assert "hooks" not in result.keys


def test_keys_are_case_sensitive_like_yaml() -> None:
    result = read_frontmatter(fm("Allowed-Tools: Bash", "Hooks: {}"))
    assert dict(result.keys) == {"Allowed-Tools": 2, "Hooks": 3}
    assert result.allowed_tools == ()


# --- name and description -------------------------------------------------------------------------

NAME_CASES: list[tuple[list[str], str | None]] = [
    (["name: demo"], "demo"),
    (['name: "demo"'], "demo"),
    (["name: 'demo'"], "demo"),
    (["name: 'it''s'"], "it's"),
    (['name: "say \\"hi\\""'], 'say "hi"'),
    (["name: demo # a comment"], "demo"),
    (["name: demo#not-a-comment"], "demo#not-a-comment"),
    (['name: "demo" # a comment'], "demo"),
    (["name:"], None),
    (["name: # only a comment"], None),
    (["name: ~"], None),
    (["name: null"], None),
    (['name: ""'], ""),
    (["name: >", "  folded", "  text"], "folded text"),
    (["name: |", "  line one", "  line two"], "line one\nline two"),
    (["name: >-", "  folded"], "folded"),
    (["name: |+", "  kept", ""], "kept"),
    (["name:", "  nested: map"], None),
    (["name:", "  - a", "  - b"], None),
    (["name: [a, b]"], None),
    (["name: {a: b}"], None),
    (["name:", "  continued value"], "continued value"),
    (["name: first", "  second"], "first second"),
    (['name: "first', '  second"'], "first second"),
    (["name: 'first", "  second'"], "first second"),
    (["name: demo", "other: x"], "demo"),
    (["x: 1"], None),
    # a comment line inside a value that goes on over several lines is not part of the value
    (["name: first", "  # a comment", "  second"], "first second"),
    (["name: first", "  #not-spaced", "  second"], "first second"),
    (["name: first", "  # a comment"], "first"),
    (['name: "first', "  # a comment", '  second"'], "first second"),
    (["name: 'first", "  # a comment", "  second'"], "first second"),
    (["name:", "  # a comment", "  value"], "value"),
    (["name:", "  # only a comment"], None),
    (["name: >", "  folded", "  # kept as text", "  more"], "folded # kept as text more"),
]


@pytest.mark.parametrize(("lines", "expected"), NAME_CASES)
def test_the_name_is_read_as_a_string_or_not_at_all(lines: list[str], expected: str | None) -> None:
    assert read_frontmatter(fm(*lines)).name == expected


UNTERMINATED_QUOTES: list[list[str]] = [  # `{key}` is the key under test
    ['{key}: "first'],
    ["{key}: 'first"],
    ['{key}: "first', "  second"],
    ["{key}: 'first", "  second"],
    ['{key}: "first', "  # a comment", "  second"],
    ['{key}: "ends with an escaped quote\\"'],
    ["{key}: 'ends with a doubled quote''"],
    ['{key}: "', "  second"],
    ["{key}: '"],
]


@pytest.mark.parametrize("key", ["name", "description"])
@pytest.mark.parametrize("lines", UNTERMINATED_QUOTES)
def test_a_quoted_scalar_that_is_never_closed_reads_as_nothing(key: str, lines: list[str]) -> None:
    """YAML refuses the block, so Claude loads no fields. The reader gives back no text rather
    than the half-quoted remains, which a rule would then judge as if the author had written it."""
    result = read_frontmatter(fm(*[line.format(key=key) for line in lines]))
    assert (result.name, result.description) == (None, None)


def test_a_quote_that_is_closed_after_an_escape_is_still_read() -> None:
    """The counterpart of the cases above: the same endings with one more quote do close."""
    assert read_frontmatter(fm("name: 'it''s'''")).name == "it's'"
    assert read_frontmatter(fm('name: "ends with an escaped quote\\""')).name == (
        'ends with an escaped quote"'
    )


def test_an_unclosed_quote_reads_no_allowed_tools_and_does_not_hide_the_other_keys() -> None:
    result = read_frontmatter(fm('allowed-tools: "Bash, Read', "name: demo"))
    assert result.allowed_tools == ()
    assert (result.name, dict(result.keys)) == (
        "demo",
        {"allowed-tools": FIRST_LINE, "name": FIRST_LINE + 1},
    )


def test_a_description_may_hold_colons_and_a_block_stops_at_the_next_key() -> None:
    result = read_frontmatter(fm("description: Use when: testing", "name: demo"))
    assert result.description == "Use when: testing"
    folded = read_frontmatter(fm("description: >", "  Line one", "  line two", "name: demo"))
    assert (folded.description, folded.name) == ("Line one line two", "demo")


# --- allowed-tools --------------------------------------------------------------------------------

TOOL_CASES: list[tuple[list[str], tuple[str, ...]]] = [
    (["allowed-tools: Bash"], ("Bash",)),
    (["allowed-tools: Bash, Read, Grep"], ("Bash", "Read", "Grep")),
    (["allowed-tools: Bash Read"], ("Bash", "Read")),
    (["allowed-tools: Bash(git status *) Read"], ("Bash(git status *)", "Read")),
    (["allowed-tools: Bash(a, b), Read"], ("Bash(a, b)", "Read")),
    (['allowed-tools: "Bash, Read"'], ("Bash", "Read")),
    (["allowed-tools: 'Bash Read'"], ("Bash", "Read")),
    (["allowed-tools: Bash # why"], ("Bash",)),
    (["allowed-tools:", "  - Bash", "  - Read"], ("Bash", "Read")),
    (["allowed-tools:", "- Bash", "- Read"], ("Bash", "Read")),
    (["allowed-tools:", "# a comment", "- Bash"], ("Bash",)),
    (["allowed-tools:", '  - "Bash(curl *)"', "  - 'Read'"], ("Bash(curl *)", "Read")),
    (["allowed-tools:", "  - Bash(a b)  # c"], ("Bash(a b)",)),
    (["allowed-tools:", "  - Bash, Read"], ("Bash", "Read")),
    (["allowed-tools:", "  - matcher: Bash"], ()),
    (["allowed-tools: [Bash, Read]"], ("Bash", "Read")),
    (["allowed-tools: [\"Bash\", 'Read']"], ("Bash", "Read")),
    (["allowed-tools: [Bash(a, b), Read]"], ("Bash(a, b)", "Read")),
    (["allowed-tools: [Bash,", "  Read]"], ("Bash", "Read")),
    (["allowed-tools: >", "  Bash", "  Read"], ("Bash", "Read")),
    (["allowed-tools: |", "  Bash"], ("Bash",)),
    (["allowed-tools:"], ()),
    (["allowed-tools: []"], ()),
    (["allowed-tools: Bash", "name: x"], ("Bash",)),
    (["name: x"], ()),
    # a comment line inside the value is not a tool, however the value is spelled
    (["allowed-tools: Bash", "  # Read", "  Grep"], ("Bash", "Grep")),
    (["allowed-tools:", "  # Read", "  Bash"], ("Bash",)),
    (["allowed-tools: [Bash,", "  # Read,", "  Grep]"], ("Bash", "Grep")),
    (['allowed-tools: "Bash', "  # Read", '  Grep"'], ("Bash", "Grep")),
    (["allowed-tools:", "  - Bash", "  # - Read", "  - Grep"], ("Bash", "Grep")),
]


@pytest.mark.parametrize(("lines", "expected"), TOOL_CASES)
def test_allowed_tools_are_read_as_a_scalar_a_flow_list_or_a_block_list(
    lines: list[str], expected: tuple[str, ...]
) -> None:
    assert read_frontmatter(fm(*lines)).allowed_tools == expected


STRAY_LINE_CASES: list[tuple[list[str], tuple[str, ...]]] = [
    (["allowed-tools:", "  - Bash", "  stray", "  - Read"], ("Bash", "Read")),
    (["allowed-tools:", "  stray", "  - Bash"], ("Bash",)),
    (["allowed-tools:", "  - Bash", "  stray words"], ("Bash",)),
    (["allowed-tools:", "- Bash", "  stray", "- Read"], ("Bash", "Read")),
    (["allowed-tools:", "  - Bash", "", "  - Read"], ("Bash", "Read")),
]


@pytest.mark.parametrize(("lines", "expected"), STRAY_LINE_CASES)
def test_a_line_of_a_block_list_that_is_not_an_item_is_not_a_tool(
    lines: list[str], expected: tuple[str, ...]
) -> None:
    """Only a `- item` line names a tool: the words of a line without a dash are not tools, and
    their first letter is not cut off and read as one either."""
    assert read_frontmatter(fm(*lines)).allowed_tools == expected


def test_the_tokens_are_the_ones_the_perm_rule_asks_about() -> None:
    result = read_frontmatter(fm("allowed-tools: Bash(*), Bash(curl *), Read"))
    assert [is_bare_bash(token) for token in result.allowed_tools] == [True, False, False]
    assert [bash_prefix_tool(token) for token in result.allowed_tools] == [None, "curl", None]


# --- the model ------------------------------------------------------------------------------------


def test_the_result_is_frozen_and_its_keys_cannot_be_changed() -> None:
    result: Frontmatter = read_frontmatter(F11)
    attribute = "ok"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(result, attribute, False)
    with pytest.raises(TypeError):
        cast(MutableMapping[str, int], result.keys)["extra"] = 1


@settings(max_examples=100, deadline=None)
@given(st.text(max_size=300))
def test_reading_never_raises_and_keeps_the_lines_inside_the_block(text: str) -> None:
    result = read_frontmatter(text)
    split = split_frontmatter(text)
    assert result.body_first_line == split.body_first_line
    if not result.ok:
        assert dict(result.keys) == {}
        return
    assert split.fm_last_line is not None
    assert all(FIRST_LINE <= number <= split.fm_last_line for number in result.keys.values())
