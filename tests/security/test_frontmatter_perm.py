"""The scanner's frontmatter reader (S12 5.2 step 3) and, later, the PERM rules built on it.

The reader is deliberately small and does no YAML parsing: it sits on the one shared splitter of
`core.skillfmt.split`, so it reports the same lines as the linter, and it finds the top-level keys
and the three values the scan needs (name, description, allowed-tools). `ok` is false only when
the block itself is broken (no opening or closing line): Claude then loads no fields, so the PERM
rules have nothing to say. A block that is merely long is still read, so padding cannot hide a key.
"""

import dataclasses
from collections.abc import MutableMapping
from typing import Final, cast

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


def test_known_gap_a_key_in_the_explicit_form_is_not_recognised() -> None:
    """YAML's `? key` line followed by `: value` makes `hooks` a key (a real parser loads
    `{'hooks': {}}`); the reader sees no word and a colon on one line, so it finds no key."""
    result = read_frontmatter(fm("? hooks", ": {}"))
    assert result.ok is True
    assert dict(result.keys) == {}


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


# --- generated blocks, which really are blocks ----------------------------------------------------
# The test above draws arbitrary text, which almost never opens with `---`, so it almost never
# reaches a readable block. The ones below build the block around what they draw.

HOSTILE_FRAGMENTS: Final = [
    "---",
    "--- ",
    "...",
    "name: second",
    "hooks:",
    "  a: b",
    "\t",
    "# c: d",
    '"',
    "'",
    "|",
    ">-",
    "[",
    "{",
    "-",
    "- a: b",
    "? hooks",
    "\ufeff",
    "\x00",
    "\r",
    "\x85",
    "allowed-tools: [Bash,",
    'description: "never closed',
    "name: 'it''s",
    "k: [[[[",
]


@settings(max_examples=200, deadline=None)
@given(st.lists(st.one_of(st.sampled_from(HOSTILE_FRAGMENTS), st.text(max_size=40)), max_size=12))
def test_a_block_with_hostile_lines_is_read_without_raising_and_inside_its_lines(
    lines: list[str],
) -> None:
    text = fm("name: demo", *lines)
    result = read_frontmatter(text)
    split = split_frontmatter(text)
    assert result.ok is True  # the opening line and a closing line are always there
    assert split.fm_last_line is not None
    assert result.body_first_line == split.body_first_line
    assert result.keys["name"] == FIRST_LINE  # the drawn block always starts with a key
    assert all(FIRST_LINE <= number <= split.fm_last_line for number in result.keys.values())
    assert isinstance(result.allowed_tools, tuple)


KEY_NAMES: Final = [
    "name",
    "description",
    "allowed-tools",
    "hooks",
    "disable_model_invocation",
    "a1-b_2",
]
QUOTES: Final = ["", '"', "'"]
BLANKS_BEFORE_COLON: Final = ["", " ", "   ", "\t"]
VALUES: Final = ["", "text", "[a, b]", "{}", "|", ">-", "# c", "'x'", '"y"']
LINES_UNDER_A_KEY: Final = [
    "  hooks: not a key here",
    "    name: nor this",
    "  - item",
    "  # comment: no",
    "  more text",
    "",
    "   ",
]
LINES_BETWEEN_KEYS: Final = ["", "# note: not a key", "#", "# hooks:"]

type Entry = tuple[str, str, str, str, list[str], list[str]]


def entry_lines(entry: Entry) -> list[str]:
    key, quote, blanks, value, under, between = entry
    first = f"{quote}{key}{quote}{blanks}:" + (f" {value}" if value else "")
    return [first, *under, *between]


GENERATED_ENTRIES: Final = st.lists(
    st.tuples(
        st.sampled_from(KEY_NAMES),
        st.sampled_from(QUOTES),
        st.sampled_from(BLANKS_BEFORE_COLON),
        st.sampled_from(VALUES),
        st.lists(st.sampled_from(LINES_UNDER_A_KEY), max_size=3),
        st.lists(st.sampled_from(LINES_BETWEEN_KEYS), max_size=2),
    ),
    min_size=1,
    max_size=8,
)


def block_of(entries: list[Entry]) -> tuple[list[str], dict[str, int]]:
    """The lines of the block, and the line of the file each key is first used on (known from how
    the block was built, without reading the text)."""
    lines: list[str] = []
    expected: dict[str, int] = {}
    for entry in entries:
        expected.setdefault(entry[0], FIRST_LINE + len(lines))
        lines.extend(entry_lines(entry))
    return lines, expected


@settings(max_examples=200, deadline=None)
@given(GENERATED_ENTRIES)
def test_every_key_of_a_generated_block_is_found_on_the_line_of_its_first_use(
    entries: list[Entry],
) -> None:
    lines, expected = block_of(entries)
    result = read_frontmatter(fm(*lines))
    assert result.ok is True
    assert dict(result.keys) == expected
    assert len(result.keys) >= 1


# --- spellings of values --------------------------------------------------------------------------


def test_a_value_goes_on_over_a_line_that_starts_with_a_tab() -> None:
    """YAML refuses a tab as indent, so Claude would load nothing from such a block; the reader
    errs towards reading more of a value rather than less."""
    assert read_frontmatter(fm("name: first", "\tsecond")).name == "first second"
    assert read_frontmatter(fm("allowed-tools:", "\t- Bash", "\t- Read")).allowed_tools == (
        "Bash",
        "Read",
    )


@pytest.mark.parametrize("spelling", ["~", "null", "Null", "NULL"])
def test_each_yaml_spelling_of_null_is_no_value(spelling: str) -> None:
    result = read_frontmatter(fm(f"name: {spelling}", f"description: {spelling}"))
    assert (result.name, result.description) == (None, None)


@pytest.mark.parametrize("spelling", ["nULL", "NuLL", "None", "nil", "~~", "nulls"])
def test_any_other_word_is_a_string(spelling: str) -> None:
    result = read_frontmatter(fm(f"name: {spelling}"))
    assert result.name == spelling


def test_an_empty_quoted_token_of_a_flow_list_is_no_tool() -> None:
    assert read_frontmatter(fm("allowed-tools: [\"\", 'Bash', '']")).allowed_tools == ("Bash",)
    assert read_frontmatter(fm('allowed-tools: [""]')).allowed_tools == ()


def test_a_comment_after_the_key_does_not_hide_a_list_whose_dashes_sit_at_column_zero() -> None:
    result = read_frontmatter(fm("allowed-tools: # the tools", "- Bash", "- Read"))
    assert result.allowed_tools == ("Bash", "Read")
    assert read_frontmatter(fm("allowed-tools: Bash", "- Read")).allowed_tools == ("Bash",)


def test_a_block_scalar_keeps_the_indent_of_its_deeper_lines() -> None:
    """The common indent is the smallest one: a line that is indented further keeps the rest."""
    result = read_frontmatter(fm("description: |", "  first", "    nested", "  last"))
    assert result.description == "first\n  nested\nlast"


def test_a_backslash_escape_in_a_double_quoted_value_gives_the_character() -> None:
    assert read_frontmatter(fm('name: "back\\\\slash"')).name == "back\\slash"
    assert read_frontmatter(fm('name: "say \\"hi\\""')).name == 'say "hi"'
    assert read_frontmatter(fm("name: 'back\\\\slash'")).name == "back\\\\slash"


def test_blanks_in_front_of_a_comment_are_not_part_of_the_value() -> None:
    assert read_frontmatter(fm("name: demo   # a comment")).name == "demo"
    assert read_frontmatter(fm("allowed-tools: Bash \t # why")).allowed_tools == ("Bash",)


def test_an_empty_item_of_a_block_list_is_skipped_whatever_its_indent() -> None:
    assert read_frontmatter(fm("allowed-tools:", "-", "- Bash")).allowed_tools == ("Bash",)
    assert read_frontmatter(fm("allowed-tools:", "  -", "  - Bash")).allowed_tools == ("Bash",)
    assert read_frontmatter(fm("allowed-tools:", "  - ", "  - Bash")).allowed_tools == ("Bash",)


def test_a_flow_list_that_is_never_closed_is_read_to_its_end() -> None:
    """YAML refuses it, so Claude loads no fields; the reader still reports every tool it names."""
    assert read_frontmatter(fm("allowed-tools: [Bash, Read")).allowed_tools == ("Bash", "Read")
    assert read_frontmatter(fm("allowed-tools: [Bash,", "  Read")).allowed_tools == ("Bash", "Read")


def test_the_result_is_a_slotted_value_that_compares_by_identity() -> None:
    result = read_frontmatter(F01)
    assert not hasattr(result, "__dict__")
    assert result != read_frontmatter(F01)
    assert result == result


def test_a_tilde_is_no_blank_in_front_of_a_line() -> None:
    """`~` is YAML's null, and only a space or a tab indents: a line that starts with a tilde does
    not go on with the value above it, and it is part of a block scalar's text."""
    assert read_frontmatter(fm("name: demo", "~ not a continuation")).name == "demo"
    assert read_frontmatter(fm("description: |", "  ~a", "  ~b")).description == "~a\n~b"


# --- the spellings that the reader joins, quotes and skips ----------------------------------------

FOLDED_HEADERS: Final = [">", ">-", ">+", ">2", ">-2", ">2-"]
LITERAL_HEADERS: Final = ["|", "|-", "|+", "|2", "|-2", "|2+"]


@pytest.mark.parametrize("header", FOLDED_HEADERS)
def test_a_folded_block_scalar_joins_its_lines_with_spaces_whatever_its_header(header: str) -> None:
    assert read_frontmatter(fm(f"description: {header}", "  one", "  two")).description == "one two"


@pytest.mark.parametrize("header", LITERAL_HEADERS)
def test_a_literal_block_scalar_keeps_its_line_ends_whatever_its_header(header: str) -> None:
    result = read_frontmatter(fm(f"description: {header}", "  one", "  two"))
    assert result.description == "one\ntwo"


def test_a_dash_line_under_a_key_that_has_a_value_is_part_of_that_value() -> None:
    """Only a key with nothing after the colon can be followed by a block list."""
    tools = read_frontmatter(fm("allowed-tools: Bash", "  - Read")).allowed_tools
    assert "Bash" in tools
    assert "Read" in tools


FLOW_TOKENS: Final[list[tuple[str, tuple[str, ...]]]] = [
    ('allowed-tools: ["]', ('"',)),
    ("allowed-tools: [aBasha]", ("aBasha",)),
    ("allowed-tools: [\"Bash']", ("\"Bash'",)),
    ("allowed-tools: ['Bash\"]", ("'Bash\"",)),
    ('allowed-tools: ["Bash]', ('"Bash',)),
    ("allowed-tools: [\"Bash\", 'Read']", ("Bash", "Read")),
]


@pytest.mark.parametrize(("line", "expected"), FLOW_TOKENS)
def test_a_flow_token_loses_its_quotes_only_when_the_same_quote_opens_and_closes_it(
    line: str, expected: tuple[str, ...]
) -> None:
    assert read_frontmatter(fm(line)).allowed_tools == expected


def test_a_block_list_item_that_is_a_mapping_is_skipped_and_the_list_goes_on() -> None:
    result = read_frontmatter(fm("allowed-tools:", "  - matcher: Bash", "  - Read"))
    assert result.allowed_tools == ("Read",)
    assert read_frontmatter(fm("allowed-tools:", "  - ~", "  - Bash")).allowed_tools == ("Bash",)


def test_blank_lines_inside_a_value_are_not_part_of_it() -> None:
    assert read_frontmatter(fm("name: first", "", "  second", "", "  third")).name == (
        "first second third"
    )
    assert read_frontmatter(fm("name:", "", "  first", "  ", "  second")).name == "first second"


def test_the_lines_of_a_value_that_starts_below_its_key_are_joined_by_one_space() -> None:
    assert read_frontmatter(fm("name:", "  first", "  second")).name == "first second"


def test_a_value_below_its_key_that_opens_with_a_dash_or_a_mapping_is_no_string() -> None:
    assert read_frontmatter(fm("name:", "  - item", "  second")).name is None
    assert read_frontmatter(fm("name:", "  key: value", "  second")).name is None


def test_a_backslash_escapes_nothing_in_a_single_quoted_value() -> None:
    assert read_frontmatter(fm("name: 'ends with a backslash\\'")).name == "ends with a backslash\\"


def test_a_doubled_double_quote_is_no_escape_so_the_value_ends_at_the_first() -> None:
    assert read_frontmatter(fm('name: "a""b"')).name == "a"


def test_a_word_at_column_zero_under_a_key_with_no_value_is_not_its_value() -> None:
    assert read_frontmatter(fm("allowed-tools:", "Bash")).allowed_tools == ()
    assert read_frontmatter(fm("name:", "stray")).name is None


def test_a_flow_list_ends_at_its_last_closing_bracket_so_a_bracket_inside_a_token_is_kept() -> None:
    result = read_frontmatter(fm("allowed-tools: [Bash(x[0]), Read]"))
    assert result.allowed_tools == ("Bash(x[0])", "Read")


def test_a_single_quote_after_a_closing_double_quote_is_no_escape() -> None:
    """The doubled-quote escape belongs to single-quoted values only."""
    assert read_frontmatter(fm('name: "a"\'b"')).name == "a"


# --- what a line starts with decides nothing about where a value ends --------------------------

FIRST_CHARACTERS: Final = "XaZ09_.:[{\"'|>*&!%@`~^$"


@pytest.mark.parametrize("char", list(FIRST_CHARACTERS))
def test_a_value_ends_at_a_line_at_column_zero_whatever_its_first_character(char: str) -> None:
    result = read_frontmatter(fm("name: first", f"{char}stray", "description: d"))
    assert (result.name, result.description) == ("first", "d")


@pytest.mark.parametrize("char", list(FIRST_CHARACTERS))
def test_a_block_scalar_keeps_the_first_character_of_each_of_its_lines(char: str) -> None:
    result = read_frontmatter(fm("description: |", f"  {char}one", f"  {char}two"))
    assert result.description == f"{char}one\n{char}two"
