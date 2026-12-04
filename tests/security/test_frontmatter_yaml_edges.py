"""The frontmatter reader on YAML that a reader of plain `key: value` lines can get wrong
(S12 5.2 step 3, contract IC-06).

The linter (S01) reads the keys of a block with a YAML parser, so a spelling that the parser loads
has to show up in the scanner's reader too, or PERM-001 and PERM-002 stay silent on a skill that the
linter reports. Each test here puts the reader next to ruamel, the parser of the linter, on the same
block. Whatever the reader cannot do without a parser is a `test_known_gap_*` test, which pins what
it does instead.
"""

import re
from typing import Final

import pytest
from hypothesis import given, settings
from ruamel.yaml import YAML

from tests.security.test_frontmatter_perm import GENERATED_ENTRIES, Entry, block_of, fm
from yakiire.security.frontmatter import read_frontmatter

FIRST_LINE: Final = 2


def skill(block: str) -> str:
    """A SKILL.md whose frontmatter is the raw text `block` (which may hold lone carriage returns,
    unlike the lines that `fm` takes)."""
    return f"---\n{block}\n---\nbody\n"


def loaded(block: str) -> dict[str, object]:
    """The mapping that a real YAML parser (the linter's) loads from `block`."""
    result = YAML(typ="safe").load(f"{block}\n")
    assert isinstance(result, dict)
    return {str(key): value for key, value in result.items()}


# --- a lone carriage return ends a YAML line ------------------------------------------------------

CARRIAGE_RETURN_BLOCKS: Final = [
    "name: x\rallowed-tools: Bash\rhooks: {}",
    "  name: x\r  allowed-tools: Bash\r  hooks: {}",
    "name: x\r\rhooks: {}",
    "# note\rname: x\rhooks: {}",
    "name: x\r  more\rhooks: {}",
    "allowed-tools:\r  - Bash\r  - Read\rhooks: {}",
    "allowed-tools:\r- Bash\rhooks: {}",
    "description: |\r  one\r  two\rhooks: {}",
    'name: "a\rb"\rhooks: {}',
    "name: x\rallowed-tools: Bash\nhooks: {}",
]


@pytest.mark.parametrize("block", CARRIAGE_RETURN_BLOCKS)
def test_a_lone_carriage_return_ends_a_line_so_the_keys_after_it_are_found(block: str) -> None:
    """YAML takes a carriage return that no line feed follows for a line break. The splitter turns
    only CRLF into LF, so a reader that cut the block at line feeds alone saw `name: x\\rhooks: {}`
    as one line and no `hooks` key."""
    assert set(read_frontmatter(skill(block)).keys) == set(loaded(block))


@pytest.mark.parametrize("block", CARRIAGE_RETURN_BLOCKS)
def test_a_block_with_carriage_returns_reads_like_the_same_block_with_line_feeds(
    block: str,
) -> None:
    with_carriage_returns = read_frontmatter(skill(block))
    with_line_feeds = read_frontmatter(skill(block.replace("\r", "\n")))
    assert (
        with_carriage_returns.name,
        with_carriage_returns.description,
        with_carriage_returns.allowed_tools,
        set(with_carriage_returns.keys),
    ) == (
        with_line_feeds.name,
        with_line_feeds.description,
        with_line_feeds.allowed_tools,
        set(with_line_feeds.keys),
    )


def test_the_block_that_a_lone_carriage_return_runs_together_is_read_in_full() -> None:
    result = read_frontmatter("---\nname: x\rallowed-tools: Bash\rhooks: {}\n---\n")
    assert dict(result.keys) == {"name": 2, "allowed-tools": 2, "hooks": 2}
    assert result.name == "x"
    assert result.allowed_tools == ("Bash",)


def test_a_key_after_a_carriage_return_is_on_the_line_of_the_file_it_stands_on() -> None:
    """The lines of the scan are the lines of the file, which ends them at line feeds only (the
    text pipeline and the shared splitter do the same), so a carriage return adds no line number."""
    result = read_frontmatter("---\nname: x\rhooks: {}\rother: 1\nlast: 2\n---\nbody\n")
    assert dict(result.keys) == {"name": 2, "hooks": 2, "other": 2, "last": 3}
    assert result.body_first_line == 5


@settings(max_examples=100, deadline=None)
@given(GENERATED_ENTRIES)
def test_a_generated_block_on_one_line_of_the_file_reads_like_the_block_on_many(
    entries: list[Entry],
) -> None:
    lines, expected = block_of(entries)
    on_one_line = read_frontmatter(skill("\r".join(lines)))
    on_many = read_frontmatter(fm(*lines))
    assert set(on_one_line.keys) == set(expected)
    assert set(on_one_line.keys.values()) == {FIRST_LINE}
    assert (on_one_line.name, on_one_line.description, on_one_line.allowed_tools) == (
        on_many.name,
        on_many.description,
        on_many.allowed_tools,
    )


# --- an anchor or a tag in front of a key or a value ----------------------------------------------

PROPERTY_KEY_LINES: Final = [
    "&a hooks: {}",
    "!!str hooks: {}",
    "&a !!str hooks: {}",
    "!!str &a hooks: {}",
    '&a "hooks": {}',
    "&a 'hooks': {}",
    "&a   hooks :  {}",
    "&a hooks:",
]


@pytest.mark.parametrize("pad", [0, 2])
@pytest.mark.parametrize("line", PROPERTY_KEY_LINES)
def test_an_anchor_or_a_tag_in_front_of_a_key_does_not_hide_it(line: str, pad: int) -> None:
    """`&a hooks: {}` loads as the key `hooks` (the anchor names the value), and so does a tag."""
    block = "\n".join(" " * pad + text for text in ("name: x", line))
    result = read_frontmatter(skill(block))
    assert set(result.keys) == set(loaded(block)) == {"name", "hooks"}
    assert result.keys["hooks"] == FIRST_LINE + 1


def test_a_tab_may_separate_an_anchor_from_its_key() -> None:
    """ruamel refuses the tab, so there is no oracle for it; a tab is a blank everywhere else in a
    key line, and a reader that finds the key errs on the safe side."""
    assert read_frontmatter(skill("name: x\n&a\thooks: {}")).keys["hooks"] == FIRST_LINE + 1


def tools_of(block: str) -> set[str]:
    """The tools that a real YAML parser loads from the `allowed-tools` of `block`."""
    value = loaded(block)["allowed-tools"]
    if isinstance(value, list):
        return {str(item) for item in value}
    assert isinstance(value, str)
    return set(re.split(r"[,\s]+", value.strip()))


PROPERTY_TOOL_CASES: Final[list[tuple[str, tuple[str, ...]]]] = [
    ("allowed-tools: &a [Bash, Read]", ("Bash", "Read")),
    ("allowed-tools: !!seq [Bash]", ("Bash",)),
    ("allowed-tools: &a !!seq [Bash]", ("Bash",)),
    ("allowed-tools: !!seq &a [Bash]", ("Bash",)),
    ("allowed-tools: &a Bash", ("Bash",)),
    ("allowed-tools: !!str Bash, Read", ("Bash", "Read")),
    ('allowed-tools: &a "Bash, Read"', ("Bash", "Read")),
    ("allowed-tools: &a\n- Bash", ("Bash",)),
    ("allowed-tools: !!seq\n  - Bash", ("Bash",)),
    ("allowed-tools: &a # note\n- Bash\n- Read", ("Bash", "Read")),
    ("allowed-tools: &a [Bash,\n  Read]", ("Bash", "Read")),
]


@pytest.mark.parametrize(("block", "expected"), PROPERTY_TOOL_CASES)
def test_an_anchor_or_a_tag_in_front_of_allowed_tools_is_no_part_of_the_tools(
    block: str, expected: tuple[str, ...]
) -> None:
    """`allowed-tools: &a [Bash]` loads as the list `['Bash']`; the properties are not tokens and
    they do not keep the value from being read as the list or the scalar that it is."""
    assert read_frontmatter(skill(block)).allowed_tools == expected
    assert set(expected) == tools_of(block)


PROPERTY_TEXT_CASES: Final[list[tuple[str, str, str | None]]] = [
    ("name: &n x", "name", "x"),
    ("name: !!str x", "name", "x"),
    ("name: !!str &n x", "name", "x"),
    ('name: &n "x y"', "name", "x y"),
    ("name: &n 'it''s'", "name", "it's"),
    ("description: &d |\n  one\n  two", "description", "one\ntwo"),
    ("description: !!str >\n  one\n  two", "description", "one two"),
    ("name: &n", "name", None),
]


@pytest.mark.parametrize(("block", "key", "expected"), PROPERTY_TEXT_CASES)
def test_an_anchor_or_a_tag_in_front_of_a_name_or_a_description_is_no_part_of_it(
    block: str, key: str, expected: str | None
) -> None:
    result = read_frontmatter(skill(block))
    assert (result.name if key == "name" else result.description) == expected
    value = loaded(block)[key]
    assert (value.strip() if isinstance(value, str) else value) == expected


# --- a value that starts on the line below its key ------------------------------------------------

BELOW_TOOL_CASES: Final[list[tuple[str, tuple[str, ...]]]] = [
    ("allowed-tools:\n  [Bash, Read]", ("Bash", "Read")),
    ('allowed-tools:\n  "Bash"', ("Bash",)),
    ("allowed-tools:\n  'Bash Read'", ("Bash", "Read")),
    ("allowed-tools:\n  &a [Bash]", ("Bash",)),
    ("allowed-tools:\n  !!seq [Bash]", ("Bash",)),
    ("allowed-tools: # note\n  [Bash]", ("Bash",)),
    ("allowed-tools:\n  # note\n  [Bash]", ("Bash",)),
    ("allowed-tools:\n\n  [Bash]", ("Bash",)),
    ("allowed-tools:\n  &a\n  [Bash]", ("Bash",)),
    ("allowed-tools:\n  &a\n  - Bash", ("Bash",)),
    ("allowed-tools:\n  [Bash,\n  Read]", ("Bash", "Read")),
    ("allowed-tools:\n  |\n  Bash", ("Bash",)),
]


@pytest.mark.parametrize(("block", "expected"), BELOW_TOOL_CASES)
def test_a_value_that_starts_below_allowed_tools_is_read_like_one_on_its_line(
    block: str, expected: tuple[str, ...]
) -> None:
    """`allowed-tools:` and then `[Bash]` on the next line loads as the list `['Bash']`; the reader
    took the line for plain text, so its tokens were `[Bash]` and PERM-001 saw no bare Bash."""
    assert read_frontmatter(skill(block)).allowed_tools == expected
    assert set(expected) == tools_of(block)


BELOW_TEXT_CASES: Final[list[tuple[str, str, str | None]]] = [
    ('name:\n  "x y"', "name", "x y"),
    ("name:\n  'it''s'", "name", "it's"),
    ("name:\n  &n x", "name", "x"),
    ('name:\n  "first\n  second"', "name", "first second"),
    ("description:\n  |\n  one\n  two", "description", "one\ntwo"),
    ("description:\n  >\n  one\n  two", "description", "one two"),
]


@pytest.mark.parametrize(("block", "key", "expected"), BELOW_TEXT_CASES)
def test_a_name_or_a_description_that_starts_below_its_key_is_read_like_one_on_its_line(
    block: str, key: str, expected: str
) -> None:
    result = read_frontmatter(skill(block))
    assert (result.name if key == "name" else result.description) == expected
    value = loaded(block)[key]
    assert isinstance(value, str)
    assert value.strip() == expected


# --- what needs the anchors of the whole block ----------------------------------------------------
# An alias refers to a node that an anchor named elsewhere in the block, and a merge key copies the
# keys of such a node, so reading them means keeping every anchor of the block: that is parsing
# YAML, which the scanner does not load. The linter, which does, reports all of these.

ALIASED_TOOL_BLOCKS: Final = [
    "x: &a Bash\nallowed-tools: *a",
    "x: &a [Bash]\nallowed-tools: *a",
    "x:\n  - &a Bash\nallowed-tools:\n  - *a",
    "x: &a Bash\nallowed-tools: [*a]",
]


@pytest.mark.parametrize("block", ALIASED_TOOL_BLOCKS)
def test_known_gap_an_alias_for_allowed_tools_is_read_as_the_alias_and_not_as_what_it_names(
    block: str,
) -> None:
    """The tools come out as the one token `*a`, which names no tool, so PERM-001 stays silent
    here. A rule that must not miss such a skill can treat a token that starts with `*` as a tool
    it could not read."""
    assert "Bash" in tools_of(block)
    assert read_frontmatter(skill(block)).allowed_tools == ("*a",)


def test_known_gap_an_alias_used_as_a_key_is_no_key() -> None:
    block = "name: &h hooks\n*h : {}"
    assert set(loaded(block)) == {"name", "hooks"}
    assert dict(read_frontmatter(skill(block)).keys) == {"name": FIRST_LINE}


MERGE_BLOCKS: Final = [
    "base: &b\n  hooks: {}\n<<: *b\nname: x",
    "<<: {hooks: {}}\nname: x",
    "name: x\n<<: [{hooks: {}}]",
]


@pytest.mark.parametrize("block", MERGE_BLOCKS)
def test_known_gap_a_merge_key_hides_the_keys_it_merges(block: str) -> None:
    """`<<` copies the keys of another mapping into the block, so `hooks` is a key of it for a
    real parser; here `<<` is no key (it is no word) and the merged keys are not seen."""
    assert "hooks" in loaded(block)
    result = read_frontmatter(skill(block))
    assert result.ok is True
    assert "hooks" not in result.keys


def test_thousands_of_lines_that_hold_only_properties_below_a_key_do_not_stop_the_reader() -> None:
    """The reader never raises, whatever the block holds: a value that starts below a key is looked
    for with a loop, so the number of lines in front of it is no depth of recursion."""
    block = "allowed-tools:\n" + "  &a\n" * 5_000 + "  [Bash]"
    assert read_frontmatter(skill(block)).allowed_tools == ("Bash",)


PLAIN_BELOW_WITH_A_DASH: Final[list[tuple[str, str, str]]] = [
    ("name:\n  first\n  - item", "name", "first - item"),
    ("description:\n  first\n  second\n  - item", "description", "first second - item"),
]


@pytest.mark.parametrize(("block", "key", "expected"), PLAIN_BELOW_WITH_A_DASH)
def test_a_plain_value_below_its_key_goes_on_over_a_line_that_starts_with_a_dash(
    block: str, key: str, expected: str
) -> None:
    """A dash in the middle of a plain scalar is text, not a list: the value is the lines joined by
    one space. (For `allowed-tools` the dash lines win, which another test pins.)"""
    result = read_frontmatter(skill(block))
    assert (result.name if key == "name" else result.description) == expected
    assert loaded(block)[key] == expected
