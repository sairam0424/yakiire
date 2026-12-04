"""The frontmatter reader on YAML that a reader of plain `key: value` lines can get wrong
(S12 5.2 step 3, contract IC-06).

The linter (S01) reads the keys of a block with a YAML parser, so a spelling that the parser loads
has to show up in the scanner's reader too, or PERM-001 and PERM-002 stay silent on a skill that the
linter reports. Each test here puts the reader next to ruamel, the parser of the linter, on the same
block. Whatever the reader cannot do without a parser is a `test_known_gap_*` test, which pins what
it does instead.
"""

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
