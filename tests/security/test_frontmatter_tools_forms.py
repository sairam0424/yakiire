"""`allowed-tools` as a plain string that starts on the line below its key, and the other forms.

The key can carry its value on the same line, as a flow list, as a block list, or as a plain
string that begins on the next line (`allowed-tools:` and then `  Bash Read` indented under it).
The last form is the one with no test of its own: a reader that took every empty first line for a
block list would read no tool at all there, and a skill that asked for the shell would show none.
"""

import pytest

from yakiire.security.frontmatter import read_frontmatter


def tools_of(block: str) -> tuple[str, ...]:
    return read_frontmatter(f"---\nname: demo\nallowed-tools:{block}---\nbody\n").allowed_tools


@pytest.mark.parametrize(
    ("block", "expected"),
    [
        ("\n  Bash Read\n", ("Bash", "Read")),
        ("\n  Bash,\n  Read\n", ("Bash", "Read")),
        ("\n  # a comment\n  Bash\n", ("Bash",)),
        ("\n\n  Bash\n", ("Bash",)),
        (" Bash Read\n", ("Bash", "Read")),
        (" [Bash, Read]\n", ("Bash", "Read")),
        ("\n  - Bash\n  - Read\n", ("Bash", "Read")),
        ("\n  - Bash\n  # a comment\n  - Read\n", ("Bash", "Read")),
        (" # nothing here\n  - Bash\n", ("Bash",)),
    ],
    ids=[
        "string below",
        "string over two lines",
        "comment then a string",
        "blank then a string",
        "string on the key line",
        "flow list",
        "block list",
        "block list with a comment",
        "comment on the key line then a list",
    ],
)
def test_every_spelling_of_the_tools_gives_the_same_tokens(
    block: str, expected: tuple[str, ...]
) -> None:
    assert tools_of(block) == expected


@pytest.mark.parametrize("block", ["\n", " \n", " # nothing\n", "\n  # nothing\n"])
def test_a_key_with_no_value_names_no_tool(block: str) -> None:
    assert tools_of(block) == ()
