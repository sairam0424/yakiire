"""The quoting hint of an unquoted colon names the key as the file spells it, if it is a plain one.

A plain key is word characters, dots and hyphens (`argument-hint`, `metadata.x`), and only then is
the hint `quote the value, e.g. key: "value"` built from the line: a key with a blank in it or any
other character is not copied back into advice, because it may not be a key at all. The
neighbouring tests use `description`, which has none of those characters, so a hyphen or a dot
dropped from the pattern was not seen.
"""

from typing import Final

import pytest

from yakiire.core.skillfmt.frontmatter import load_frontmatter

FIRST_LINE: Final = 2
VALUE: Final = "Use when: the user asks"


def _hint(key: str) -> str | None:
    loaded = load_frontmatter(f"{key}: {VALUE}\n", FIRST_LINE)
    assert loaded.mapping is None
    (diagnostic,) = loaded.diagnostics
    assert diagnostic.reason == "yaml_syntax"
    return diagnostic.hint


@pytest.mark.parametrize(
    "key",
    ["argument-hint", "metadata.version", "disable_model_invocation", "x", "a-b.c_d", "-lead", "9"],
)
def test_a_plain_key_is_named_in_the_hint(key: str) -> None:
    assert _hint(key) == f'quote the value, e.g. {key}: "{VALUE}"'


@pytest.mark.parametrize("key", ["my key", "a/b", "a+b", "a*b", "a@b", "a#b"])
def test_a_key_with_another_character_gets_no_hint(key: str) -> None:
    assert _hint(key) is None
