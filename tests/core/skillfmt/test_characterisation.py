"""The two parsing libraries, pinned as the spec measured them, before any code builds on them.

S01 section 2 states how `ruamel.yaml` (safe loader, pure Python, YAML 1.2) and `markdown-it-py`
(commonmark plus tables) behave: the spec author measured it on 2026-11-26 with ruamel.yaml 0.19.1
and markdown-it-py 4.3.0. The frontmatter guards, the key positions, the error classes and every
workflow rule lean on those behaviours, so each one is asserted here against the REAL installed
libraries. Nothing in this file uses code of this project except the frozen frontmatter splitter.

These tests pin existing behaviour, so they cannot be written red first. If one fails after a
dependency change, the spec text and the code resting on it are out of date: that is oracle drift.
Report it; do not edit the expectation to match.
"""

from importlib import resources

import pytest
from markdown_it import MarkdownIt
from markdown_it.token import Token
from ruamel.yaml import YAML
from ruamel.yaml.composer import ComposerError
from ruamel.yaml.constructor import ConstructorError, DuplicateKeyError
from ruamel.yaml.error import YAMLError
from ruamel.yaml.events import AliasEvent, Event, ScalarEvent
from ruamel.yaml.parser import ParserError
from ruamel.yaml.scanner import ScannerError

from yakiire.core.skillfmt.split import split_frontmatter

# The spec's oracle 7: the unquoted colon inside a plain scalar, the commonest breakage.
_BAD_COLON_FILE = (
    "---\n"
    "name: pdf\n"
    "description: Use this skill when: the user asks about PDFs\n"
    "---\n"
    "\n"
    "# Bad colon\n"
)

_NINE = 9


def _yaml() -> YAML:
    return YAML(typ="safe", pure=True)


def _events(text: str) -> list[Event]:
    return list(_yaml().parse(text))


def _alias_bomb() -> str:
    """The classic five-level bomb of the spec's failure injection: keys `a` to `e`, `a` a flow
    sequence of nine strings, each later key a flow sequence of nine aliases of its predecessor."""
    lines = ["a: &a [" + ", ".join(["lol"] * _NINE) + "]"]
    for previous, current in zip("abcd", "bcde", strict=True):
        lines.append(f"{current}: &{current} [" + ", ".join([f"*{previous}"] * _NINE) + "]")
    return "\n".join(lines) + "\n"


def _markdown(text: str) -> list[Token]:
    return MarkdownIt("commonmark").enable("table").parse(text)


def _types(tokens: list[Token]) -> list[str]:
    return [token.type for token in tokens]


# --- ruamel.yaml: values -------------------------------------------------------------------


def test_yes_and_on_load_as_strings_under_yaml_1_2() -> None:
    data = _yaml().load("a: yes\nb: on\nc: no\nd: off\ne: true\nf: false\n")
    assert data == {"a": "yes", "b": "on", "c": "no", "d": "off", "e": True, "f": False}


def test_the_safe_loader_builds_plain_dicts_and_lists() -> None:
    data = _yaml().load("a:\n  b: [1, 2]\n")
    assert type(data) is dict
    assert type(data["a"]) is dict
    assert type(data["a"]["b"]) is list


@pytest.mark.parametrize("text", ["", "\n", "# only a comment\n"])
def test_an_empty_or_comment_only_block_loads_as_none(text: str) -> None:
    assert _yaml().load(text) is None


@pytest.mark.parametrize(
    ("text", "expected_type"),
    [("- a\n- b\n", list), ("just a sentence\n", str), ("42\n", int)],
)
def test_a_root_that_is_not_a_mapping_loads_as_that_type(text: str, expected_type: type) -> None:
    assert type(_yaml().load(text)) is expected_type


# --- ruamel.yaml: errors and their marks ---------------------------------------------------


def test_an_unquoted_colon_raises_a_scanner_error_with_a_zero_based_mark() -> None:
    block = split_frontmatter(_BAD_COLON_FILE).fm_text
    with pytest.raises(ScannerError) as raised:
        _yaml().load(block)
    assert raised.value.problem == "mapping values are not allowed here"
    assert (raised.value.problem_mark.line, raised.value.problem_mark.column) == (1, 32)


def test_the_scanner_mark_maps_to_file_line_3_column_33() -> None:
    parts = split_frontmatter(_BAD_COLON_FILE)
    with pytest.raises(ScannerError) as raised:
        _yaml().load(parts.fm_text)
    mark = raised.value.problem_mark
    assert (parts.fm_first_line + mark.line, mark.column + 1) == (3, 33)


def test_the_text_of_a_yaml_error_quotes_the_source_so_it_must_never_be_printed() -> None:
    with pytest.raises(YAMLError) as raised:
        _yaml().load(split_frontmatter(_BAD_COLON_FILE).fm_text)
    assert "Use this skill when" in str(raised.value)


def test_duplicate_keys_raise_a_duplicate_key_error() -> None:
    with pytest.raises(DuplicateKeyError):
        _yaml().load("name: a\nname: b\n")


@pytest.mark.parametrize(
    "text",
    [
        "a: !!python/object/apply:os.system ['true']\n",
        "a: !!python/name:os.system\n",
        "a: !!python/object:builtins.object {}\n",
        "a: !custom value\n",
    ],
)
def test_python_and_custom_tags_raise_a_constructor_error_and_run_nothing(text: str) -> None:
    with pytest.raises(ConstructorError):
        _yaml().load(text)


@pytest.mark.parametrize(
    ("text", "error_class"),
    [
        ("a: [1, 2\n", ParserError),
        ("a: *undefined\n", ComposerError),
        ("a: 'unterminated\n", ScannerError),
    ],
)
def test_the_syntax_errors_come_from_the_scanner_parser_and_composer(
    text: str, error_class: type[YAMLError]
) -> None:
    with pytest.raises(error_class):
        _yaml().load(text)


# --- ruamel.yaml: events, aliases and key positions ----------------------------------------


def test_parse_gives_an_alias_event_for_an_alias_and_load_expands_it() -> None:
    text = "a: &x 1\nb: *x\n"
    assert any(isinstance(event, AliasEvent) for event in _events(text))
    assert _yaml().load(text) == {"a": 1, "b": 1}


def test_parse_gives_no_alias_event_for_an_anchor_nothing_refers_to() -> None:
    text = "a: &x 1\n"
    assert not any(isinstance(event, AliasEvent) for event in _events(text))
    assert _yaml().load(text) == {"a": 1}


def test_the_five_level_alias_bomb_is_66_parser_events_before_any_expansion() -> None:
    events = _events(_alias_bomb())
    assert len(events) == 66
    assert sum(isinstance(event, AliasEvent) for event in events) == 4 * _NINE


def test_scalar_events_carry_zero_based_start_marks() -> None:
    marks = {
        event.value: (event.start_mark.line, event.start_mark.column)
        for event in _events("name: pdf\ndescription: x\nnested:\n  inner: 1\n")
        if isinstance(event, ScalarEvent)
    }
    assert marks["name"] == (0, 0)
    assert marks["pdf"] == (0, 6)
    assert marks["description"] == (1, 0)
    assert marks["inner"] == (3, 2)


def test_ruamel_ships_a_py_typed_marker() -> None:
    assert (resources.files("ruamel.yaml") / "py.typed").is_file()


# --- markdown-it-py ------------------------------------------------------------------------


def test_markdown_it_ships_a_py_typed_marker() -> None:
    assert (resources.files("markdown_it") / "py.typed").is_file()


def test_list_item_open_info_carries_the_number_written_in_the_source() -> None:
    tokens = _markdown("1. a\n2. b\n4. c\n")
    assert [t.info for t in tokens if t.type == "list_item_open"] == ["1", "2", "4"]


def test_fenced_lines_that_look_like_a_list_are_one_fence_token() -> None:
    tokens = _markdown("```\n1. a\n2. b\n```\n")
    assert _types(tokens) == ["fence"]
    assert tokens[0].content == "1. a\n2. b\n"


def test_a_fence_token_carries_its_language_and_content() -> None:
    (fence,) = _markdown("```bash\necho hi\n```\n")
    assert (fence.type, fence.info, fence.content) == ("fence", "bash", "echo hi\n")


def test_a_top_level_fence_between_two_items_ends_the_first_list() -> None:
    text = "1. one\n\n```\n1. a\n2. b\n```\n\n2. two\n3. three\n"
    tokens = _markdown(text)
    assert _types(tokens).count("ordered_list_open") == 2
    infos = [t.info for t in tokens if t.type == "list_item_open"]
    assert infos == ["1", "2", "3"]
    assert _types(tokens).index("fence") > _types(tokens).index("ordered_list_close")


def test_a_fence_indented_into_the_item_keeps_one_list() -> None:
    text = "1. one\n\n   ```\n   1. a\n   2. b\n   ```\n\n2. two\n3. three\n"
    tokens = _markdown(text)
    assert _types(tokens).count("ordered_list_open") == 1
    assert [t.info for t in tokens if t.type == "list_item_open"] == ["1", "2", "3"]


def test_a_list_item_map_spans_its_nested_content() -> None:
    text = "1. a\n\n   ```bash\n   x\n   ```\n2. b\n"
    items = [t for t in _markdown(text) if t.type == "list_item_open"]
    assert [item.map for item in items] == [[0, 5], [5, 6]]


_TABLE = "# T\n\n| A | B |\n|---|---|\n| 1 | 2 |\n| 3 | 4 |\n"


def test_a_table_gives_thead_tbody_td_and_inline_tokens() -> None:
    types = _types(_markdown(_TABLE))
    for expected in ("table_open", "thead_open", "th_open", "tbody_open", "td_open", "inline"):
        assert expected in types
    assert types.count("td_open") == 4
    assert types.count("th_open") == 2


def test_table_tokens_carry_zero_based_line_ranges() -> None:
    by_type = {t.type: t.map for t in _markdown(_TABLE) if t.map is not None}
    assert by_type["table_open"] == [2, 6]
    assert by_type["thead_open"] == [2, 3]
    assert by_type["tbody_open"] == [4, 6]


def test_the_commonmark_preset_alone_does_not_parse_tables() -> None:
    types = _types(MarkdownIt("commonmark").parse(_TABLE))
    assert "table_open" not in types
