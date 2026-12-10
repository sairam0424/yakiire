"""load_frontmatter: the block between the `---` lines, loaded as strict YAML 1.2, never run.

The loader returns the mapping (frozen, or None when nothing could be loaded), the position of each
top-level key (so a finding can point at its line) and the SK-FM-003 diagnostics. It never raises
on content, never builds a value from a tag, never expands an alias, and never puts the text of a
YAML error into its message (the library's own message quotes the source line).
"""

import datetime
import warnings
from collections.abc import Mapping, MutableMapping
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import MappingProxyType
from typing import Final, cast

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.core.skillfmt.yaml_spy import spy_on_yaml
from yakiire.core.skillfmt.frontmatter import as_boolean, load_frontmatter
from yakiire.core.skillfmt.models import Diagnostic, KeyPos

FIRST_LINE: Final = 2
SYNTAX_PREFIX: Final = "YAML 1.2 parse error: "
PROBLEM_LIMIT: Final = 120  # the library's problem phrase is cut to this many characters
# The spec's oracle 7: a plain scalar with a colon inside, the commonest breakage in the wild.
BAD_COLON: Final = "name: pdf\ndescription: Use this skill when: the user asks about PDFs\n"


def _load(block: str, first_line: int = FIRST_LINE) -> tuple[Mapping[str, object] | None, str]:
    loaded = load_frontmatter(block, first_line)
    return loaded.mapping, ",".join(d.reason for d in loaded.diagnostics)


def _as_writable(view: Mapping[str, object]) -> MutableMapping[str, object]:
    """The same read-only view, typed as writable, to show that writing to it fails."""
    return cast("MutableMapping[str, object]", view)


def _only(block: str, first_line: int = FIRST_LINE) -> Diagnostic:
    loaded = load_frontmatter(block, first_line)
    assert loaded.mapping is None
    (diagnostic,) = loaded.diagnostics
    assert diagnostic.rule_id == "SK-FM-003"
    return diagnostic


# --- values ----------------------------------------------------------------------------------


def test_a_block_loads_into_a_mapping_of_the_keys_it_holds() -> None:
    loaded = load_frontmatter("name: pdf\ndescription: Reads PDFs.\n", FIRST_LINE)
    assert loaded.diagnostics == ()
    assert dict(loaded.mapping or {}) == {"name": "pdf", "description": "Reads PDFs."}


def test_yes_and_on_stay_strings_because_the_loader_is_yaml_1_2() -> None:
    mapping, _ = _load("a: yes\nb: on\nc: no\nd: off\ne: true\nf: false\n")
    assert dict(mapping or {}) == {
        "a": "yes",
        "b": "on",
        "c": "no",
        "d": "off",
        "e": True,
        "f": False,
    }


def test_numbers_null_dates_and_text_keep_their_types() -> None:
    mapping, _ = _load("n: 5\nf: 1.5\nz: null\nd: 2024-01-31\ns: '5'\n")
    assert dict(mapping or {}) == {
        "n": 5,
        "f": 1.5,
        "z": None,
        "d": datetime.date(2024, 1, 31),
        "s": "5",
    }


def test_the_standard_tags_still_load() -> None:
    mapping, reasons = _load("a: !!str 12\nb: !!set {x, y}\n")
    assert reasons == ""
    assert dict(mapping or {}) == {"a": "12", "b": frozenset({"x", "y"})}


def test_the_loaded_mapping_is_frozen_all_the_way_down() -> None:
    mapping, _ = _load("name: x\nmetadata:\n  tags: [a, b]\n  owner: me\n")
    assert isinstance(mapping, MappingProxyType)
    metadata = mapping["metadata"]
    assert isinstance(metadata, MappingProxyType)
    assert metadata["tags"] == ("a", "b")
    with pytest.raises(TypeError):
        _as_writable(metadata)["owner"] = "you"


def test_the_result_is_a_frozen_value() -> None:
    loaded = load_frontmatter("name: x\n", FIRST_LINE)
    for name in ("mapping", "key_pos", "diagnostics"):
        with pytest.raises(FrozenInstanceError):
            setattr(loaded, name, None)
    with pytest.raises(TypeError):
        _as_writable(loaded.key_pos)["other"] = KeyPos(1, 1)


@pytest.mark.parametrize("block", ["", "\n", "\n\n   \n", "# only a comment\n", "# a\n\n# b\n"])
def test_an_empty_or_comment_only_block_is_an_empty_mapping(block: str) -> None:
    loaded = load_frontmatter(block, FIRST_LINE)
    assert loaded.diagnostics == ()
    assert loaded.mapping is not None and len(loaded.mapping) == 0
    assert len(loaded.key_pos) == 0


def test_a_key_that_is_not_text_is_kept_under_its_text() -> None:
    loaded = load_frontmatter("1: x\nname: y\n", FIRST_LINE)
    assert dict(loaded.mapping or {}) == {"1": "x", "name": "y"}
    assert loaded.key_pos["1"] == KeyPos(2, 1)


@pytest.mark.parametrize(
    "spelling", ["true", "false", "null", "~", "0x10", "0o17", "1.50", ".inf", "2024-01-31"]
)
def test_a_key_the_loader_reads_as_a_value_is_kept_under_the_text_it_was_written_as(
    spelling: str,
) -> None:
    loaded = load_frontmatter(f"{spelling}: x\nname: y\n", FIRST_LINE)
    assert loaded.diagnostics == ()
    assert list(loaded.mapping or {}) == [spelling, "name"]
    assert dict(loaded.key_pos) == {spelling: KeyPos(2, 1), "name": KeyPos(3, 1)}


def test_a_key_that_is_a_collection_is_kept_under_its_text_and_has_no_position() -> None:
    loaded = load_frontmatter("? [a, b]\n: v\nname: y\n", FIRST_LINE)
    assert dict(loaded.mapping or {}) == {"('a', 'b')": "v", "name": "y"}
    assert dict(loaded.key_pos) == {"name": KeyPos(4, 1)}


@pytest.mark.parametrize(
    ("block", "keys", "positioned"),
    [
        ("<<: {a: 1}\nname: y\n", {"a": 1, "name": "y"}, {"name": KeyPos(3, 1)}),
        ("<<: {a: 1}\nc: 3\n", {"a": 1, "c": 3}, {"c": KeyPos(3, 1)}),
        ("<<: {1: x}\nc: 3\n", {"1": "x", "c": 3}, {"c": KeyPos(3, 1)}),
        ("<<: {a: 1, b: 2}\nc: 3\n", {"a": 1, "b": 2, "c": 3}, {"c": KeyPos(3, 1)}),
        ("true: x\n<<: {a: 1}\n", {"a": 1, "True": "x"}, {}),
    ],
)
def test_a_merge_key_reshapes_the_mapping_and_no_position_names_a_key_that_is_not_there(
    block: str, keys: dict[str, object], positioned: dict[str, KeyPos]
) -> None:
    loaded = load_frontmatter(block, FIRST_LINE)
    assert loaded.diagnostics == ()
    assert dict(loaded.mapping or {}) == keys
    assert dict(loaded.key_pos) == positioned


_KEY_SPELLINGS: Final = [
    "name",
    "true",
    "null",
    "~",
    "0x10",
    "1.50",
    ".inf",
    "12",
    "'12'",
    "'true'",
    '"x y"',
    "2024-01-31",
    "<<",
]


@settings(max_examples=100, deadline=None)
@given(keys=st.lists(st.sampled_from(_KEY_SPELLINGS), min_size=1, max_size=6))
def test_every_key_position_belongs_to_a_key_of_the_mapping(keys: list[str]) -> None:
    block = "".join(f"{key}: {{m: 1}}\n" for key in keys)
    loaded = load_frontmatter(block, FIRST_LINE)
    if loaded.mapping is None:
        assert len(loaded.diagnostics) == 1
        return
    assert set(loaded.key_pos) <= set(loaded.mapping)


# --- key positions ---------------------------------------------------------------------------


def test_each_top_level_key_is_positioned_in_the_file() -> None:
    block = "name: pdf\ndescription: x\nmetadata:\n  k: v\nlist:\n  - a\n"
    loaded = load_frontmatter(block, FIRST_LINE)
    assert dict(loaded.key_pos) == {
        "name": KeyPos(2, 1),
        "description": KeyPos(3, 1),
        "metadata": KeyPos(4, 1),
        "list": KeyPos(6, 1),
    }


def test_a_nested_key_has_no_position_of_its_own() -> None:
    loaded = load_frontmatter("metadata:\n  inner: 1\n", FIRST_LINE)
    assert "inner" not in loaded.key_pos


def test_the_first_line_of_the_block_moves_every_position() -> None:
    loaded = load_frontmatter("name: pdf\ndescription: x\n", 10)
    assert dict(loaded.key_pos) == {"name": KeyPos(10, 1), "description": KeyPos(11, 1)}


def test_a_quoted_or_indented_key_is_positioned_where_the_key_text_starts() -> None:
    loaded = load_frontmatter("\"name\": pdf\n'when_to_use': x\n", FIRST_LINE)
    assert dict(loaded.key_pos) == {"name": KeyPos(2, 1), "when_to_use": KeyPos(3, 1)}
    indented = load_frontmatter("  name: pdf\n  description: x\n", FIRST_LINE)
    assert dict(indented.key_pos) == {"name": KeyPos(2, 3), "description": KeyPos(3, 3)}


def test_a_list_at_the_root_gives_no_key_positions() -> None:
    assert len(load_frontmatter("- a\n- b\n", FIRST_LINE).key_pos) == 0


# --- the root must be a mapping --------------------------------------------------------------


@pytest.mark.parametrize(
    ("block", "root", "position"),
    [
        ("- a\n- b\n", "sequence", (2, 1)),
        ("just a sentence\n", "scalar", (2, 1)),
        ("42\n", "scalar", (2, 1)),
        ("~\n", "scalar", (2, 1)),
        ("# note\n\n- a\n", "sequence", (4, 1)),
    ],
)
def test_a_root_that_is_not_a_mapping_is_not_mapping(
    block: str, root: str, position: tuple[int, int]
) -> None:
    diagnostic = _only(block)
    assert diagnostic.reason == "not_mapping"
    assert (diagnostic.line, diagnostic.col) == position
    assert diagnostic.data == {"root": root}


def test_a_root_that_is_not_a_mapping_is_decided_before_anything_is_loaded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The root is known from the parse step, so a list full of values the loader would reject is
    still reported as a list, and the loader is not run on it."""
    calls = spy_on_yaml(monkeypatch)
    diagnostic = _only("- !!bool maybe\n- 2024-02-30\n")
    assert diagnostic.reason == "not_mapping"
    assert calls["loaded"] == 0


# --- syntax errors: the spec's oracle 7 ------------------------------------------------------


def test_an_unquoted_colon_is_reported_at_the_failing_colon_with_a_hint() -> None:
    diagnostic = _only(BAD_COLON)
    assert diagnostic.reason == "yaml_syntax"
    assert (diagnostic.line, diagnostic.col) == (3, 33)
    assert diagnostic.message == "YAML 1.2 parse error: mapping values are not allowed here"
    assert diagnostic.hint == (
        'quote the value, e.g. description: "Use this skill when: the user asks about PDFs"'
    )


def test_the_message_never_repeats_the_source_the_library_quotes() -> None:
    diagnostic = _only(BAD_COLON)
    assert "PDFs" not in diagnostic.message
    assert "Use this skill" not in diagnostic.message


def test_the_hint_escapes_quotes_and_backslashes_so_it_is_a_valid_replacement() -> None:
    diagnostic = _only('description: Say "hi": and C:\\dir\n')
    assert diagnostic.hint == 'quote the value, e.g. description: "Say \\"hi\\": and C:\\\\dir"'


def test_a_long_value_is_cut_in_the_hint() -> None:
    value = "y: " + "x" * 300
    diagnostic = _only(f"description: {value}\n")
    assert diagnostic.hint == f'quote the value, e.g. description: "{value[:80]}..."'


def _tag_problem(handle_chars: int) -> str:
    """The library's problem phrase, as it reaches the message, for an undefined tag handle.

    The library names the handle in full, so this is the one place a run of source text of any
    length can come back inside a message (the other quoted pieces are cut elsewhere).
    """
    message = _only("a: !" + "e" * handle_chars + "!x y\n").message
    assert message.startswith(SYNTAX_PREFIX)
    return message.removeprefix(SYNTAX_PREFIX)


def test_a_problem_phrase_of_exactly_the_limit_is_kept_whole() -> None:
    words_around_the_handle = len(_tag_problem(1)) - 1
    problem = _tag_problem(PROBLEM_LIMIT - words_around_the_handle)
    assert len(problem) == PROBLEM_LIMIT
    assert not problem.endswith("...")


def test_a_problem_phrase_over_the_limit_is_cut_to_it_and_marked() -> None:
    words_around_the_handle = len(_tag_problem(1)) - 1
    just_over = _tag_problem(PROBLEM_LIMIT - words_around_the_handle + 1)
    assert len(just_over) == PROBLEM_LIMIT + len("...")
    assert just_over.endswith("...")


def test_a_long_run_of_source_text_never_reaches_the_message() -> None:
    problem = _tag_problem(300)
    assert len(problem) == PROBLEM_LIMIT + len("...")
    assert "e" * 300 not in problem


@pytest.mark.parametrize(
    "block",
    ["- item: a: b\n", "[a]: b: c\n", "a: [1, 2\n", "a: 'open\n", "a: b\n  c: d\n"],
)
def test_other_syntax_errors_get_no_hint(block: str) -> None:
    diagnostic = _only(block)
    assert diagnostic.reason == "yaml_syntax"
    assert diagnostic.hint is None


def test_an_unclosed_flow_collection_is_reported_where_the_input_ends() -> None:
    diagnostic = _only("a: [1, 2\n")
    assert diagnostic.reason == "yaml_syntax"
    assert (diagnostic.line, diagnostic.col) == (3, 1)
    assert diagnostic.message.startswith("YAML 1.2 parse error: ")


def test_a_second_document_is_a_syntax_error() -> None:
    diagnostic = _only("a: 1\n--- b\n")
    assert diagnostic.reason == "yaml_syntax"
    assert (diagnostic.line, diagnostic.col) == (3, 1)


@pytest.mark.parametrize(
    ("block", "position"),
    [("a: 1\nb: \x01x\n", (3, 4)), ("a: \ud800\n", (2, 4)), ("ok: 1\nbad: \x7f\n", (3, 6))],
)
def test_a_character_the_yaml_spec_forbids_is_reported_where_it_stands(
    block: str, position: tuple[int, int]
) -> None:
    diagnostic = _only(block)
    assert diagnostic.reason == "yaml_syntax"
    assert (diagnostic.line, diagnostic.col) == position
    assert diagnostic.message == "YAML 1.2 parse error: special characters are not allowed"


@pytest.mark.parametrize(
    "block",
    [
        "a: 2024-02-30\n",
        "a: !!int abc\n",
        "a: " + "9" * 5000 + "\n",
        "a: !!bool maybe\n",
        "? [a, [b]]\n: c\n",
    ],
)
def test_a_value_the_library_cannot_build_is_a_diagnostic_not_an_exception(block: str) -> None:
    """The library raises ValueError, KeyError or TypeError (not a YAMLError) for these."""
    diagnostic = _only(block)
    assert diagnostic.reason == "yaml_syntax"
    assert (diagnostic.line, diagnostic.col) == (FIRST_LINE, 1)
    assert diagnostic.message.startswith("YAML 1.2 parse error: ")


# --- duplicate keys, tags, aliases -----------------------------------------------------------


def test_a_duplicate_key_is_reported_at_the_second_one_with_its_name() -> None:
    diagnostic = _only("name: a\nname: b\n")
    assert diagnostic.reason == "duplicate_key"
    assert (diagnostic.line, diagnostic.col) == (3, 1)
    assert diagnostic.data == {"key": "name"}
    assert "name" in diagnostic.message


def test_a_duplicate_key_in_a_nested_mapping_is_found_too() -> None:
    diagnostic = _only("metadata:\n  a: 1\n  a: 2\n")
    assert diagnostic.reason == "duplicate_key"
    assert (diagnostic.line, diagnostic.col) == (4, 3)
    assert diagnostic.data == {"key": "a"}


def test_a_duplicate_key_in_a_flow_mapping_is_found_too() -> None:
    diagnostic = _only("metadata: {a: 1, a: 2}\n")
    assert diagnostic.reason == "duplicate_key"
    assert diagnostic.data == {"key": "a"}


def test_the_key_in_a_duplicate_key_diagnostic_is_cut_to_a_short_length() -> None:
    long_key = "k" * 500
    diagnostic = _only(f"{long_key}: 1\n{long_key}: 2\n")
    assert diagnostic.reason == "duplicate_key"
    assert diagnostic.data == {"key": "k" * 64}


# --- the library's lines: LF, CRLF and a lone CR each end one -------------------------------

LIBRARY_BREAKS: Final = ["\n", "\r", "\r\n"]


@pytest.mark.parametrize("line_break", LIBRARY_BREAKS, ids=["lf", "cr", "crlf"])
def test_a_duplicate_key_keeps_its_name_whichever_break_ends_the_lines(line_break: str) -> None:
    diagnostic = _only(line_break.join(["x: 0", "name: a", "name: b", ""]))
    assert diagnostic.reason == "duplicate_key"
    assert (diagnostic.line, diagnostic.col) == (4, 1)
    assert diagnostic.data == {"key": "name"}


@pytest.mark.parametrize("line_break", LIBRARY_BREAKS, ids=["lf", "cr", "crlf"])
def test_the_quoting_hint_is_found_whichever_break_ends_the_lines(line_break: str) -> None:
    diagnostic = _only(line_break.join(["name: x", "description: Use this when: asked", ""]))
    assert diagnostic.reason == "yaml_syntax"
    assert (diagnostic.line, diagnostic.col) == (3, 27)
    assert diagnostic.hint == 'quote the value, e.g. description: "Use this when: asked"'


@pytest.mark.parametrize("line_break", LIBRARY_BREAKS, ids=["lf", "cr", "crlf"])
def test_a_forbidden_character_is_positioned_by_the_lines_the_library_counts(
    line_break: str,
) -> None:
    diagnostic = _only(line_break.join(["a: 1", "b: \x01x", ""]))
    assert diagnostic.reason == "yaml_syntax"
    assert (diagnostic.line, diagnostic.col) == (3, 4)


@pytest.mark.parametrize(
    "tag",
    [
        "!!python/object/apply:os.system ['true']",
        "!!python/name:os.system",
        "!!python/object:builtins.object {}",
        "!custom value",
        "!<tag:example.com,2026:x> v",
    ],
)
def test_a_python_or_custom_tag_is_refused(tag: str) -> None:
    diagnostic = _only(f"a: {tag}\n")
    assert diagnostic.reason == "custom_tag"
    assert (diagnostic.line, diagnostic.col) == (FIRST_LINE, 4)


def test_a_tag_that_names_code_runs_nothing(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    block = f"a: !!python/object/apply:os.mkdir ['{marker}']\n"
    assert _only(block).reason == "custom_tag"
    assert not marker.exists()


@pytest.mark.parametrize(
    "block",
    ["a: !!timestamp foo\n", "<<: 1\n", "a: !!seq 1\n", "{a: 1}: b\n"],
)
def test_a_construct_error_that_is_not_about_a_tag_is_a_syntax_error(block: str) -> None:
    assert _only(block).reason == "yaml_syntax"


def test_an_alias_is_refused_and_an_anchor_nothing_refers_to_is_not() -> None:
    """The spec's oracle 17: the library's parse step yields an alias event only for the first."""
    aliased = _only("a: &x 1\nb: *x\n")
    assert aliased.reason == "alias"
    assert (aliased.line, aliased.col) == (3, 4)
    mapping, reasons = _load("a: &x 1\n")
    assert reasons == "" and dict(mapping or {}) == {"a": 1}


def test_an_alias_that_points_nowhere_is_still_an_alias() -> None:
    assert _only("a: *undefined\n").reason == "alias"


def test_a_repeated_anchor_is_inert_and_makes_no_noise() -> None:
    """The library warns on stderr, quoting the source, when an anchor is defined twice. Aliases
    are refused, so a repeated anchor changes nothing and the warning must not get out."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        mapping, reasons = _load("a: &x 1\nb: &x 2\n")
    assert reasons == ""
    assert dict(mapping or {}) == {"a": 1, "b": 2}
    assert [str(w.message) for w in caught] == []


def test_a_library_recursion_error_becomes_a_diagnostic(monkeypatch: pytest.MonkeyPatch) -> None:
    spy_on_yaml(monkeypatch, load_error=RecursionError())
    diagnostic = _only("name: x\n")
    assert diagnostic.reason == "recursion"
    assert (diagnostic.line, diagnostic.col) == (FIRST_LINE, 1)


# --- the boolean reading ---------------------------------------------------------------------


@pytest.mark.parametrize("value", [True, 1, "yes", "Yes", "ON", "on", "TRUE", "true", "1"])
def test_the_values_claude_code_reads_as_true(value: object) -> None:
    assert as_boolean(value) is True


@pytest.mark.parametrize("value", [False, 0, "no", "No", "OFF", "off", "FALSE", "false", "0"])
def test_the_values_claude_code_reads_as_false(value: object) -> None:
    assert as_boolean(value) is False


@pytest.mark.parametrize("value", ["maybe", "", "y", 2, -1, 1.0, None, [], ("yes",), {"a": 1}])
def test_any_other_value_is_not_a_boolean(value: object) -> None:
    assert as_boolean(value) is None


# --- the property: no input makes the loader raise -------------------------------------------

_YAML_PUNCTUATION: Final = st.text(alphabet="[]{}:,&*!#-|>?'\"%@`\\ \n\ta1~.", max_size=120)


@settings(max_examples=100, deadline=None)
@given(block=st.one_of(st.text(max_size=200), _YAML_PUNCTUATION), first_line=st.integers(1, 50))
def test_no_block_makes_the_loader_raise_and_the_result_is_consistent(
    block: str, first_line: int
) -> None:
    loaded = load_frontmatter(block, first_line)
    if loaded.mapping is None:
        assert len(loaded.diagnostics) == 1
        assert loaded.diagnostics[0].rule_id == "SK-FM-003"
        assert loaded.diagnostics[0].line >= first_line
    else:
        assert loaded.diagnostics == ()
    assert all(pos.line >= first_line for pos in loaded.key_pos.values())
