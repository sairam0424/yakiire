"""strictyaml.load_mapping: a YAML mapping read from a file that nobody has vetted (D-S01-13, OD12).

The reader is the neutral leaf the `config.yaml` loader sits on. A refusal is a short reason code
plus a 1-based line and column, and a fixed message that carries no library text and no source
text (the library's own messages quote the source line). It never raises on content, builds no
object from a tag, expands no alias, and returns a mapping that is read-only all the way down.

ORACLE. The rows that carry the label "shared" are also given to the wave-A loader
(`core.skillfmt.frontmatter.load_frontmatter`) and the two must agree on reason, line and column.
That loader is the oracle only in the sense that it is the one already-reviewed implementation of
the same guards (D-S01-13); it is implementation-derived, not a specification, and the expected
numbers of every row below were reasoned from the text first. The new module must not import it
(OD12): a test below reads the module's own imports.

The first line of the text is line 1, so every position is a file position.
"""

import ast
import subprocess
import sys
import time
import tracemalloc
import warnings
from collections.abc import Mapping, MutableMapping
from dataclasses import FrozenInstanceError, dataclass
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, cast

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from ruamel.yaml import YAML
from ruamel.yaml.constructor import ConstructorError, DuplicateKeyError
from ruamel.yaml.error import MarkedYAMLError
from ruamel.yaml.reader import ReaderError

from tests.core.skillfmt.yaml_spy import spy_on_yaml
from tests.support.adversarial import alias_bomb, deep_flow_yaml
from tests.support.paths import SRC

if TYPE_CHECKING:
    from yakiire.core.strictyaml import MappingLoad, Problem

INDENT_LIMIT: Final = 64  # D-S01-13: a line indented by more than this is refused
FLOW_LIMIT: Final = 32  # D-S01-13: flow collections nested deeper than this are refused
REFUSAL_BUDGET_S: Final = 2.0  # the plan: each hostile row is refused within two seconds
MEMORY_BOUND_BYTES: Final = 4 << 20  # ... and while holding less than this much at once
TIMING_ATTEMPTS: Final = 3  # the fastest of a few runs: one stalled run on a busy host is no fail
MODULE_PATH: Final = SRC / "yakiire" / "core" / "strictyaml.py"
LEAK: Final = "leaky-sentinel"  # a marker that no message may repeat

MESSAGES: Final = {
    "indent_too_deep": "a line is indented by more than 64 spaces",
    "nesting_too_deep": "flow collections are nested more than 32 levels deep",
    "alias": "YAML aliases are not allowed",
    "merge_key": "YAML merge keys are not allowed",
    "custom_tag": "custom YAML tags are not allowed",
    "duplicate_key": "a key appears twice in one mapping",
    "not_mapping": "the file must be a mapping of keys to values",
    "non_text_key": "a top-level key must be text",
    "yaml_syntax": "YAML syntax error",
    "recursion": "the YAML is nested too deeply to be loaded",
    "yaml_version": "a %YAML directive may only name version 1.2",
    "explicit_tag": "a scalar may not carry an explicit YAML tag, except !!str",
}


def _load(text: str) -> "MappingLoad":
    from yakiire.core.strictyaml import load_mapping

    return load_mapping(text)


def _only(text: str) -> "Problem":
    loaded = _load(text)
    assert loaded.mapping is None
    assert loaded.problem is not None
    return loaded.problem


def _reason(text: str) -> str | None:
    """The reason the text is refused for, or None when it loads."""
    problem = _load(text).problem
    return None if problem is None else problem.reason


def _at(text: str) -> tuple[str, int, int]:
    problem = _only(text)
    return problem.reason, problem.line, problem.col


def _as_writable(view: Mapping[str, object]) -> MutableMapping[str, object]:
    """The same read-only view, typed as writable, to show that writing to it fails."""
    return cast("MutableMapping[str, object]", view)


@dataclass(frozen=True, slots=True)
class Row:
    """One text, the reason it is refused for and where; `shared` rows also go to the oracle."""

    ident: str
    text: str
    reason: str
    line: int
    col: int
    shared: bool = True


# The plan's table of step 7, one row each.
PLAN_ROWS: Final = (
    Row("billion-laughs-aliases", alias_bomb(), "alias", 2, 8),
    Row("anchor-and-merge-key", "base: &b\n  a: 1\nother:\n  <<: *b\n", "alias", 4, 7),
    Row("python-object-tag", "a: !!python/object:builtins.object {}\n", "custom_tag", 1, 4),
    Row("duplicate-key", "name: a\nname: b\n", "duplicate_key", 2, 1),
    Row("flow-nesting-40-deep", "k: " + "[" * 40 + "\n", "nesting_too_deep", 1, 36),
    Row("indent-70", "k:\n" + " " * 70 + "x: 1\n", "indent_too_deep", 2, 1),
    Row("root-list", "- a\n- b\n", "not_mapping", 1, 1),
    Row("root-scalar", "just a sentence\n", "not_mapping", 1, 1),
)
# More refusals of the same family, positions as the library numbers them.
MORE_ROWS: Final = (
    Row("flow-64-kib-payload", deep_flow_yaml(), "nesting_too_deep", 1, 36),
    Row("duplicate-key-nested", "metadata:\n  a: 1\n  a: 2\n", "duplicate_key", 3, 3),
    Row("duplicate-key-flow", "metadata: {a: 1, a: 2}\n", "duplicate_key", 1, 18),
    Row("alias-that-points-nowhere", "a: *undefined\n", "alias", 1, 4),
    Row("alias-in-a-list-root", "- &a x\n- *a\n", "alias", 2, 3),
    Row("merge-key-under-a-list-root", "- <<: {b: 1}\n", "not_mapping", 1, 1),
    Row("custom-tag-plain", "a: !custom value\n", "custom_tag", 1, 4),
    Row("custom-tag-verbatim", "a: !<tag:example.com,2026:x> v\n", "custom_tag", 1, 4),
    Row("python-apply-tag", "a: !!python/object/apply:os.system ['true']\n", "custom_tag", 1, 4),
    Row("merge-marker-as-a-value", "a: <<\n", "custom_tag", 1, 4),
    Row("unquoted-colon", "k: a: b\n", "yaml_syntax", 1, 5),
    Row("unclosed-flow", "a: [1, 2\n", "yaml_syntax", 2, 1),
    Row("tab-indentation", "a:\n\tb: 1\n", "yaml_syntax", 2, 1),
    Row("second-document", "a: 1\n--- b\n", "yaml_syntax", 2, 1),
    Row("control-character", "a: 1\nb: \x01x\n", "yaml_syntax", 2, 4),
    Row("lone-surrogate", "a: \ud800\n", "yaml_syntax", 1, 4),
    Row("delete-character", "ok: 1\nbad: \x7f\n", "yaml_syntax", 2, 6),
    Row("impossible-date", "a: 2024-02-30\n", "yaml_syntax", 1, 1),
    Row("bad-bool-tag", "a: !!bool maybe\n", "yaml_syntax", 1, 1),
    Row("root-list-of-mappings", "- a: 1\n- b: 2\n", "not_mapping", 1, 1),
    Row("root-number", "42\n", "not_mapping", 1, 1),
    Row("root-scalar-the-loader-would-reject", "!!int abc\n", "not_mapping", 1, 1),
    Row("root-set-that-looks-like-a-mapping", "!!set {a, b}\n", "not_mapping", 1, 1),
    Row("root-after-a-comment", "# note\n\n- a\n", "not_mapping", 3, 1),
)


# What this reader refuses and the wave-A loader accepts, by design.
def _own(ident: str, text: str, reason: str, line: int, col: int) -> Row:
    return Row(ident, text, reason, line, col, shared=False)


OWN_ROWS: Final = (
    _own("merge-key", "a: 1\n<<: {b: 2}\n", "merge_key", 2, 1),
    _own("merge-key-nested", "a:\n  <<: {b: 2}\n", "merge_key", 2, 3),
    _own("merge-key-in-a-list", "a:\n  - <<: {b: 2}\n", "merge_key", 2, 5),
    _own("merge-key-by-tag", "!!merge x: {a: 1}\n", "merge_key", 1, 1),
    _own("true-as-a-key", "true: x\n", "non_text_key", 1, 1),
    _own("null-as-a-key", "null: x\n", "non_text_key", 1, 1),
    _own("tilde-as-a-key", "~: x\n", "non_text_key", 1, 1),
    _own("number-as-a-key", "a: 1\n1: x\n", "non_text_key", 2, 1),
    _own("float-as-a-key", "1.5: x\n", "non_text_key", 1, 1),
    _own("hex-as-a-key", "0x10: x\n", "non_text_key", 1, 1),
    _own("tagged-number-as-a-key", "!!int 5: x\n", "non_text_key", 1, 1),
    _own("list-as-a-key", "? [a, b]\n: x\n", "non_text_key", 1, 3),
    _own("third-key-is-the-bad-one", "a: 1\nb: 2\nnull: 3\n", "non_text_key", 3, 1),
    _own("nested-keys-uncounted", "a:\n  b: 1\n  c: 2\n1: x\n", "non_text_key", 4, 1),
    _own("flow-keys-uncounted", "a: [1, {x: 2}, [3]]\nb: {c: d}\n2: z\n", "non_text_key", 3, 1),
    # The two loopholes by which the library reads `yes` and `on` as booleans (fix round of step 9):
    # a `%YAML 1.1` directive, and an explicit tag, whose constructor knows the 1.1 words.
    _own(
        "yaml-1-1-directive",
        "%YAML 1.1\n---\nscanner:\n  approve_without_tty: yes\n",
        "yaml_version",
        1,
        1,
    ),
    _own(
        "yaml-1-1-directive-after-comments",
        "# note\n\n%YAML 1.1\n# more\n---\non: 1\n",
        "yaml_version",
        3,
        1,
    ),
    _own("yaml-1-1-directive-crlf", "%YAML 1.1\r\n---\r\na: 1\r\n", "yaml_version", 1, 1),
    _own("yaml-1-1-directive-lone-cr", "# c\r%YAML 1.1\r---\ra: 1\r", "yaml_version", 2, 1),
    _own(
        "yaml-1-1-directive-with-a-comment", "%YAML 1.1 # old\n---\na: yes\n", "yaml_version", 1, 1
    ),
    _own(
        "bool-tag-on-a-word",
        "scanner:\n  approve_without_tty: !!bool yes\n",
        "explicit_tag",
        2,
        24,
    ),
    _own("bool-tag-on-a-quoted-true", "a: !!bool 'true'\n", "explicit_tag", 1, 4),
    _own("bool-tag-verbatim", "a: !<tag:yaml.org,2002:bool> true\n", "explicit_tag", 1, 4),
    _own("bool-tag-on-the-canonical-word", "a: !!bool true\n", "explicit_tag", 1, 4),
    _own(
        "bool-tag-by-a-tag-directive",
        "%TAG !e! tag:yaml.org,2002:\n---\na: !e!bool yes\n",
        "explicit_tag",
        3,
        4,
    ),
    _own("int-tag-on-a-quoted-number", "a:\n  b: !!int '12'\n", "explicit_tag", 2, 6),
    _own("float-tag", "a: !!float 1\n", "explicit_tag", 1, 4),
    _own("null-tag", "a: !!null x\n", "explicit_tag", 1, 4),
    _own("non-specific-tag", "a: ! y\n", "explicit_tag", 1, 4),
    _own("tag-on-a-nested-key", "a:\n  !!bool yes: 1\n", "explicit_tag", 2, 3),
    _own("tag-in-a-flow-sequence", "a: [1, !!bool yes]\n", "explicit_tag", 1, 8),
    _own("tag-after-an-anchor", "a: &x !!bool yes\n", "explicit_tag", 1, 4),
    _own("first-tag-is-the-one-reported", "a: !!int 1\nb: !!bool yes\n", "explicit_tag", 1, 4),
)
ALL_ROWS: Final = (*PLAN_ROWS, *MORE_ROWS, *OWN_ROWS)
SHARED_ROWS: Final = tuple(row for row in ALL_ROWS if row.shared)


def _params(rows: tuple[Row, ...]) -> list[object]:
    return [pytest.param(row, id=row.ident) for row in rows]


# --- the table: reason, position and message ---------------------------------------------------


@pytest.mark.parametrize("row", _params(ALL_ROWS))
def test_a_hostile_text_is_refused_with_its_reason_and_position(row: Row) -> None:
    assert _at(row.text) == (row.reason, row.line, row.col)


@pytest.mark.parametrize("row", _params(ALL_ROWS))
def test_the_message_is_the_fixed_one_of_the_reason(row: Row) -> None:
    assert _only(row.text).message == MESSAGES[row.reason]


@pytest.mark.parametrize("row", _params(SHARED_ROWS))
def test_the_wave_a_loader_refuses_the_shared_rows_the_same_way(row: Row) -> None:
    """The oracle (implementation-derived, see the module docstring): same reason, line, column."""
    from yakiire.core.skillfmt.frontmatter import load_frontmatter

    (diagnostic,) = load_frontmatter(row.text, 1).diagnostics
    assert (diagnostic.reason, diagnostic.line, diagnostic.col) == (row.reason, row.line, row.col)


def test_every_reason_of_the_message_table_has_a_row() -> None:
    assert {row.reason for row in ALL_ROWS} | {"recursion"} == set(MESSAGES)


@pytest.mark.parametrize("row", _params((*PLAN_ROWS, MORE_ROWS[0])))
def test_each_hostile_row_is_refused_within_two_seconds_and_a_bounded_memory(row: Row) -> None:
    _load("warm: up\n")  # the library is imported before the clock starts
    fastest = REFUSAL_BUDGET_S * 100
    for _ in range(TIMING_ATTEMPTS):
        started = time.perf_counter()
        _load(row.text)
        fastest = min(fastest, time.perf_counter() - started)
    tracemalloc.start()
    try:
        loaded = _load(row.text)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert loaded.problem is not None
    assert fastest < REFUSAL_BUDGET_S
    assert peak < MEMORY_BOUND_BYTES


# --- a message never carries the library's text or the source's ------------------------------


@pytest.mark.parametrize(
    "template",
    [
        "KEY: KEY: x\n",
        "a: !KEY!x y\n",
        "KEY: 1\nKEY: 2\n",
        "a: !!python/name:KEY\n",
        "KEY: [1, 2\n",
        "- KEY\n",
        "a: &KEY 1\nb: *KEY\n",
        "a: 1\nb: \x01KEY\n",
        "a: &KEY {b: 1}\n<<: *KEY\n",
        "KEY: 1\nKEY\n",
        "KEY: !!int KEY\n",
        "? [KEY, KEY]\n: x\n",
    ],
)
def test_the_source_text_never_reaches_the_message(template: str) -> None:
    problem = _only(template.replace("KEY", LEAK))
    assert LEAK not in problem.message
    assert problem.message in MESSAGES.values()


def test_the_library_phrase_never_reaches_the_message() -> None:
    """For an unquoted colon the library says `mapping values are not allowed here`."""
    assert "not allowed here" not in _only("k: a: b\n").message
    assert "special characters" not in _only("a: \x01\n").message
    assert "expected a single document" not in _only("a: 1\n--- b\n").message


# --- values ---------------------------------------------------------------------------------


def test_yes_and_on_stay_strings_because_the_loader_is_yaml_1_2() -> None:
    loaded = _load("a: yes\nb: on\nc: no\nd: off\ne: true\nf: false\ng: 'false'\nh: \"no\"\n")
    assert dict(loaded.mapping or {}) == {
        "a": "yes",
        "b": "on",
        "c": "no",
        "d": "off",
        "e": True,
        "f": False,
        "g": "false",
        "h": "no",
    }


def test_a_key_spelled_yes_or_on_is_text() -> None:
    loaded = _load("yes: 1\non: 2\nno: 3\noff: 4\n")
    assert loaded.problem is None
    assert dict(loaded.mapping or {}) == {"yes": 1, "on": 2, "no": 3, "off": 4}


def test_a_quoted_number_is_a_text_key_and_a_quoted_merge_marker_is_too() -> None:
    loaded = _load("'1': a\n\"<<\": b\n")
    assert loaded.problem is None
    assert dict(loaded.mapping or {}) == {"1": "a", "<<": "b"}


def test_numbers_null_and_text_keep_their_types() -> None:
    loaded = _load("n: 5\nf: 1.5\nz: null\ns: '5'\nt: ~\n")
    assert dict(loaded.mapping or {}) == {"n": 5, "f": 1.5, "z": None, "s": "5", "t": None}


def test_the_standard_tags_still_load() -> None:
    loaded = _load("a: !!str 12\nb: !!set {x, y}\n")
    assert loaded.problem is None
    assert dict(loaded.mapping or {}) == {"a": "12", "b": frozenset({"x", "y"})}
    assert isinstance((loaded.mapping or {})["b"], frozenset)


def test_an_anchor_that_nothing_refers_to_is_inert() -> None:
    loaded = _load("a: &x 1\nb: 2\n")
    assert loaded.problem is None
    assert dict(loaded.mapping or {}) == {"a": 1, "b": 2}


def test_a_repeated_anchor_is_inert_and_makes_no_noise() -> None:
    """The library warns on stderr, quoting the source, when an anchor is defined twice. Aliases
    are refused, so a repeated anchor changes nothing and the warning must not get out."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        loaded = _load("a: &x 1\nb: &x 2\n")
    assert loaded.problem is None
    assert dict(loaded.mapping or {}) == {"a": 1, "b": 2}
    assert [str(w.message) for w in caught] == []


def test_a_warning_from_the_parse_step_makes_no_noise_either(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The library quotes the source in the warnings it prints: none gets out, from either step."""

    class NoisyYaml(YAML):
        def parse(self, *args: Any, **kwargs: Any) -> Any:
            warnings.warn(LEAK, UserWarning, stacklevel=2)
            return super().parse(*args, **kwargs)

    monkeypatch.setattr("ruamel.yaml.YAML", NoisyYaml)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        loaded = _load("a: 1\n")
    assert loaded.problem is None
    assert [str(w.message) for w in caught] == []


@pytest.mark.parametrize("text", ["", "\n", "\n\n   \n", "# only a comment\n", "# a\n\n# b\n"])
def test_an_empty_or_comment_only_text_is_an_empty_mapping(text: str) -> None:
    loaded = _load(text)
    assert loaded.problem is None
    assert isinstance(loaded.mapping, MappingProxyType)
    assert len(loaded.mapping) == 0


def test_an_explicit_empty_document_is_not_a_mapping() -> None:
    assert _reason("---\n") == "not_mapping"


def test_the_loaded_mapping_is_frozen_all_the_way_down() -> None:
    loaded = _load("name: x\nmetadata:\n  tags: [a, b]\n  owner: me\nrows:\n  - {k: v}\n")
    mapping = loaded.mapping
    assert isinstance(mapping, MappingProxyType)
    metadata = mapping["metadata"]
    assert isinstance(metadata, MappingProxyType)
    assert metadata["tags"] == ("a", "b")
    rows = mapping["rows"]
    assert isinstance(rows, tuple)
    assert isinstance(rows[0], MappingProxyType)
    with pytest.raises(TypeError):
        _as_writable(mapping)["name"] = "y"
    with pytest.raises(TypeError):
        _as_writable(metadata)["owner"] = "you"
    with pytest.raises(TypeError):
        _as_writable(rows[0])["k"] = "w"


def test_a_mapping_inside_a_pair_is_frozen_too() -> None:
    """`!!pairs` is a list of tuples, so a tuple has to be frozen through as well."""
    mapping = _load("p: !!pairs [a: {b: 1}, c: [1, 2]]\n").mapping
    assert mapping is not None
    pairs = mapping["p"]
    assert isinstance(pairs, tuple)
    first, second = pairs
    assert isinstance(first[1], MappingProxyType)
    assert second == ("c", (1, 2))


def test_a_result_is_a_frozen_value() -> None:
    loaded = _load("name: x\n")
    for name in ("mapping", "problem"):
        with pytest.raises(FrozenInstanceError):
            setattr(loaded, name, None)
    problem = _only("- a\n")
    for name in ("reason", "message", "line", "col"):
        with pytest.raises(FrozenInstanceError):
            setattr(problem, name, None)


def test_the_results_are_slotted_and_can_be_a_dict_key() -> None:
    """No `__dict__` on either type. A load compares by identity (the mapping inside it is not
    hashable, so a field-wise hash would raise), which keeps it usable as a key or a set member."""
    loaded = _load("name: x\n")
    problem = _only("- a\n")
    assert not hasattr(loaded, "__dict__")
    assert not hasattr(problem, "__dict__")
    assert len({loaded: 1, problem: 2}) == 2


def test_a_result_built_from_a_dict_does_not_follow_later_changes_to_it() -> None:
    from yakiire.core.strictyaml import MappingLoad

    source: dict[str, object] = {"a": [1, {"b": 2}]}
    loaded = MappingLoad(source, None)
    source["a"] = "changed"
    source["extra"] = 1
    assert loaded.mapping is not None
    assert dict(loaded.mapping) == {"a": (1, {"b": 2})}
    assert isinstance(loaded.mapping, MappingProxyType)


# --- the two guards: D-S01-13 ----------------------------------------------------------------


def _flow(depth: int, opener: str = "[") -> str:
    return "k: " + opener * depth + "\n"


def test_the_limits_are_the_named_constants_of_the_decision() -> None:
    from yakiire.core import strictyaml

    assert strictyaml.MAX_INDENT == INDENT_LIMIT
    assert strictyaml.MAX_FLOW_DEPTH == FLOW_LIMIT


@pytest.mark.parametrize("opener", ["[", "{"])
def test_the_flow_depth_limit_is_inclusive(opener: str) -> None:
    assert _reason(_flow(FLOW_LIMIT, opener)) != "nesting_too_deep"
    assert _reason(_flow(FLOW_LIMIT + 1, opener)) == "nesting_too_deep"


def test_square_and_curly_brackets_add_up_in_one_depth() -> None:
    assert _reason("k: " + "[{" * (FLOW_LIMIT // 2) + "\n") != "nesting_too_deep"
    assert _reason("k: " + "[{" * (FLOW_LIMIT // 2) + "[\n") == "nesting_too_deep"


def test_a_closing_bracket_lowers_the_depth() -> None:
    assert _reason("k: [[[[]]]]\n" * 200) != "nesting_too_deep"
    assert _reason("k: " + ("[" * 20 + "]" * 20) * 50 + "\n") != "nesting_too_deep"
    assert _reason("k: " + ("{" * 20 + "}" * 20) * 50 + "\n") != "nesting_too_deep"


@pytest.mark.parametrize(("opener", "closer"), [("[", "]"), ("{", "}")])
def test_a_closing_bracket_lowers_the_depth_by_exactly_one(opener: str, closer: str) -> None:
    """20 open, one closed: 19. Then 13 more make 32, which is the limit, and 14 make 33."""
    first = "k: " + opener * 20 + closer
    assert _reason(first + opener * (FLOW_LIMIT - 19) + "\n") != "nesting_too_deep"
    assert _reason(first + opener * (FLOW_LIMIT - 18) + "\n") == "nesting_too_deep"


def test_the_depth_is_never_counted_below_zero() -> None:
    """A run of closers must not buy credit: 100 of them then 33 openers is depth 33, not -67."""
    assert _reason("k: " + "]" * 100 + "[" * (FLOW_LIMIT + 1) + "\n") == "nesting_too_deep"
    assert _reason("k: " + "]" * 100 + "[" * FLOW_LIMIT + "\n") != "nesting_too_deep"
    assert _reason("k: " + "}" * 100 + "{" * (FLOW_LIMIT + 1) + "\n") == "nesting_too_deep"


def test_closing_brackets_on_a_line_of_their_own_lower_the_depth() -> None:
    """A line that holds only closers must still count: they are what ends the 20 open above."""
    text = "a: " + "[" * 20 + "\n" + "]" * 20 + "\nb: " + "[" * 20 + "\n"
    assert _reason(text) != "nesting_too_deep"


def test_the_depth_carries_over_from_one_line_to_the_next() -> None:
    assert _at("a: " + "[" * 20 + "\nb: " + "[" * 13 + "\n") == ("nesting_too_deep", 2, 3 + 13)


def test_brackets_inside_quotes_count_too_because_the_scan_is_literal() -> None:
    assert _reason('description: "' + "[" * (FLOW_LIMIT + 1) + '"\n') == "nesting_too_deep"


@pytest.mark.parametrize("other", ["(", ")", "<", ">", "~", "-", "x"])
def test_only_square_and_curly_brackets_count_towards_the_depth(other: str) -> None:
    """Any other character, one that looks like a bracket or not, neither opens nor closes."""
    run = other * (FLOW_LIMIT * 3)
    assert _reason("k: " + run + "\n") != "nesting_too_deep"
    assert _reason("k: " + "[" * 20 + run + "[" * 20 + "\n") == "nesting_too_deep"


def test_the_position_is_the_bracket_that_crossed_the_limit() -> None:
    assert _at("name: x\nk: " + "[" * 40 + "\n") == ("nesting_too_deep", 2, 3 + FLOW_LIMIT + 1)


def test_the_indent_limit_is_inclusive() -> None:
    assert _load("k:\n" + " " * INDENT_LIMIT + "x: 1\n").problem is None
    assert _at("k:\n" + " " * (INDENT_LIMIT + 1) + "x: 1\n") == ("indent_too_deep", 2, 1)


def test_a_line_of_spaces_alone_counts_because_the_scan_is_literal() -> None:
    assert _reason(" " * (INDENT_LIMIT + 1) + "\n") == "indent_too_deep"


def test_tabs_are_not_counted_as_indentation() -> None:
    assert _reason("\t" * 100 + "x: 1\n") != "indent_too_deep"


@pytest.mark.parametrize("lead", ["~", "-", "x", ">", "#"])
def test_only_spaces_count_as_indentation(lead: str) -> None:
    """A long run of any other character at the start of a line is a word or a comment."""
    assert _reason(lead * (INDENT_LIMIT * 2) + "k: 1\n") != "indent_too_deep"


def test_the_first_violation_in_the_document_is_the_one_reported() -> None:
    both_on_one_line = " " * (INDENT_LIMIT + 1) + "[" * (FLOW_LIMIT + 1) + "\n"
    assert _reason(both_on_one_line) == "indent_too_deep"
    depth_first = _flow(FLOW_LIMIT + 1) + " " * (INDENT_LIMIT + 1) + "x\n"
    assert _reason(depth_first) == "nesting_too_deep"
    indent_first = " " * (INDENT_LIMIT + 1) + "x\n" + _flow(FLOW_LIMIT + 1)
    assert _reason(indent_first) == "indent_too_deep"


def _deepest_legal_text() -> str:
    """64 block mappings, each indented one more space than its parent, ending in a flow sequence
    nested 32 deep: every limit reached and none crossed."""
    levels = [" " * depth + f"k{depth}:\n" for depth in range(INDENT_LIMIT)]
    return "".join(levels) + " " * INDENT_LIMIT + "x: " + "[" * FLOW_LIMIT + "]" * FLOW_LIMIT + "\n"


def test_a_text_at_every_limit_loads_without_a_recursion_error() -> None:
    loaded = _load(_deepest_legal_text())
    assert loaded.problem is None
    assert loaded.mapping is not None and "k0" in loaded.mapping


def test_a_flow_mapping_at_the_depth_limit_loads() -> None:
    text = "k: " + "{a: " * FLOW_LIMIT + "1" + "}" * FLOW_LIMIT + "\n"
    assert _load(text).problem is None


# --- every line break the library honours ----------------------------------------------------
#
# The library ends a line at LF, CRLF and a lone CR (its marks and columns count those). Its
# scanner also reads NEL, LS and PS as line breaks, though they do not restart the column. A guard
# that split on LF alone let a deeply indented text through whenever one of the others separated
# its lines.

LIBRARY_BREAKS: Final = ["\n", "\r", "\r\n"]
SCANNER_ONLY_BREAKS: Final = ["\x85", "\u2028", "\u2029"]
EVERY_BREAK: Final = LIBRARY_BREAKS + SCANNER_ONLY_BREAKS
BREAK_IDS: Final = ["lf", "cr", "crlf", "nel", "ls", "ps"]
NESTING_PAYLOAD_LINES: Final = 352  # indent up to 351 behind a lone CR
BLOCK_LIMIT_BYTES: Final = 65_536


def _stepped_text(levels: int, line_break: str) -> str:
    """`levels` nested block mappings, each indented one space more than its parent, then a last
    line indented by `levels` spaces (the indent the guard measures)."""
    lines = [" " * depth + f"k{depth}:" for depth in range(levels)]
    return line_break.join([*lines, " " * levels + "x: 1"]) + line_break


@pytest.mark.parametrize("line_break", EVERY_BREAK, ids=BREAK_IDS)
def test_the_indent_limit_is_inclusive_whichever_break_ends_the_lines(line_break: str) -> None:
    assert _reason(_stepped_text(INDENT_LIMIT, line_break)) != "indent_too_deep"
    assert _reason(_stepped_text(INDENT_LIMIT + 1, line_break)) == "indent_too_deep"


@pytest.mark.parametrize(
    ("line_break", "lines_before_the_deep_one"),
    [("\n", 65), ("\r", 65), ("\r\n", 65), ("\x85", 0), ("\u2028", 0), ("\u2029", 0)],
    ids=BREAK_IDS,
)
def test_the_indent_problem_numbers_lines_the_way_the_library_does(
    line_break: str, lines_before_the_deep_one: int
) -> None:
    """LF, CRLF and a lone CR start a new line; NEL, LS and PS do not (the library's marks stay
    on the line they are in), so the position agrees with every other one in the same text."""
    text = _stepped_text(INDENT_LIMIT + 1, line_break)
    assert _at(text) == ("indent_too_deep", 1 + lines_before_the_deep_one, 1)


@pytest.mark.parametrize("line_break", ["\r", "\x85", "\u2028"], ids=["cr", "nel", "ls"])
def test_a_deep_indent_behind_any_break_is_refused_without_calling_the_yaml_class(
    monkeypatch: pytest.MonkeyPatch, line_break: str
) -> None:
    text = _stepped_text(NESTING_PAYLOAD_LINES, line_break)
    assert len(text.encode("utf-8")) <= BLOCK_LIMIT_BYTES
    calls = spy_on_yaml(monkeypatch)
    assert _reason(text) == "indent_too_deep"
    assert dict(calls) == {}


@pytest.mark.parametrize("line_break", ["\r", "\r\n"], ids=["cr", "crlf"])
def test_the_nesting_position_numbers_lines_the_way_the_library_does(line_break: str) -> None:
    text = f"a: {'[' * 20}{line_break}b: {'[' * 13}{line_break}"
    assert _at(text) == ("nesting_too_deep", 2, 3 + 13)


@pytest.mark.parametrize("line_break", LIBRARY_BREAKS, ids=["lf", "cr", "crlf"])
def test_a_forbidden_character_is_positioned_by_the_lines_the_library_counts(
    line_break: str,
) -> None:
    assert _at(line_break.join(["a: 1", "b: \x01x", ""])) == ("yaml_syntax", 2, 4)


@pytest.mark.parametrize("line_break", LIBRARY_BREAKS, ids=["lf", "cr", "crlf"])
def test_a_duplicate_key_is_positioned_by_the_lines_the_library_counts(line_break: str) -> None:
    assert _at(line_break.join(["x: 0", "name: a", "name: b", ""])) == ("duplicate_key", 3, 1)


# --- what the YAML library is never asked ----------------------------------------------------


def test_a_64_kib_nesting_payload_is_refused_without_calling_the_yaml_class(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text = deep_flow_yaml()
    assert len(text.encode("utf-8")) == BLOCK_LIMIT_BYTES
    calls = spy_on_yaml(monkeypatch)
    assert _reason(text) == "nesting_too_deep"
    assert dict(calls) == {}


def test_a_deep_indent_is_refused_without_calling_the_yaml_class(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = spy_on_yaml(monkeypatch)
    assert _reason("k:\n" + " " * (INDENT_LIMIT + 1) + "x: 1\n") == "indent_too_deep"
    assert dict(calls) == {}


def test_the_spy_does_see_a_text_that_passes_the_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    """The control for the tests above: the same spy counts a parse pass and one load."""
    calls = spy_on_yaml(monkeypatch)
    assert dict(_load("name: x\n").mapping or {}) == {"name": "x"}
    assert calls["constructed"] >= 1
    assert (calls["parsed"], calls["loaded"]) == (1, 1)


def test_the_alias_bomb_is_refused_from_its_events_before_any_expansion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = spy_on_yaml(monkeypatch)
    assert _reason(alias_bomb()) == "alias"
    assert (calls["parsed"], calls["loaded"]) == (1, 0)


def test_a_merge_key_is_refused_before_anything_is_loaded(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = spy_on_yaml(monkeypatch)
    assert _reason("a: 1\n<<: {b: 2}\n") == "merge_key"
    assert (calls["parsed"], calls["loaded"]) == (1, 0)


def test_a_root_that_is_not_a_mapping_is_decided_before_anything_is_loaded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The root is known from the parse step, so a list full of values the loader would reject is
    still reported as a list, and the loader is not run on it."""
    calls = spy_on_yaml(monkeypatch)
    assert _reason("- !!bool maybe\n- 2024-02-30\n") == "not_mapping"
    assert calls["loaded"] == 0


def test_an_empty_text_is_decided_before_anything_is_loaded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = spy_on_yaml(monkeypatch)
    assert _load("# nothing here\n").problem is None
    assert calls["loaded"] == 0


def test_a_tag_that_names_code_runs_nothing(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    assert _reason(f"a: !!python/object/apply:os.mkdir ['{marker}']\n") == "custom_tag"
    assert not marker.exists()


# --- the library failing in ways of its own ---------------------------------------------------


@pytest.mark.parametrize(
    "error",
    [ValueError(LEAK), KeyError(LEAK), TypeError(LEAK), OverflowError(LEAK)],
    ids=lambda error: type(error).__name__,
)
def test_an_error_the_library_raises_is_a_problem_not_an_exception(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    spy_on_yaml(monkeypatch, load_error=error)
    problem = _only("name: x\n")
    assert (problem.reason, problem.line, problem.col) == ("yaml_syntax", 1, 1)
    assert LEAK not in problem.message


def test_a_library_recursion_error_is_a_problem(monkeypatch: pytest.MonkeyPatch) -> None:
    spy_on_yaml(monkeypatch, load_error=RecursionError())
    problem = _only("name: x\n")
    assert (problem.reason, problem.line, problem.col) == ("recursion", 1, 1)
    assert problem.message == MESSAGES["recursion"]


CHAIN_LEVELS: Final = 2_000  # far past the stack the library has for nested collections


def test_a_chain_of_keys_joined_by_nel_with_no_space_ends_as_the_recursion_problem() -> None:
    """The limit the module documents: the text scan sees neither a space nor a bracket, the
    library runs out of stack, and the answer is still a problem and not an exception."""
    text = "\x85".join(f"k{level}:" for level in range(CHAIN_LEVELS)) + "\n"
    assert _at(text) == ("recursion", 1, 1)


def test_a_one_line_chain_of_nested_block_sequences_is_a_problem_not_an_exception() -> None:
    """The text scan does not see this one either. The library fails on it with an error of its
    own (a TypeError in the version locked here), so the reason may be the generic one."""
    problem = _only("k:\n" + "- " * CHAIN_LEVELS + "x\n")
    assert problem.reason in {"recursion", "yaml_syntax"}
    assert (problem.line, problem.col) == (1, 1)
    assert problem.message == MESSAGES[problem.reason]


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        pytest.param(MarkedYAMLError(problem="x"), "yaml_syntax", id="syntax-without-a-mark"),
        pytest.param(
            DuplicateKeyError(problem="x"), "duplicate_key", id="duplicate-without-a-mark"
        ),
        pytest.param(
            ConstructorError(problem="could not determine a constructor for the tag 'x'"),
            "custom_tag",
            id="unknown-tag-without-a-mark",
        ),
        pytest.param(ConstructorError(problem="found unhashable key"), "yaml_syntax", id="other"),
        pytest.param(ConstructorError(), "yaml_syntax", id="construct-error-with-no-problem"),
    ],
)
def test_an_error_without_a_position_is_reported_at_the_start_of_the_text(
    monkeypatch: pytest.MonkeyPatch, error: Exception, reason: str
) -> None:
    spy_on_yaml(monkeypatch, load_error=error)
    assert _at("name: x\n") == (reason, 1, 1)


@pytest.mark.parametrize("position", [None, -1, "7"], ids=["none", "negative", "not-a-number"])
def test_a_reader_error_with_no_usable_offset_is_reported_at_the_start_of_the_text(
    monkeypatch: pytest.MonkeyPatch, position: object
) -> None:
    spy_on_yaml(monkeypatch, load_error=ReaderError("<test>", position, 1, "unicode", "r"))
    assert _at("a: 1\nb: 2\nc: 3\n") == ("yaml_syntax", 1, 1)


def test_a_reader_error_is_placed_by_its_offset_into_the_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Offset 11 of `a: 1\\nb: 2\\nc: 3\\n` is the `:` of the third line, which is column 2."""
    spy_on_yaml(monkeypatch, load_error=ReaderError("<test>", 11, 1, "unicode", "r"))
    assert _at("a: 1\nb: 2\nc: 3\n") == ("yaml_syntax", 3, 2)


# --- which keys are checked, and where ------------------------------------------------------


def test_a_merge_key_is_refused_before_a_load_error_that_comes_later() -> None:
    assert _reason("<<: {b: 1}\nname: a\nname: b\n") == "merge_key"


def test_the_first_merge_key_is_the_one_reported() -> None:
    assert _at("a:\n  <<: {x: 1}\n<<: {y: 2}\n") == ("merge_key", 2, 3)


def test_an_alias_wins_over_a_merge_key_that_came_first() -> None:
    assert _at("<<: {b: 1}\nc: &x 1\nd: *x\n") == ("alias", 3, 4)


def test_a_non_text_key_is_found_after_a_valid_one_and_not_before_a_load_error() -> None:
    assert _reason("a: 1\nb: 2\n1: 3\n1: 4\n") == "duplicate_key"


# --- the two ways back to the 1.1 words: a %YAML directive and an explicit tag ---------------
#
# The loader reads YAML 1.2, where `yes` and `on` are text (BUILD-SPEC 3.1, OD-X2, D-S01-2). The
# library still reads them as booleans under a `%YAML 1.1` directive, and its constructor of the
# `!!bool` tag knows them, quoted or not. Both are refused, so that no switch of the settings can be
# turned on by a word the specification says is text. The `!!str` tag cannot produce anything but
# text and stays; a tag on a collection stays too (it cannot produce a boolean and the standard
# tags of a collection are read by the tests above).

BOOL_WORDS: Final = ("yes", "Yes", "YES", "y", "Y", "on", "On", "ON", "no", "No", "n", "off", "OFF")


@pytest.mark.parametrize("word", BOOL_WORDS)
def test_no_word_is_read_as_a_boolean_under_a_yaml_1_1_directive_because_the_text_is_refused(
    word: str,
) -> None:
    assert _at(f"%YAML 1.1\n---\nswitch: {word}\n") == ("yaml_version", 1, 1)


def test_a_yaml_1_2_directive_is_read_and_the_words_stay_text() -> None:
    loaded = _load("%YAML 1.2\n---\na: yes\nb: on\nc: true\n")
    assert loaded.problem is None
    assert dict(loaded.mapping or {}) == {"a": "yes", "b": "on", "c": True}


def test_a_yaml_1_2_directive_with_a_comment_and_a_crlf_is_read() -> None:
    loaded = _load("%YAML 1.2 # new\r\n---\r\na: yes\r\n")
    assert loaded.problem is None
    assert dict(loaded.mapping or {}) == {"a": "yes"}


@pytest.mark.parametrize("version", ["1.0", "1.1", "1.3", "1.10", "2.0"])
def test_a_directive_for_any_other_version_is_refused_on_the_line_of_the_directive(
    version: str,
) -> None:
    """Every version but 1.2 gives the same reason and the same place, though the library alone
    would call 1.0, 1.3, 1.10 and 2.0 syntax errors and place them on the first line."""
    assert _at(f"# c\n%YAML {version}\n---\na: 1\n") == ("yaml_version", 2, 1)


@pytest.mark.parametrize("directive", ["%YAML foo", "%YAML 1.1 extra", "%YAML"])
def test_a_directive_that_is_not_a_version_is_left_to_the_parse_step_as_a_syntax_error(
    directive: str,
) -> None:
    problem = _only(f"{directive}\n---\na: 1\n")
    assert (problem.reason, problem.message) == ("yaml_syntax", MESSAGES["yaml_syntax"])


def test_a_foreign_version_is_decided_before_anything_is_parsed_or_loaded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = spy_on_yaml(monkeypatch)
    assert _reason("%YAML 1.1\n---\na: yes\n") == "yaml_version"
    assert (calls["parsed"], calls["loaded"]) == (0, 0)


def test_a_text_without_the_word_of_a_directive_is_not_scanned_a_second_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The parse step and the load build one `YAML` each; a scan for a directive is only made
    for a text that has the word `%YAML` in it."""
    calls = spy_on_yaml(monkeypatch)
    assert _reason("a: 1\n") is None
    assert calls["constructed"] == 2
    assert _reason("a: '%YAML 1.1'\n") is None
    assert calls["constructed"] == 5


def test_a_warning_from_the_directive_scan_makes_no_noise_either(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The library quotes the source in the warnings it prints: none gets out of the scan either."""

    class NoisyScan(YAML):
        def scan(self, *args: Any, **kwargs: Any) -> Any:
            warnings.warn(LEAK, UserWarning, stacklevel=2)
            return super().scan(*args, **kwargs)

    monkeypatch.setattr("ruamel.yaml.YAML", NoisyScan)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        loaded = _load("%YAML 1.2\n---\na: 1\n")
    assert loaded.problem is None
    assert [str(w.message) for w in caught] == []


def test_the_scan_the_parse_and_the_load_all_use_the_pure_safe_loader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A compiled extension would be a second reader of the same text, with positions and
    constructors of its own; the three steps must agree on which reader that is."""
    built: list[dict[str, object]] = []

    class Recording(YAML):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            assert args == ()
            built.append(dict(kwargs))
            super().__init__(*args, **kwargs)

    monkeypatch.setattr("ruamel.yaml.YAML", Recording)
    assert _reason("%YAML 1.2\n---\na: 1\n") is None
    assert built == [{"typ": "safe", "pure": True}] * 3


@pytest.mark.parametrize("text", ["a: '%YAML 1.1'\n", "a: |\n  %YAML 1.1\n", "'%YAML': 1\n"])
def test_the_words_of_a_directive_inside_a_value_or_a_key_are_only_text(text: str) -> None:
    assert _reason(text) is None


def test_a_foreign_version_is_refused_before_an_alias_is_looked_for() -> None:
    assert _reason("%YAML 1.1\n---\na: &x 1\nb: *x\n") == "yaml_version"


def test_a_foreign_version_is_refused_before_a_root_that_is_not_a_mapping() -> None:
    assert _reason("%YAML 1.1\n---\n- a\n") == "yaml_version"


def test_a_foreign_version_before_a_later_document_is_placed_at_its_own_directive() -> None:
    """A second document is refused in the end anyway; the 1.1 directive that heads it is what
    is reported, on its own line (not on the line of the first, 1.2, directive)."""
    assert _at("%YAML 1.2\n---\na: 1\n...\n%YAML 1.1\n---\nb: 2\n") == ("yaml_version", 5, 1)


def test_a_directive_after_another_directive_is_placed_by_its_own_line() -> None:
    assert _at("%TAG !e! tag:example.com,2026:\n%YAML 1.1\n---\na: 1\n") == ("yaml_version", 2, 1)


def test_a_str_tag_is_the_one_explicit_tag_a_scalar_may_carry() -> None:
    loaded = _load("a: !!str 12\nb: !<tag:yaml.org,2002:str> true\nc: !!str yes\n")
    assert loaded.problem is None
    assert dict(loaded.mapping or {}) == {"a": "12", "b": "true", "c": "yes"}


def test_a_tag_on_a_collection_is_not_refused_by_the_scalar_rule() -> None:
    loaded = _load("a: !!seq [1, 2]\nb: !!map {c: 1}\n")
    assert loaded.problem is None
    assert dict(loaded.mapping or {}) == {"a": (1, 2), "b": {"c": 1}}


@pytest.mark.parametrize("word", BOOL_WORDS)
def test_an_explicit_bool_tag_cannot_turn_a_word_into_a_boolean(word: str) -> None:
    assert _reason(f"switch: !!bool {word}\n") == "explicit_tag"
    assert _reason(f"switch: !!bool '{word}'\n") == "explicit_tag"


def test_the_message_of_each_new_reason_is_its_fixed_text_and_never_the_source() -> None:
    for text, reason in (
        (f"%YAML 1.1 # {LEAK}\n---\na: 1\n", "yaml_version"),
        (f"a: !!bool {LEAK}\nb: !!int 1\n", "yaml_syntax"),
        (f"a: !!int 1\n{LEAK}: !!bool yes\n", "explicit_tag"),
    ):
        problem = _only(text)
        assert problem.reason == reason
        assert problem.message == MESSAGES[reason]
        assert LEAK not in problem.message


# --- the property: no input makes the loader raise -------------------------------------------

_YAML_PUNCTUATION: Final = st.text(alphabet="[]{}:,&*!#-|>?'\"%@`\\ \n\ta1~.<=", max_size=120)


@settings(max_examples=150, deadline=None)
@given(text=st.one_of(st.text(max_size=200), _YAML_PUNCTUATION))
def test_no_text_makes_the_loader_raise_and_the_result_is_consistent(text: str) -> None:
    loaded = _load(text)
    if loaded.mapping is None:
        assert loaded.problem is not None
        assert loaded.problem.message == MESSAGES[loaded.problem.reason]
        assert loaded.problem.line >= 1 and loaded.problem.col >= 1
    else:
        assert loaded.problem is None
        assert isinstance(loaded.mapping, MappingProxyType)
        assert all(isinstance(key, str) for key in loaded.mapping)


# --- importing it costs nothing, and it is a leaf ---------------------------------------------


def _probe(code: str, *flags: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *flags, "-c", code],
        capture_output=True,
        text=True,
        cwd=SRC,
        check=False,
    )


def test_the_module_imports_with_only_the_standard_library() -> None:
    result = _probe("import yakiire.core.strictyaml", "-S")
    assert result.returncode == 0, result.stderr


def test_no_yaml_library_is_loaded_until_a_text_has_to_be_parsed() -> None:
    code = (
        "import sys\n"
        "import yakiire.core.strictyaml as s\n"
        "def heavy():\n"
        "    return any(m == 'ruamel' or m.startswith('ruamel.') for m in sys.modules)\n"
        "after_import = heavy()\n"
        "s.load_mapping('k: ' + '[' * 33)\n"
        "after_guard = heavy()\n"
        "s.load_mapping('a: 1')\n"
        "print(after_import, after_guard, heavy())\n"
    )
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "False False True"


def test_importing_it_loads_nothing_of_the_skill_format_the_lint_the_scanner_or_the_cli() -> None:
    code = (
        "import sys\n"
        "import yakiire.core.strictyaml\n"
        "banned = ('yakiire.core.skillfmt', 'yakiire.core.lint', 'yakiire.security',\n"
        "          'yakiire.telemetry', 'yakiire.cli', 'typer', 'ruamel', 'markdown_it')\n"
        "print(sorted(m for m in sys.modules if m.startswith(banned)))\n"
    )
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[]"


def _imported_modules(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            names.add(node.module)
    return names


def test_the_module_imports_nothing_of_yakiire_so_it_is_a_leaf_of_the_import_graph() -> None:
    """OD12: the guards are copied, not imported from `core.skillfmt.frontmatter`, so that
    `security` can later import `settings` without crossing IC-07."""
    imported = _imported_modules(MODULE_PATH)
    assert not {name for name in imported if name.split(".")[0] == "yakiire"}


def test_a_key_that_the_events_did_not_show_is_placed_at_the_start_of_the_root() -> None:
    """The fallback of `_key_pos`, which no text can reach today: should the loader return more
    top-level keys than the parse step showed, the position is the root's and never an index
    error."""
    from yakiire.core.strictyaml import _EventScan, _key_pos, _Pos

    scan = _EventScan(None, None, "mapping", _Pos(1, 1), (_Pos(2, 3), _Pos(4, 5)))
    assert _key_pos(scan, 0) == _Pos(2, 3)
    assert _key_pos(scan, 1) == _Pos(4, 5)
    assert _key_pos(scan, 2) == _Pos(1, 1)
