"""The frontmatter guards (D-S01-13): a hostile block is refused before the YAML library sees it.

A 64 KiB block of `[` took 2.8 s and then raised RecursionError in the YAML loader when the spec
author measured it, and a five-level alias bomb would expand to 59,049 strings. So the loader
checks the block first, on the text alone: a line indented by more than 64 spaces, or a running
depth of `[` and `{` above 32, ends the load as SK-FM-003 `indent_too_deep` or `nesting_too_deep`
with no YAML object built. An alias is found from the parser's events and rejected before `load`
(which is what would expand it). A spy on the YAML class proves each of those, by what was and was
not called. The wall-clock check is slow-marked: it gates acceptance on a quiet machine, not CI.
"""

import time

import pytest

from tests.core.skillfmt.yaml_spy import spy_on_yaml
from tests.support.adversarial import alias_bomb, deep_flow_yaml
from yakiire.core.skillfmt.frontmatter import load_frontmatter, prescan_guards

FLOW_LIMIT = 32
INDENT_LIMIT = 64
BLOCK_LIMIT_BYTES = 65_536
FIRST_LINE = 2


def _flow(depth: int, opener: str = "[") -> str:
    return "k: " + opener * depth + "\n"


def _reason(block: str) -> tuple[str, str] | None:
    found = prescan_guards(block)
    return None if found is None else (found.rule_id, found.reason)


# --- the depth guard -------------------------------------------------------------------------


def test_an_ordinary_block_and_an_empty_one_pass_the_guards() -> None:
    assert prescan_guards("name: x\ndescription: y\n") is None
    assert prescan_guards("") is None


@pytest.mark.parametrize("opener", ["[", "{"])
def test_the_flow_depth_limit_is_inclusive(opener: str) -> None:
    assert _reason(_flow(FLOW_LIMIT, opener)) is None
    assert _reason(_flow(FLOW_LIMIT + 1, opener)) == ("SK-FM-003", "nesting_too_deep")


def test_square_and_curly_brackets_add_up_in_one_depth() -> None:
    mixed = "k: " + "[{" * (FLOW_LIMIT // 2) + "[\n"
    assert _reason(mixed) == ("SK-FM-003", "nesting_too_deep")


def test_a_closing_bracket_lowers_the_depth() -> None:
    assert _reason("k: [[[[]]]]\n" * 200) is None
    assert _reason("k: " + ("[" * 20 + "]" * 20) * 50 + "\n") is None


def test_the_depth_is_never_counted_below_zero() -> None:
    """A run of `]` must not buy credit: 100 closers then 33 openers is depth 33, not -67."""
    assert _reason("k: " + "]" * 100 + "[" * (FLOW_LIMIT + 1) + "\n") == (
        "SK-FM-003",
        "nesting_too_deep",
    )
    assert _reason("k: " + "]" * 100 + "[" * FLOW_LIMIT + "\n") is None


def test_the_depth_carries_over_from_one_line_to_the_next() -> None:
    block = "a: " + "[" * 20 + "\n" + "b: " + "[" * 13 + "\n"
    found = prescan_guards(block)
    assert found is not None and found.reason == "nesting_too_deep"
    assert (found.line, found.col) == (FIRST_LINE + 1, 3 + 13)


def test_brackets_inside_quotes_count_too_because_the_scan_is_literal() -> None:
    """Quote-aware scanning can be fooled by an apostrophe, so the scan counts every bracket."""
    block = 'description: "' + "[" * (FLOW_LIMIT + 1) + '"\n'
    assert _reason(block) == ("SK-FM-003", "nesting_too_deep")


def test_the_diagnostic_points_at_the_bracket_that_crossed_the_limit() -> None:
    found = prescan_guards("name: x\nk: " + "[" * 40 + "\n")
    assert found is not None
    assert (found.line, found.col) == (FIRST_LINE + 1, 3 + FLOW_LIMIT + 1)
    assert found.data == {"limit": FLOW_LIMIT}
    assert found.hint is None


def test_the_first_line_number_moves_the_reported_position() -> None:
    found = prescan_guards(_flow(FLOW_LIMIT + 1), 10)
    assert found is not None and found.line == 10


# --- the indent guard ------------------------------------------------------------------------


def test_the_indent_limit_is_inclusive() -> None:
    assert _reason("k:\n" + " " * INDENT_LIMIT + "x: 1\n") is None
    assert _reason("k:\n" + " " * (INDENT_LIMIT + 1) + "x: 1\n") == (
        "SK-FM-003",
        "indent_too_deep",
    )


def test_the_indent_diagnostic_names_the_line_and_the_measured_indent() -> None:
    found = prescan_guards("k:\n" + " " * (INDENT_LIMIT + 1) + "x: 1\n")
    assert found is not None
    assert (found.line, found.col) == (FIRST_LINE + 1, 1)
    assert found.data == {"limit": INDENT_LIMIT, "indent": INDENT_LIMIT + 1}


def test_a_line_of_spaces_alone_counts_because_the_scan_is_literal() -> None:
    assert _reason(" " * (INDENT_LIMIT + 1) + "\n") == ("SK-FM-003", "indent_too_deep")


def test_tabs_are_not_counted_as_indentation() -> None:
    assert _reason("\t" * 100 + "x: 1\n") is None


def test_the_first_violation_in_the_document_is_the_one_reported() -> None:
    both_on_one_line = " " * (INDENT_LIMIT + 1) + "[" * (FLOW_LIMIT + 1) + "\n"
    assert _reason(both_on_one_line) == ("SK-FM-003", "indent_too_deep")
    depth_first = _flow(FLOW_LIMIT + 1) + " " * (INDENT_LIMIT + 1) + "x\n"
    assert _reason(depth_first) == ("SK-FM-003", "nesting_too_deep")
    indent_first = " " * (INDENT_LIMIT + 1) + "x\n" + _flow(FLOW_LIMIT + 1)
    assert _reason(indent_first) == ("SK-FM-003", "indent_too_deep")


# --- what the YAML library is never asked ----------------------------------------------------


def test_a_64_kib_nesting_payload_is_refused_without_calling_the_yaml_class(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    block = deep_flow_yaml()
    assert len(block.encode("utf-8")) == BLOCK_LIMIT_BYTES
    calls = spy_on_yaml(monkeypatch)
    loaded = load_frontmatter(block, FIRST_LINE)
    assert loaded.mapping is None
    (diagnostic,) = loaded.diagnostics
    assert (diagnostic.rule_id, diagnostic.reason) == ("SK-FM-003", "nesting_too_deep")
    assert dict(calls) == {}


def test_a_deep_indent_is_refused_without_calling_the_yaml_class(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = spy_on_yaml(monkeypatch)
    loaded = load_frontmatter("k:\n" + " " * (INDENT_LIMIT + 1) + "x: 1\n", FIRST_LINE)
    assert loaded.mapping is None
    assert [d.reason for d in loaded.diagnostics] == ["indent_too_deep"]
    assert dict(calls) == {}


def test_the_spy_does_see_a_block_that_passes_the_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    """The control for the two tests above: the same spy counts a parse pass and one load."""
    calls = spy_on_yaml(monkeypatch)
    loaded = load_frontmatter("name: x\n", FIRST_LINE)
    assert dict(loaded.mapping or {}) == {"name": "x"}
    assert calls["constructed"] >= 1
    assert (calls["parsed"], calls["loaded"]) == (1, 1)


def test_the_alias_bomb_is_rejected_from_its_events_before_any_expansion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = spy_on_yaml(monkeypatch)
    loaded = load_frontmatter(alias_bomb(), FIRST_LINE)
    assert loaded.mapping is None
    (diagnostic,) = loaded.diagnostics
    assert (diagnostic.rule_id, diagnostic.reason) == ("SK-FM-003", "alias")
    assert (calls["parsed"], calls["loaded"]) == (1, 0)


def test_the_alias_diagnostic_points_at_the_first_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    spy_on_yaml(monkeypatch)
    (diagnostic,) = load_frontmatter(alias_bomb(), FIRST_LINE).diagnostics
    assert (diagnostic.line, diagnostic.col) == (FIRST_LINE + 1, len("b: &b [") + 1)


def _deepest_legal_block() -> str:
    """64 block mappings, each indented one more space than its parent, ending in a flow
    sequence nested 32 deep: every limit reached and none crossed."""
    levels = [" " * depth + f"k{depth}:\n" for depth in range(INDENT_LIMIT)]
    return "".join(levels) + " " * INDENT_LIMIT + "x: " + "[" * FLOW_LIMIT + "]" * FLOW_LIMIT + "\n"


def test_a_block_at_every_limit_loads_without_a_recursion_error() -> None:
    loaded = load_frontmatter(_deepest_legal_block(), FIRST_LINE)
    assert loaded.diagnostics == ()
    assert loaded.mapping is not None and "k0" in loaded.mapping


# --- every line break the YAML library honours -----------------------------------------------
#
# The library ends a line at LF, CRLF and a lone CR (its marks and columns count those). Its
# scanner also reads NEL, LS and PS as line breaks, though they do not restart the column. A guard
# that split on LF alone let a deeply indented block through whenever one of the others separated
# its lines.

LIBRARY_BREAKS = ["\n", "\r", "\r\n"]
SCANNER_ONLY_BREAKS = ["\x85", "\u2028", "\u2029"]
EVERY_BREAK = LIBRARY_BREAKS + SCANNER_ONLY_BREAKS
BREAK_IDS = ["lf", "cr", "crlf", "nel", "ls", "ps"]
NESTING_PAYLOAD_LINES = 352  # the verifier's probe: indent up to 351 behind a lone CR


def _stepped_block(levels: int, line_break: str) -> str:
    """`levels` nested block mappings, each indented one space more than its parent, then a last
    line indented by `levels` spaces (the indent the guard measures)."""
    lines = [" " * depth + f"k{depth}:" for depth in range(levels)]
    return line_break.join([*lines, " " * levels + "x: 1"]) + line_break


@pytest.mark.parametrize("line_break", EVERY_BREAK, ids=BREAK_IDS)
def test_the_indent_limit_is_inclusive_whichever_break_ends_the_lines(line_break: str) -> None:
    assert _reason(_stepped_block(INDENT_LIMIT, line_break)) is None
    assert _reason(_stepped_block(INDENT_LIMIT + 1, line_break)) == (
        "SK-FM-003",
        "indent_too_deep",
    )


@pytest.mark.parametrize(
    ("line_break", "lines_before_the_deep_one"),
    [("\n", 65), ("\r", 65), ("\r\n", 65), ("\x85", 0), ("\u2028", 0), ("\u2029", 0)],
    ids=BREAK_IDS,
)
def test_the_indent_diagnostic_numbers_lines_the_way_the_library_does(
    line_break: str, lines_before_the_deep_one: int
) -> None:
    """LF, CRLF and a lone CR start a new line; NEL, LS and PS do not (the library's marks stay on
    the line they are in), so the diagnostic agrees with every other one in the same block."""
    found = prescan_guards(_stepped_block(INDENT_LIMIT + 1, line_break))
    assert found is not None
    assert (found.line, found.col) == (FIRST_LINE + lines_before_the_deep_one, 1)
    assert found.data == {"limit": INDENT_LIMIT, "indent": INDENT_LIMIT + 1}


@pytest.mark.parametrize("line_break", ["\r", "\x85", "\u2028"], ids=["cr", "nel", "ls"])
def test_a_deep_indent_behind_any_break_is_refused_without_calling_the_yaml_class(
    monkeypatch: pytest.MonkeyPatch, line_break: str
) -> None:
    block = _stepped_block(NESTING_PAYLOAD_LINES, line_break)
    assert len(block.encode("utf-8")) <= BLOCK_LIMIT_BYTES
    calls = spy_on_yaml(monkeypatch)
    loaded = load_frontmatter(block, FIRST_LINE)
    assert loaded.mapping is None
    assert [d.reason for d in loaded.diagnostics] == ["indent_too_deep"]
    assert dict(calls) == {}


@pytest.mark.parametrize("line_break", ["\r", "\r\n"], ids=["cr", "crlf"])
def test_the_nesting_diagnostic_numbers_lines_the_way_the_library_does(line_break: str) -> None:
    block = f"a: {'[' * 20}{line_break}b: {'[' * 13}{line_break}"
    found = prescan_guards(block)
    assert found is not None and found.reason == "nesting_too_deep"
    assert (found.line, found.col) == (FIRST_LINE + 1, 3 + 13)


@pytest.mark.parametrize("line_break", EVERY_BREAK, ids=BREAK_IDS)
def test_a_block_within_every_limit_loads_whichever_break_ends_the_lines(line_break: str) -> None:
    loaded = load_frontmatter(_stepped_block(INDENT_LIMIT, line_break), FIRST_LINE)
    assert loaded.diagnostics == ()
    assert loaded.mapping is not None and "k0" in loaded.mapping


@pytest.mark.parametrize("line_break", SCANNER_ONLY_BREAKS, ids=["nel", "ls", "ps"])
def test_text_with_one_of_these_breaks_far_along_a_line_is_not_an_indent(line_break: str) -> None:
    """The library does not restart the column at NEL, LS or PS, but a break inside prose is not
    an indent: only the spaces after it count, so a long description is never refused for one."""
    block = "description: " + "word " * 40 + line_break + "more words\n"
    assert _reason(block) is None


@pytest.mark.parametrize("line_break", SCANNER_ONLY_BREAKS, ids=["nel", "ls", "ps"])
def test_a_chain_of_keys_joined_by_these_breaks_is_a_known_limit_that_still_ends_cleanly(
    line_break: str,
) -> None:
    """Known limit: NEL, LS and PS do not restart the column, so `k:` + NEL + `k:` ... nests one
    block per segment with no space at all, and a text scan cannot tell such a break between two
    tokens from one inside a scalar. The block is size-capped, so the library runs out of stack
    in about a second (0.6 to 1.1 s measured at the 64 KiB cap) and that is a diagnostic, never an
    exception."""
    segments = BLOCK_LIMIT_BYTES // (len(f"k:{line_break}".encode()) + 1)
    block = (f"k:{line_break}" * segments) + "x: 1\n"
    assert len(block.encode("utf-8")) <= BLOCK_LIMIT_BYTES
    loaded = load_frontmatter(block, FIRST_LINE)
    assert loaded.mapping is None
    assert [d.reason for d in loaded.diagnostics] == ["recursion"]


# --- the wall-clock check (slow: acceptance on a quiet machine, not CI) ----------------------


@pytest.mark.slow
@pytest.mark.parametrize("depth", [BLOCK_LIMIT_BYTES - 4, 2_000])
def test_a_nesting_payload_is_refused_in_under_a_second(depth: int) -> None:
    block = "k: " + "[" * depth + "\n"
    assert len(block.encode("utf-8")) <= BLOCK_LIMIT_BYTES
    started = time.perf_counter()
    loaded = load_frontmatter(block, FIRST_LINE)
    elapsed = time.perf_counter() - started
    assert [d.reason for d in loaded.diagnostics] == ["nesting_too_deep"]
    assert elapsed < 1.0
