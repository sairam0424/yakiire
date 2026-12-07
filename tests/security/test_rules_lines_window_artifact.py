"""What a window of a long line makes of a word that it cuts in two (a known quirk).

A line of more than `LINE_WINDOW` characters is read in windows with `pattern.search(line, start,
end)`, and Python treats `end` as the end of the text: a word boundary or a `$` holds there. A
word that the window edge cuts can therefore match as if it ended where the window does, and a
hit that no real match of the line stands behind is reported. The first window with a hit that
lies before the next window wins, which keeps the leftmost hit; so the artifact also hides a real
match that follows it. This is a false positive on a line of 20,000 characters or more, never a
miss; the fix (reading the match again on the whole line) is a change of the engine, not of the
tests. These tests pin what it does today, so that a change is a conscious one.
"""

from tests.security.rule_helpers import make_ctx, make_view, places
from yakiire.security.models import LINE_WINDOW, Severity
from yakiire.security.rules.lines import LineRule, line_hits

DEP_002 = LineRule("SCAN-DEP-002", "DEP_002", Severity.HIGH, 0.8)
WORD = "--index-url"
CUT_COL = LINE_WINDOW - len(WORD) + 1  # where the word starts (1-based): it ends the window


def edge_line(tail: str) -> str:
    """`--index-urlfoo` so that the window ends right after `--index-url`."""
    return "x" * (LINE_WINDOW - len(WORD)) + WORD + "foo" + tail


def test_known_gap_a_word_cut_by_the_window_edge_is_read_as_a_whole_word() -> None:
    line = edge_line("")
    assert WORD + "foo" in line and f"{WORD} " not in line
    assert places(line_hits(make_view(line), make_ctx(), DEP_002)) == [("SCAN-DEP-002", 1, CUT_COL)]


def test_known_gap_the_artifact_at_the_edge_comes_before_a_real_match_that_follows() -> None:
    line = edge_line(" and then --index-url https://x.example/simple")
    assert line.index(f"{WORD} https") > LINE_WINDOW
    assert places(line_hits(make_view(line), make_ctx(), DEP_002)) == [("SCAN-DEP-002", 1, CUT_COL)]


def test_the_same_word_whole_on_a_short_line_is_not_matched_inside_another_word() -> None:
    assert line_hits(make_view(WORD + "foo"), make_ctx(), DEP_002) == ()
