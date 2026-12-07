"""PERM-001 and PERM-002 when the frontmatter lines are very long.

A finding of these rules is anchored at the key of its line: the column is the number of leading
spaces plus one, and the excerpt begins 20 characters before the key (`view.EXCERPT_LEAD`) and
reads 320 characters (`view.EXCERPT_SPAN`) before it is cleaned and cut to 80. A block indented as
a whole is valid YAML, and an indent of 320 columns or more is the case that tells a window that
begins at the key from one that begins at the start of the line: the second one holds nothing but
blanks, so the excerpt of the finding would be empty. These tests pin the column, the excerpt and
the digest around that boundary (an indent of 319, 320 and 321), for a key past column 4000 and for
one past the 20,000 characters a rule of the text pipeline reads at once (these two rules read
whole lines, so padding hides nothing), and pin where the window of the excerpt begins and ends.
"""

from dataclasses import dataclass

import pytest

from tests.security.rule_helpers import make_ctx, make_view
from yakiire.security.models import EXCERPT_MAX, RawFinding
from yakiire.security.rules.platform import perm_001, perm_002
from yakiire.security.rules.view import FileView, RuleFn, line_digest

ALLOWED = "allowed-tools: Bash"
HOOKS = "hooks:"
ALLOWED_LINE = 3  # the lines of the view of `_view`: the name is on line 2
HOOKS_LINE = 4
MARKER = "R"
# The excerpt window of `view.excerpt_at`: it begins 20 characters before the key and reads 320.
LEAD = 20
SPAN = 320
# Indents around the boundaries: none, the lead, the span, the 4,000 columns of the key that went
# unpinned and the 20,000 characters of a window of the text pipeline.
INDENTS = (0, 1, 19, 20, 21, 319, 320, 321, 400, 4000, 4001, 20_001)
EDGE_INDENTS = (0, 5, 19, 20, 21, 25, 400, 4001)
LONG_TAIL = " Read" * 100


@dataclass(frozen=True, slots=True, eq=False)
class Case:
    """One of the two rules, the line of its key in the view of `_view` and what that line holds."""

    rule: RuleFn
    rule_id: str
    number: int
    key: str

    def view(self, pad: int, line: str | None = None) -> FileView:
        """The block indented by `pad`, with `line` (the key by default) on the line of the rule."""
        shown = self.key if line is None else line
        allowed = shown if self.number == ALLOWED_LINE else ALLOWED
        hooks = shown if self.number == HOOKS_LINE else HOOKS
        return _view(pad, allowed=allowed, hooks=hooks)

    def only(self, view: FileView) -> RawFinding:
        found = self.rule(view, make_ctx())
        assert len(found) == 1
        return found[0]


CASES = (
    pytest.param(Case(perm_001, "SCAN-PERM-001", ALLOWED_LINE, ALLOWED), id="PERM-001"),
    pytest.param(Case(perm_002, "SCAN-PERM-002", HOOKS_LINE, HOOKS), id="PERM-002"),
)


def _view(pad: int, *, allowed: str, hooks: str) -> FileView:
    """A SKILL.md whose whole frontmatter block is indented by `pad` spaces: the name on line 2,
    `allowed-tools` on line 3 and `hooks` on line 4."""
    margin = " " * pad
    block = "\n".join(f"{margin}{line}" for line in ("name: demo", allowed, hooks))
    return make_view(f"---\n{block}\n---\n# Demo\n", "SKILL.md")


def _last_offset(pad: int) -> int:
    """The offset in the line of the last character the excerpt of a key at column `pad` reads."""
    return max(0, pad - LEAD) + SPAN - 1


def _with_marker_at(key: str, pad: int, offset: int) -> str:
    """`key` followed by blanks and one marker character that stands at `offset` of the line."""
    gap = offset - pad - len(key)
    assert gap >= 1
    return f"{key}{' ' * gap}{MARKER}"


@pytest.mark.parametrize("pad", INDENTS)
@pytest.mark.parametrize("case", CASES)
def test_the_column_the_excerpt_and_the_digest_are_those_of_the_key_at_any_indent(
    case: Case, pad: int
) -> None:
    found = case.only(case.view(pad))
    assert (found.rule_id, found.file, found.line, found.col) == (
        case.rule_id,
        "SKILL.md",
        case.number,
        pad + 1,
    )
    assert found.excerpt == case.key
    assert found.line_digest == line_digest(case.key)
    assert found.surface == "metadata"


@pytest.mark.parametrize("pad", [400, 4001])
def test_the_excerpt_of_a_block_indented_by_hundreds_of_columns_starts_at_the_key(pad: int) -> None:
    view = _view(pad, allowed=ALLOWED, hooks=HOOKS)
    assert [each.excerpt for each in perm_001(view, make_ctx())] == ["allowed-tools: Bash"]
    assert [each.excerpt for each in perm_002(view, make_ctx())] == ["hooks:"]


@pytest.mark.parametrize("pad", [0, 4001])
@pytest.mark.parametrize("case", CASES)
def test_a_long_value_after_the_key_is_cut_at_the_excerpt_limit(case: Case, pad: int) -> None:
    line = f"{case.key}{LONG_TAIL}"
    found = case.only(case.view(pad, line))
    assert (found.rule_id, found.line, found.col) == (case.rule_id, case.number, pad + 1)
    assert found.excerpt == line[:EXCERPT_MAX].rstrip()
    assert len(found.excerpt) <= EXCERPT_MAX
    assert found.line_digest == line_digest(line)


@pytest.mark.parametrize("pad", EDGE_INDENTS)
@pytest.mark.parametrize("case", CASES)
def test_the_excerpt_reads_up_to_the_last_character_of_its_window_and_no_further(
    case: Case, pad: int
) -> None:
    """The window begins 20 characters before the key (not at the key, not 21 before it) and ends
    320 characters later: a marker on its last character is shown, one past it is not."""
    inside = _with_marker_at(case.key, pad, _last_offset(pad))
    outside = _with_marker_at(case.key, pad, _last_offset(pad) + 1)
    shown = case.only(case.view(pad, inside))
    cut = case.only(case.view(pad, outside))
    assert shown.excerpt == f"{case.key} {MARKER}"
    assert cut.excerpt == case.key
