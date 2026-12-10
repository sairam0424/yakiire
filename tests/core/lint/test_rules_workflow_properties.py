"""Properties of the step extraction and of the workflow rules (S01 6, P7).

P7: a fenced block full of `1.` lines does not change the steps (their count and their numbering)
when it goes before the first line, after the last line, at the start of a top-level block (never
inside an ordered list), or into an item of a list as a fence indented to the content of the item.
A fence at column 0 between two items of one list ends that list, so it is not an allowed position
and has an example test of its own (the workflow oracle on a fence inside a list).

The other properties: whatever the text, the four rules give no internal error and the same findings
twice; the steps of a body are numbered 1 to n in order and lie inside the body; a list is flagged
as badly numbered exactly when its numbers are not 1 to n.
"""

from dataclasses import dataclass

from hypothesis import assume, given, settings
from hypothesis import strategies as st
from markdown_it import MarkdownIt

from tests.core.lint.workflow_helpers import lines, run_wf
from yakiire.core.lint.rules.workflow_steps import StepExtraction, extract_steps
from yakiire.core.skillfmt.tokens import count_lines

FENCE = ("```", "1. a", "2. b", "3. c", "```")
INDENT = "   "
WORDS = ["run", "check", "open", "alpha", "beta", "Do", "x", "ok", "the", "file"]
HEADINGS = [
    "Notes",
    "Steps",
    "Step 1",
    "Step 2",
    "Step 3",
    "Error recovery",
    "Alpha",
    "Prerequisites",
]
EXAMPLES = 120


@dataclass(frozen=True)
class Block:
    """Some lines of a document and where an item of an ordered list starts in them."""

    lines: tuple[str, ...]
    items: tuple[int, ...] = ()


sentences = st.lists(st.sampled_from(WORDS), min_size=1, max_size=4).map(" ".join)


@st.composite
def paragraphs(draw: st.DrawFn) -> Block:
    return Block(tuple(draw(st.lists(sentences, min_size=1, max_size=3))))


@st.composite
def headings(draw: st.DrawFn) -> Block:
    level = draw(st.integers(1, 3))
    return Block((f"{'#' * level} {draw(st.sampled_from(HEADINGS))}",))


@st.composite
def bullets(draw: st.DrawFn) -> Block:
    return Block(tuple(f"- {item}" for item in draw(st.lists(sentences, min_size=1, max_size=3))))


@st.composite
def fences(draw: st.DrawFn) -> Block:
    body = draw(st.lists(st.sampled_from(["1. a", "2. b", "x", "- y", "# z", ""]), max_size=4))
    return Block(("```bash", *body, "```"))


@st.composite
def ordered_lists(draw: st.DrawFn) -> Block:
    numbers = draw(st.lists(st.integers(0, 9), min_size=1, max_size=5))
    out: list[str] = []
    items: list[int] = []
    for number in numbers:
        items.append(len(out))
        out.append(f"{number}. {draw(sentences)}")
        if draw(st.booleans()):
            out.append(f"{INDENT}{draw(sentences)}")
        if draw(st.booleans()):
            out.append(f"{INDENT}- {draw(sentences)}")
    return Block(tuple(out), tuple(items))


blocks = st.one_of(paragraphs(), headings(), bullets(), fences(), ordered_lists())
documents = st.lists(blocks, min_size=1, max_size=6)


def _render(parts: list[Block]) -> tuple[list[str], list[int], list[int]]:
    """The lines of the document, the line index where each top-level block starts, and the index
    of the first line of each item of an ordered list."""
    out: list[str] = []
    starts: list[int] = []
    items: list[int] = []
    for index, block in enumerate(parts):
        if index:
            out.append("")
        starts.append(len(out))
        items.extend(len(out) + item for item in block.items)
        out.extend(block.lines)
    return out, starts, items


def _signature(found: StepExtraction) -> tuple[list[tuple[str, int]], list[tuple[int, ...]]]:
    return (
        [(step.kind, step.number) for step in found.steps],
        [run.numbers for run in found.runs],
    )


def _steps(rendered: list[str]) -> StepExtraction:
    return extract_steps("\n".join(rendered) + "\n", 1)


def _list_ranges(rendered: list[str]) -> list[tuple[int, int]]:
    """The `map` of each top-level ordered list, as the Markdown library reads the document."""
    tokens = MarkdownIt("commonmark").enable("table").parse("\n".join(rendered) + "\n")
    return [
        (token.map[0], token.map[1])
        for token in tokens
        if token.type == "ordered_list_open" and token.level == 0 and token.map is not None
    ]


def _outside_the_lists(rendered: list[str], starts: list[int]) -> list[int]:
    """The block starts that are not strictly inside an ordered list (two lists with only a blank
    line between them are one list, and a fence between their items ends it)."""
    ranges = _list_ranges(rendered)
    return [at for at in starts if not any(begin < at < end for begin, end in ranges)]


# --- P7 -----------------------------------------------------------------------------------------


@settings(max_examples=EXAMPLES, deadline=None, derandomize=True)
@given(documents)
def test_p7_a_fence_before_the_first_line_or_after_the_last_changes_no_step(
    parts: list[Block],
) -> None:
    rendered, _, _ = _render(parts)
    base = _signature(_steps(rendered))
    assert _signature(_steps([*FENCE, *rendered])) == base
    assert _signature(_steps([*rendered, *FENCE])) == base


@settings(max_examples=EXAMPLES, deadline=None, derandomize=True)
@given(documents, st.data())
def test_p7_a_fence_at_the_start_of_a_top_level_block_changes_no_step(
    parts: list[Block], data: st.DataObject
) -> None:
    rendered, starts, _ = _render(parts)
    at = data.draw(st.sampled_from(_outside_the_lists(rendered, starts)))
    modified = [*rendered[:at], *FENCE, *rendered[at:]]
    assert _signature(_steps(modified)) == _signature(_steps(rendered))


@settings(max_examples=EXAMPLES, deadline=None, derandomize=True)
@given(documents, st.data())
def test_p7_a_fence_indented_into_an_item_changes_no_step(
    parts: list[Block], data: st.DataObject
) -> None:
    rendered, _, items = _render(parts)
    assume(bool(items))
    at = data.draw(st.sampled_from(items)) + 1
    inner = [f"{INDENT}{line}" for line in FENCE]
    modified = [*rendered[:at], *inner, *rendered[at:]]
    assert _signature(_steps(modified)) == _signature(_steps(rendered))


def test_p7_is_not_vacuous_a_fence_between_the_items_of_a_list_does_change_the_steps() -> None:
    rendered = ["1. a", "2. b", "3. c"]
    inside = [*rendered[:1], "", *FENCE, "", *rendered[1:]]
    assert _signature(_steps(inside)) != _signature(_steps(rendered))


# --- the steps of any body ----------------------------------------------------------------------

MARKDOWN = "#*-1.2`>|\n []()!<:_ \t\r"


@settings(max_examples=EXAMPLES, deadline=None, derandomize=True)
@given(st.text(alphabet=MARKDOWN, max_size=300))
def test_the_rules_give_no_internal_error_and_the_same_findings_twice(body: str) -> None:
    first = run_wf(body)
    second = run_wf(body)
    key = [(item.rule_id, item.line, item.col, item.message) for item in first.findings]
    assert key == [(item.rule_id, item.line, item.col, item.message) for item in second.findings]
    assert first.internal_errors == ()


@settings(max_examples=EXAMPLES, deadline=None, derandomize=True)
@given(st.text(alphabet=MARKDOWN + "abc", max_size=300), st.integers(1, 50))
def test_the_steps_are_numbered_in_order_and_lie_inside_the_body(body: str, first: int) -> None:
    found = extract_steps(body, first)
    total = count_lines(body)
    assert [step.ordinal for step in found.steps] == list(range(1, len(found.steps) + 1))
    for step in found.steps:
        assert step.number >= 0
        assert first <= step.line <= step.last_line <= first + total - 1
    assert sum(len(run.numbers) for run in found.runs) == len(found.steps)


@settings(max_examples=EXAMPLES, deadline=None, derandomize=True)
@given(st.lists(st.integers(0, 9), min_size=1, max_size=9))
def test_a_list_is_badly_numbered_exactly_when_its_numbers_are_not_1_to_n(
    numbers: list[int],
) -> None:
    body = lines(*(f"{number}. Check it." for number in numbers))
    result = run_wf(body, "SK-WF-001")
    flagged = [item for item in result.findings if item.data["reason"] == "numbering"]
    assert bool(flagged) is (numbers != list(range(1, len(numbers) + 1)))
    if flagged:
        assert dict(flagged[0].data)["found"] == tuple(numbers)
