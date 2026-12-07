"""The eight properties of the lint lane (S01 6, P1 to P8), on real folders and the whole registry.

Each test makes its folder in a temporary directory inside the test body (a hypothesis test takes
no function-scoped fixture), runs about fifty generated examples, and has no deadline. The examples
are the same on every run (`derandomize`), so a failure is a failure of the code and can be run
again; the few that matter most are written out as `@example`.

P1 nothing raises and every rule runs, whatever the file holds. P2 two runs on one tree give one
JSON. P3 the name rules agree with the name pattern. P4 two spellings of one description give one
set of findings. P5 the token estimate adds up and never falls as a text grows. P6 what blocks at
a tier blocks at every tier above it. P7 a fenced block of `1.` lines does not change the steps.
P8 the pass ratio is a number from 0 to 1 and the counts that make it up are consistent.
"""

import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from hypothesis import assume, example, given, settings
from hypothesis import strategies as st

from tests.core.lint.helpers import lint_text, shape, skill_text
from tests.core.lint.property_strategies import (
    EXAMPLES,
    TIER_STRATEGY,
    arbitrary_bytes,
    arbitrary_text,
    context_for,
    lint_folder_all,
    skill_dir,
    structured_files,
)
from tests.support.paths import FIXTURES
from yakiire.core.lint.engine import lint_skill
from yakiire.core.lint.models import Finding, LintReport
from yakiire.core.lint.report import report_to_json
from yakiire.core.lint.rules.workflow_steps import StepExtraction, extract_steps
from yakiire.core.skillfmt.constants import NAME_RE, TIERS, Tier
from yakiire.core.skillfmt.models import ParsedSkill
from yakiire.core.skillfmt.parser import parse_skill, parse_text
from yakiire.core.skillfmt.tokens import estimate_tokens

PROPERTY: Final = settings(max_examples=EXAMPLES, deadline=None, derandomize=True)
PLUG_SKILL_TEXT: Final = (FIXTURES / "skills" / "plug-skill" / "SKILL.md").read_bytes()
NAME_ALPHABET: Final = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
MAX_NAME: Final = 64
LONE_SURROGATES: Final = st.characters(blacklist_categories=(), max_codepoint=0x10FFFF)


def _blocking(report: LintReport) -> set[tuple[str, str, int, int, str]]:
    return {
        (item.rule_id, item.file, item.line, item.col, item.message)
        for result in report.skills
        for item in result.findings
        if item.blocking
    }


# --- P1 -----------------------------------------------------------------------------------------


def _assert_a_whole_run_with_nothing_wrong(root: Path, tier: Tier) -> None:
    parsed = parse_skill(root)
    assert isinstance(parsed, ParsedSkill)
    alone = lint_skill(parsed, context_for(tier), display="skill")
    assert alone.internal_errors == () and not alone.partial
    report = lint_folder_all(root, tier)
    assert isinstance(report, LintReport)
    assert report.internal_errors == () and report.coverage == "complete"
    assert [Path(result.path).name for result in report.skills] == ["skill"]
    json.loads(report_to_json(report))


@PROPERTY
@given(data=arbitrary_bytes, tier=TIER_STRATEGY)
@example(data=b"", tier="domain")
@example(data=b"\xff\xfe\x00\x00", tier="core")
@example(data=b"---\n" * 40, tier="always-on")
def test_p1_arbitrary_bytes_in_the_skill_file_never_raise_and_no_rule_fails(
    data: bytes, tier: Tier
) -> None:
    with skill_dir({"SKILL.md": data}) as root:
        _assert_a_whole_run_with_nothing_wrong(root, tier)


@PROPERTY
@given(data=arbitrary_text, tier=TIER_STRATEGY)
@example(data="﻿---\nname: x\n---\n".encode(), tier="domain")
@example(data=b"---\r\nname: x\r\ndescription: d\r\n---\r\n1. a\r\n", tier="core")
def test_p1_arbitrary_text_in_the_skill_file_never_raises_and_no_rule_fails(
    data: bytes, tier: Tier
) -> None:
    with skill_dir({"SKILL.md": data}) as root:
        _assert_a_whole_run_with_nothing_wrong(root, tier)


@PROPERTY
@given(files=structured_files, tier=TIER_STRATEGY)
def test_p1_a_skill_that_is_mostly_well_formed_never_raises_and_no_rule_fails(
    files: dict[str, bytes], tier: Tier
) -> None:
    with skill_dir(files) as root:
        _assert_a_whole_run_with_nothing_wrong(root, tier)


# --- P2 -----------------------------------------------------------------------------------------


@PROPERTY
@given(files=structured_files, tier=TIER_STRATEGY)
@example(files={"SKILL.md": PLUG_SKILL_TEXT}, tier="core")
def test_p2_two_runs_on_the_same_tree_give_the_same_json(
    files: dict[str, bytes], tier: Tier
) -> None:
    with skill_dir(files) as root:
        first = report_to_json(lint_folder_all(root, tier))
        second = report_to_json(lint_folder_all(root, tier))
    assert first == second
    assert first.encode() == second.encode()


@PROPERTY
@given(data=arbitrary_bytes)
def test_p2_two_runs_on_any_bytes_give_the_same_json(data: bytes) -> None:
    with skill_dir({"SKILL.md": data}) as root:
        first = report_to_json(lint_folder_all(root, "always-on"))
        second = report_to_json(lint_folder_all(root, "always-on"))
    assert first == second


# --- P3 -----------------------------------------------------------------------------------------


def _reasons(item: Finding) -> tuple[object, ...]:
    """The `reasons` a finding lists (frozen to a tuple), none when it lists none."""
    reasons = item.data.get("reasons", ())
    assert isinstance(reasons, tuple)
    return reasons


def _name_findings(name: str) -> list[tuple[str, str, tuple[object, ...]]]:
    text = skill_text(f"name: {json.dumps(name)}\ndescription: Use when asked.")
    result = lint_text(text, "SK-NAME-001", "SK-NAME-002")
    return [(item.rule_id, str(item.data["reason"]), _reasons(item)) for item in result.findings]


@PROPERTY
@given(st.from_regex(NAME_RE, fullmatch=True).filter(lambda name: len(name) <= MAX_NAME))
@example("a")
@example("a" * MAX_NAME)
@example("a-b-c-1")
def test_p3_a_name_of_the_pattern_and_at_most_64_characters_has_no_name_finding(
    name: str,
) -> None:
    assert _name_findings(name) == []


def _defects(name: str) -> list[str]:
    found = [
        ("uppercase", any(char.isupper() for char in name)),
        ("leading_hyphen", name.startswith("-")),
        ("trailing_hyphen", name.endswith("-")),
        ("double_hyphen", "--" in name),
    ]
    return [reason for reason, present in found if present]


@PROPERTY
@given(st.text(alphabet=NAME_ALPHABET, min_size=1, max_size=MAX_NAME).filter(_defects))
@example("PDF")
@example("-pdf")
@example("pdf-")
@example("a--b")
@example("-")
@example("--")
def test_p3_a_name_with_a_capital_a_double_hyphen_or_a_hyphen_at_an_end_is_reported(
    name: str,
) -> None:
    assert _name_findings(name) == [("SK-NAME-001", _defects(name)[0], tuple(_defects(name)))]


@PROPERTY
@given(st.text(alphabet=NAME_ALPHABET, min_size=MAX_NAME + 1, max_size=MAX_NAME * 3))
def test_p3_a_name_longer_than_64_characters_is_reported_by_the_length_rule(name: str) -> None:
    found = [item for item in _name_findings(name) if item[0] == "SK-NAME-002"]
    assert found == [("SK-NAME-002", "too_long", ())]


# --- P4 -----------------------------------------------------------------------------------------

WORD: Final = st.from_regex(r"[A-Za-z][A-Za-z0-9]{0,9}", fullmatch=True)
KNOWN_WORDS: Final = ("use", "when", "the", "user", "asks", "I", "you", "helps", "with", "pdf")
DESCRIPTION_WORDS: Final = st.lists(
    st.one_of(st.sampled_from(KNOWN_WORDS), WORD), min_size=2, max_size=60
)
SPELLINGS: Final = (
    "double-quoted",
    "single-quoted",
    "double-quoted over lines",
    "plain over lines",
    "folded",
)


def _lines_of(words: Sequence[str], sizes: Sequence[int]) -> list[str]:
    """The words cut into lines of the sizes given (the sizes repeat), joined by one blank."""
    lines: list[str] = []
    at = 0
    while at < len(words):
        size = sizes[len(lines) % len(sizes)]
        lines.append(" ".join(words[at : at + size]))
        at += size
    return lines


def _description_key(spelling: str, words: Sequence[str], sizes: Sequence[int]) -> str:
    one = " ".join(words)
    lines = _lines_of(words, sizes)
    rest = "".join(f"  {line}\n" for line in lines[1:])
    return {
        "double-quoted": f'description: "{one}"\n',
        "single-quoted": f"description: '{one}'\n",
        "double-quoted over lines": 'description: "' + "\n  ".join(lines) + '"\n',
        "plain over lines": f"description: {lines[0]}\n{rest}",
        "folded": "description: >-\n" + "".join(f"  {line}\n" for line in lines),
    }[spelling]


def _skill_with(description_key: str) -> str:
    return f"---\nname: demo\n{description_key}---\n\n# Demo\n\n1. Run the demo.\n"


@PROPERTY
@given(words=DESCRIPTION_WORDS, sizes=st.lists(st.integers(1, 6), min_size=1, max_size=4))
def test_p4_every_spelling_of_one_description_gives_the_same_findings(
    words: list[str], sizes: list[int]
) -> None:
    text = " ".join(words)
    results = []
    for spelling in SPELLINGS:
        skill = _skill_with(_description_key(spelling, words, sizes))
        assert parse_text(skill, dir_name="demo").frontmatter == {
            "name": "demo",
            "description": text,
        }, spelling
        results.append(
            [shape(item) for item in lint_text(skill, "SK-DESC", "SK-NAME", "SK-FM").findings]
        )
    assert all(found == results[0] for found in results)


def test_p4_the_spellings_do_differ_as_text_and_the_check_can_see_a_difference() -> None:
    words = ["use", "when", "asked"]
    spelled = {_description_key(name, words, [2]) for name in SPELLINGS}
    assert len(spelled) == len(SPELLINGS)
    short = lint_text(_skill_with("description: Helps.\n"), "SK-DESC")
    assert [shape(item) for item in short.findings] != [
        shape(item)
        for item in lint_text(
            _skill_with(_description_key("folded", words, [2])), "SK-DESC"
        ).findings
    ]


# --- P5 -----------------------------------------------------------------------------------------

TEXTS: Final = st.text(alphabet=LONE_SURROGATES, max_size=200)


@PROPERTY
@given(first=TEXTS, second=TEXTS)
@example(first="", second="")
@example(first="a", second="b")
@example(first="abc", second="d")
@example(first="\ud800", second="\udc00")
def test_p5_the_estimate_of_two_texts_together_is_at_most_the_sum_of_the_estimates(
    first: str, second: str
) -> None:
    assert estimate_tokens(first + second) <= estimate_tokens(first) + estimate_tokens(second)


@PROPERTY
@given(first=TEXTS, more=TEXTS)
@example(first="", more="x")
@example(first="abcd", more="e")
def test_p5_the_estimate_never_falls_when_text_is_added(first: str, more: str) -> None:
    assert estimate_tokens(first) <= estimate_tokens(first + more)
    assert estimate_tokens(first) <= estimate_tokens(more + first)


@PROPERTY
@given(text=TEXTS)
@example(text="")
@example(text="é")
@example(text="\ud800")
def test_p5_the_estimate_is_the_bytes_over_four_rounded_up(text: str) -> None:
    size = len(text.encode("utf-8", "surrogatepass"))
    assert estimate_tokens(text) == math.ceil(size / 4)


# --- P6 -----------------------------------------------------------------------------------------


@PROPERTY
@given(files=structured_files)
@example(files={"SKILL.md": PLUG_SKILL_TEXT})
def test_p6_what_blocks_at_a_tier_blocks_at_every_tier_above_it(files: dict[str, bytes]) -> None:
    with skill_dir(files) as root:
        blocking = [_blocking(lint_folder_all(root, tier)) for tier in TIERS]
    assert blocking[0] <= blocking[1] <= blocking[2]


@PROPERTY
@given(data=arbitrary_bytes)
def test_p6_holds_for_any_bytes_in_the_skill_file_too(data: bytes) -> None:
    with skill_dir({"SKILL.md": data}) as root:
        blocking = [_blocking(lint_folder_all(root, tier)) for tier in TIERS]
    assert blocking[0] <= blocking[1] <= blocking[2]


def test_p6_is_not_vacuous_the_plug_skill_blocks_nothing_at_domain_and_three_things_at_core() -> (
    None
):
    with skill_dir({"SKILL.md": PLUG_SKILL_TEXT}, name="plug-skill") as root:
        domain, core, always_on = (_blocking(lint_folder_all(root, tier)) for tier in TIERS)
    assert domain == set()
    assert {item[0] for item in core} == {"SK-WF-001", "SK-WF-002", "SK-WF-003"}
    assert len(core) == 3 and core <= always_on


# --- P7 -----------------------------------------------------------------------------------------

FENCE: Final = ("```", "1. a", "2. b", "3. c", "```")
INDENT: Final = "   "
SENTENCE: Final = st.lists(
    st.sampled_from(("run", "check", "open", "the", "file")), min_size=1
).map(" ".join)


@dataclass(frozen=True)
class Block:
    """The lines of one top-level block, and whether it is an ordered list (with the line index
    of each of its items)."""

    lines: tuple[str, ...]
    items: tuple[int, ...] = ()


@st.composite
def blocks(draw: st.DrawFn) -> Block:
    kind = draw(st.sampled_from(("paragraph", "heading", "bullets", "fence", "ordered")))
    if kind == "paragraph":
        return Block((draw(SENTENCE),))
    if kind == "heading":
        return Block((f"{'#' * draw(st.integers(1, 3))} {draw(SENTENCE)}",))
    if kind == "bullets":
        return Block(tuple(f"- {draw(SENTENCE)}" for _ in range(draw(st.integers(1, 3)))))
    if kind == "fence":
        return Block(
            ("```bash", *draw(st.lists(st.sampled_from(("1. a", "x", "")), max_size=3)), "```")
        )
    numbers = draw(st.lists(st.integers(0, 9), min_size=1, max_size=5))
    lines: list[str] = []
    items: list[int] = []
    for number in numbers:
        items.append(len(lines))
        lines.append(f"{number}. {draw(SENTENCE)}")
        if draw(st.booleans()):
            lines.append(f"{INDENT}{draw(SENTENCE)}")
    return Block(tuple(lines), tuple(items))


documents: Final = st.lists(blocks(), min_size=1, max_size=6)


def _render(parts: Sequence[Block]) -> tuple[list[str], list[int], list[int]]:
    """The lines of the document, where each block starts, and where each list item starts."""
    lines: list[str] = []
    starts: list[int] = []
    items: list[int] = []
    for number, part in enumerate(parts):
        if number:
            lines.append("")
        starts.append(len(lines))
        items.extend(len(lines) + item for item in part.items)
        lines.extend(part.lines)
    return lines, starts, items


def _joined_lists(parts: Sequence[Block]) -> set[int]:
    """The blocks that begin right after another ordered list: the blank line between two lists
    does not end the first, so the boundary is inside one list."""
    return {
        number for number in range(1, len(parts)) if parts[number].items and parts[number - 1].items
    }


def _steps(lines: Sequence[str]) -> tuple[list[tuple[str, int]], list[tuple[int, ...]]]:
    """The steps of a skill file that holds `lines` as its body: kind and number of each, and the
    numbers of each run of them."""
    text = skill_text("name: demo\ndescription: Use when asked.", "\n".join(lines) + "\n")
    parsed = parse_text(text, dir_name="demo")
    assert parsed.body is not None and parsed.body_first_line is not None
    found: StepExtraction = extract_steps(parsed.body, parsed.body_first_line)
    return [(step.kind, step.number) for step in found.steps], [run.numbers for run in found.runs]


@PROPERTY
@given(parts=documents)
def test_p7_a_fence_before_the_first_line_or_after_the_last_changes_no_step(
    parts: list[Block],
) -> None:
    lines, _, _ = _render(parts)
    assert _steps([*FENCE, *lines]) == _steps(lines)
    assert _steps([*lines, *FENCE]) == _steps(lines)


@PROPERTY
@given(parts=documents, data=st.data())
def test_p7_a_fence_between_two_blocks_that_are_not_two_lists_changes_no_step(
    parts: list[Block], data: st.DataObject
) -> None:
    lines, starts, _ = _render(parts)
    joined = _joined_lists(parts)
    allowed = [at for number, at in enumerate(starts) if number not in joined]
    assume(bool(allowed))
    at = data.draw(st.sampled_from(allowed))
    assert _steps([*lines[:at], *FENCE, *lines[at:]]) == _steps(lines)


@PROPERTY
@given(parts=documents, data=st.data())
def test_p7_a_fence_indented_into_an_item_of_a_list_changes_no_step(
    parts: list[Block], data: st.DataObject
) -> None:
    lines, _, items = _render(parts)
    assume(bool(items))
    at = data.draw(st.sampled_from(items)) + 1
    inner = [f"{INDENT}{line}" for line in FENCE]
    assert _steps([*lines[:at], *inner, *lines[at:]]) == _steps(lines)


def test_p7_is_not_vacuous_a_fence_between_the_items_of_one_list_does_change_the_steps() -> None:
    lines = ["1. a", "2. b", "3. c"]
    assert _steps([lines[0], "", *FENCE, "", *lines[1:]]) != _steps(lines)
    assert _steps(lines) == ([("list", 1), ("list", 2), ("list", 3)], [(1, 2, 3)])


# --- P8 -----------------------------------------------------------------------------------------


@PROPERTY
@given(files=structured_files, tier=TIER_STRATEGY)
@example(files={"SKILL.md": PLUG_SKILL_TEXT}, tier="domain")
def test_p8_the_pass_ratio_is_a_number_from_0_to_1_made_of_consistent_counts(
    files: dict[str, bytes], tier: Tier
) -> None:
    with skill_dir(files) as root:
        report = lint_folder_all(root, tier)
    for result in report.skills:
        summary = result.summary
        assert 0.0 <= summary.nonblocking_pass_ratio <= 1.0
        assert 0 <= summary.nonblocking_passed <= summary.nonblocking_applicable
        assert summary.nonblocking_applicable <= summary.rules_applicable
        assert 0 <= summary.rules_passed <= summary.rules_applicable
        if summary.nonblocking_applicable:
            ratio = round(summary.nonblocking_passed / summary.nonblocking_applicable, 4)
            assert summary.nonblocking_pass_ratio == ratio
        else:
            assert summary.nonblocking_pass_ratio == 1.0
        assert (summary.gate == "fail") == (summary.blocking > 0)


@PROPERTY
@given(data=arbitrary_bytes, tier=TIER_STRATEGY)
def test_p8_holds_for_any_bytes_in_the_skill_file_too(data: bytes, tier: Tier) -> None:
    with skill_dir({"SKILL.md": data}) as root:
        report = lint_folder_all(root, tier)
    for result in report.skills:
        assert 0.0 <= result.summary.nonblocking_pass_ratio <= 1.0
    assert len(report.skills) == 1
