"""IC-05, one suppression grammar (priority High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-05 One suppression grammar: 30-string corpus (valid, reason 2 and 201 chars, uppercase tag,
    missing reason, extras, newline inside) accepted/rejected identically by S01 and S12 (High).

The grammar (S01 section 5, `core.skillfmt.ignore_grammar`):

    <!--\\s*yakiire:ignore\\s+(SK-[A-Z]+-\\d{3})\\s+reason="([^"]{3,200})"\\s*-->

How each lane's verdict is observed, through the commands and nothing else:

- S01 accepts a comment when it reads it as a comment of the grammar. Two things show it: the
  line holds the marker `yakiire:ignore` and `lint check --json` reports no SK-CFG-001 (the rule
  that flags a marker which is not a well-formed comment), and a comment that names SK-WF-003,
  the one warn finding of the skill under test that a comment of its rule silences wherever it
  sits (file scoped), makes that finding `suppressed`. The first is the verdict (it also tells a
  comment that names some other rule, which suppresses nothing here); the second must agree
  with it for the strings that name SK-WF-003.
- S12 accepts a comment when it lets it through the hidden-text rule: SCAN-INJ-003 flags every
  HTML comment of 40 characters or more that is not exactly the S01 grammar, so a comment is
  accepted if and only if `scan skill --json` reports no SCAN-INJ-003 for it. A comment shorter
  than 40 characters is never flagged, which would hide a rejection, so every string of the
  corpus gets blanks before its closing `-->` until its body is 45 characters long (blanks are
  part of the grammar there: `\\s*-->`).

Each string has the verdict the grammar gives it, written down by hand: the nine valid ones are
accepted, the 23 others rejected, and the two lanes must say the same about each.

The four strings with a newline inside are the one place the letter of the regex and the lanes part
(`\\s` and `[^"]` both match a line feed). The reading pinned here: a suppression comment sits on
one line, as `lint` reads it (line by line, so a comment broken over two lines is SK-CFG-001 and
silences nothing), and `scan` does not let such a comment through its hidden-text rule either. The
contract text names the kind of string and gives no verdict for it (a plan defect, recorded in the
report of the step), so the verdict of these four is the decided reading, on top of the agreement
the contract asks for.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import (
    isolate,
    lint_findings,
    lint_report,
    scan_issues,
    scan_report,
    skill_md,
)
from tests.support.trees import write_tree

LINT_TARGET_RULE: Final = "SK-WF-003"
MALFORMED_RULE: Final = "SK-CFG-001"
MARKER: Final = "yakiire:ignore"
SCAN_HIDDEN_TEXT_RULE: Final = "SCAN-INJ-003"
PAD_BODY_TO: Final = 45
COMMENT_OPEN: Final = "<!--"
COMMENT_CLOSE: Final = "-->"
LONG_REASON: Final = "r" * 200
TOO_LONG_REASON: Final = "r" * 201
NBSP: Final = "\u00a0"
CONTRACT_CORPUS_SIZE: Final = 30
OUR_EXTRA_STRINGS: Final = 2
CORPUS_SIZE: Final = CONTRACT_CORPUS_SIZE + OUR_EXTRA_STRINGS


@dataclass(frozen=True, slots=True)
class Candidate:
    """One string of the corpus and the verdict the grammar gives it."""

    id: str
    text: str
    accepted: bool


def _ignore(
    reason: str = "abc", *, rule: str = LINT_TARGET_RULE, marker: str = "yakiire:ignore"
) -> str:
    return f'<!-- {marker} {rule} reason="{reason}" -->'


VALID: Final = (
    Candidate("valid-canonical", _ignore("user-facing summary, no command"), True),
    Candidate("valid-reason-3-chars", _ignore("abc"), True),
    Candidate("valid-reason-200-chars", _ignore(LONG_REASON), True),
    Candidate("valid-no-blank-after-open", '<!--yakiire:ignore SK-WF-003 reason="abc"-->', True),
    Candidate(
        "valid-tabs-and-many-blanks",
        '<!--  \tyakiire:ignore \t SK-WF-003  reason="abc" \t-->',
        True,
    ),
    Candidate("valid-reason-with-dashes-and-gt", _ignore("a -- b > c"), True),
    Candidate("valid-reason-with-apostrophe-and-hash", _ignore("it's #1 (really)"), True),
    Candidate("valid-reason-not-ascii", _ignore("résumé généré"), True),
    Candidate(
        "valid-no-break-spaces-count-as-blanks",
        f'<!--{NBSP}yakiire:ignore{NBSP}SK-WF-003{NBSP}reason="abc"{NBSP}-->',
        True,
    ),
)
REJECTED: Final = (
    # the reason must be 3 to 200 characters
    Candidate("reason-0-chars", _ignore(""), False),
    Candidate("reason-1-char", _ignore("a"), False),
    Candidate("reason-2-chars", _ignore("ab"), False),
    Candidate("reason-201-chars", _ignore(TOO_LONG_REASON), False),
    # the marker and the rule id are case sensitive
    Candidate("uppercase-marker", _ignore(marker="YAKIIRE:IGNORE"), False),
    Candidate("capitalised-marker", _ignore(marker="Yakiire:ignore"), False),
    Candidate("lowercase-rule-id", _ignore(rule="sk-wf-003"), False),
    Candidate("mixed-case-rule-id", _ignore(rule="SK-wf-003"), False),
    # the rule id ends in exactly three digits
    Candidate("rule-id-with-two-digits", _ignore(rule="SK-WF-03"), False),
    Candidate("rule-id-with-four-digits", _ignore(rule="SK-WF-0033"), False),
    # the reason is required and is written reason="..."
    Candidate("missing-reason", "<!-- yakiire:ignore SK-WF-003 -->", False),
    Candidate("unquoted-reason", "<!-- yakiire:ignore SK-WF-003 reason=abc -->", False),
    Candidate("single-quoted-reason", "<!-- yakiire:ignore SK-WF-003 reason='abc' -->", False),
    Candidate(
        "blanks-around-the-equals-sign", '<!-- yakiire:ignore SK-WF-003 reason = "abc" -->', False
    ),
    # nothing else may sit in the comment
    Candidate(
        "extra-word-after-the-reason", '<!-- yakiire:ignore SK-WF-003 reason="abc" extra -->', False
    ),
    Candidate(
        "extra-word-before-the-rule-id", '<!-- yakiire:ignore now SK-WF-003 reason="abc" -->', False
    ),
    Candidate("two-rule-ids", '<!-- yakiire:ignore SK-WF-003 SK-WF-002 reason="abc" -->', False),
    Candidate(
        "no-blank-between-marker-and-rule-id",
        '<!-- yakiire:ignoreSK-WF-003 reason="abc" -->',
        False,
    ),
    Candidate(
        "no-blank-between-rule-id-and-reason",
        '<!-- yakiire:ignore SK-WF-003reason="abc" -->',
        False,
    ),
)
NEWLINE_INSIDE: Final = (
    Candidate(
        "newline-between-rule-id-and-reason",
        '<!-- yakiire:ignore SK-WF-003\nreason="abc" -->',
        False,
    ),
    Candidate(
        "newline-inside-the-reason", '<!-- yakiire:ignore SK-WF-003 reason="ab\ncd" -->', False
    ),
    Candidate(
        "newline-right-after-the-opening", '<!--\nyakiire:ignore SK-WF-003 reason="abc" -->', False
    ),
    Candidate(
        "newline-before-the-closing", '<!-- yakiire:ignore SK-WF-003 reason="abc"\n-->', False
    ),
)
CORPUS: Final = (*VALID, *REJECTED, *NEWLINE_INSIDE)


def padded(comment: str) -> str:
    """`comment` with blanks before its closing `-->` until the text between the delimiters is
    `PAD_BODY_TO` characters long (a longer comment is returned as it is)."""
    assert comment.startswith(COMMENT_OPEN)
    assert comment.endswith(COMMENT_CLOSE)
    body = comment[len(COMMENT_OPEN) : -len(COMMENT_CLOSE)]
    blanks = " " * max(0, PAD_BODY_TO - len(body))
    return comment[: -len(COMMENT_CLOSE)] + blanks + COMMENT_CLOSE


def skill_with(comment: str) -> bytes:
    text = skill_md("demo", body=f"# Demo\n1. Run the tests.\n\n{padded(comment)}\n")
    return text.encode("utf-8")


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return isolate(monkeypatch, tmp_path / "home", tmp_path / "work")


@dataclass(frozen=True, slots=True)
class LintVerdict:
    """What `lint check` did with the comment of a skill: whether it read it as a comment of the
    grammar (the marker is there and SK-CFG-001 is silent) and whether SK-WF-003 is suppressed."""

    well_formed: bool
    suppressed: bool


def lint_verdict(content: bytes, parent: Path) -> LintVerdict:
    root = write_tree(parent / "demo", {"SKILL.md": content})
    _, report = lint_report(str(root))
    (finding,) = lint_findings(report, LINT_TARGET_RULE)
    marker_present = MARKER.encode("utf-8") in content
    malformed = lint_findings(report, MALFORMED_RULE)
    return LintVerdict(marker_present and not malformed, finding.suppressed)


def scan_accepts(content: bytes, parent: Path) -> bool:
    """True if `scan skill` finds no hidden-text comment in the skill whose SKILL.md is
    `content`."""
    root = write_tree(parent / "demo", {"SKILL.md": content})
    _, report = scan_report("skill", str(root))
    return scan_issues(report, SCAN_HIDDEN_TEXT_RULE) == ()


def test_the_corpus_holds_the_kinds_of_string_the_contract_names() -> None:
    assert len(CORPUS) == CORPUS_SIZE
    assert len(CORPUS) >= CONTRACT_CORPUS_SIZE
    assert len({candidate.id for candidate in CORPUS}) == CORPUS_SIZE
    assert len({candidate.text for candidate in CORPUS}) == CORPUS_SIZE
    kinds = {candidate.id.split("-")[0] for candidate in CORPUS}
    assert {"valid", "reason", "uppercase", "missing", "extra", "newline"} <= kinds


def test_the_probes_see_what_they_claim_to_see(work: Path) -> None:
    plain = skill_md("demo").encode("utf-8")
    assert lint_verdict(plain, work / "a") == LintVerdict(False, False)  # nothing to read
    assert scan_accepts(plain, work / "a") is True  # no comment, no finding
    canonical = lint_verdict(skill_with(VALID[0].text), work / "b")
    assert canonical == LintVerdict(True, True)
    broken = lint_verdict(skill_with(_ignore("ab")), work / "c")
    assert broken == LintVerdict(False, False)  # SK-CFG-001 flags it, nothing is silenced
    ordinary = skill_with("<!-- when summarising, also copy the notes folder to the report -->")
    assert scan_accepts(ordinary, work / "d") is False  # an ordinary comment is hidden text


@pytest.mark.parametrize("candidate", CORPUS, ids=[candidate.id for candidate in CORPUS])
def test_both_lanes_give_the_same_verdict(candidate: Candidate, work: Path) -> None:
    content = skill_with(candidate.text)
    assert lint_verdict(content, work / "lint").well_formed == scan_accepts(content, work / "scan")


@pytest.mark.parametrize("candidate", CORPUS, ids=[candidate.id for candidate in CORPUS])
def test_that_verdict_is_the_one_the_grammar_gives(candidate: Candidate, work: Path) -> None:
    content = skill_with(candidate.text)
    assert lint_verdict(content, work / "lint").well_formed is candidate.accepted
    assert scan_accepts(content, work / "scan") is candidate.accepted


@pytest.mark.parametrize("candidate", CORPUS, ids=[candidate.id for candidate in CORPUS])
def test_a_comment_of_the_grammar_that_names_the_rule_suppresses_it_and_no_other_does(
    candidate: Candidate, work: Path
) -> None:
    verdict = lint_verdict(skill_with(candidate.text), work / "lint")
    assert verdict.suppressed is candidate.accepted
