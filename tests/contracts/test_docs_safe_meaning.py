"""What a clean result says: `SAFE` and a lint `gate PASS` do not mean that nothing was found.

A skill whose frontmatter allows `Bash` is scanned as `SAFE` (a `scan_status` of `pass`, the score
8) with a medium finding listed under it, and the fixture skill of the README passes the lint gate
with three warnings. So the three documents must say what the real runs show: a `gate PASS` means
that no finding blocks at the tier, `SAFE` is the band of a score of 0 to 20, and findings can sit
under either. The band excludes a high finding (at least 21) and a critical one (at least 51),
which the score module sets. An earlier wording said that both mean "nothing was found"; the
tests at the end keep that sentence out of every document.

Each real run builds its skill folder in `tmp_path`, so nothing here depends on a committed fixture
except the one skill that the README itself names.
"""

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.test_docs_ledger_truth import N_SCAN_RULES
from tests.contracts.test_docs_support import (
    Claim,
    missing_claims,
    read_doc,
    read_docs,
    run_in_repo,
    squash,
)
from tests.security.score_helpers import raw
from yakiire.security.models import Recommendation, Severity
from yakiire.security.score import (
    CAUTION_MAX,
    MIN_WITH_CRITICAL,
    MIN_WITH_HIGH,
    SAFE_MAX,
    band,
    score_findings,
)

README: Final = "README.md"
CHANGELOG: Final = "CHANGELOG.md"
SECURITY: Final = "SECURITY.md"
DOCUMENTS: Final = (README, CHANGELOG, SECURITY)
PLUG_SKILL: Final = "tests/fixtures/skills/plug-skill"
SHELL_SKILL: Final = (
    "---\n"
    "name: demo\n"
    "description: Use when the user asks for the demo skill. Replies with a fixed marker.\n"
    "allowed-tools: Bash\n"
    "---\n\n"
    "# Demo\n\n"
    "1. Reply with the text DEMO and nothing else.\n"
)
UNSURE: Final = 0.01


@dataclass(frozen=True, slots=True)
class FalseSentence:
    """A pattern for a wording that said a clean result means nothing was found, with the old
    wording it was written from and the corrected wording it must let through."""

    pattern: str
    old: str
    corrected: str


FALSE_SENTENCES: Final = (
    FalseSentence(
        r"(?<!not )means? that the \d+ rules found nothing",
        "A `SAFE` result means that the 36 rules found nothing in what they could read.",
        "It does not mean that the 36 rules found nothing: findings can be listed under it.",
    ),
    FalseSentence(
        r"no static finding",
        "found nothing in what they could read: no static finding. It does not mean",
        "findings can be listed under it, so read the findings, not only the band.",
    ),
    FalseSentence(
        r"(?<!not )means? that nothing was found",
        "and a lint `gate PASS` mean that nothing was found. They do not mean",
        "and a lint `gate PASS` do not mean that nothing was found.",
    ),
    FalseSentence(
        r"(?<!not )means? no finding\b",
        "A `gate PASS` or a `SAFE` result means no finding, not that the skill is safe.",
        "A `gate PASS` means that no finding blocks at your tier.",
    ),
)


@dataclass(frozen=True, slots=True, eq=False)
class ShellScan:
    """The `risk_assessment` and the `issues` of the report of the skill that allows `Bash`."""

    assessment: Mapping[str, object]
    issues: Sequence[Mapping[str, object]]


def _scan_shell_skill(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> ShellScan:
    folder = tmp_path / "shell-skill"
    folder.mkdir()
    (folder / "SKILL.md").write_text(SHELL_SKILL, encoding="utf-8")
    printed = run_in_repo(monkeypatch, tmp_path, "scan", "skill", str(folder), "--json")
    assert printed.exit_code == 0, printed.stderr
    report = json.loads(printed.stdout.splitlines()[0])
    assessment, issues = report["risk_assessment"], report["issues"]
    assert isinstance(assessment, dict) and isinstance(issues, list)
    return ShellScan(assessment, issues)


def test_a_skill_that_allows_bash_is_safe_and_still_lists_a_medium_finding(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scan = _scan_shell_skill(monkeypatch, tmp_path)
    assessment = scan.assessment
    assert assessment["recommendation"] == Recommendation.SAFE.value
    assert assessment["scan_status"] == "pass"
    assert assessment["max_issue_severity"] == Severity.MEDIUM.value
    score = assessment["score"]
    assert isinstance(score, int) and score <= SAFE_MAX
    assert len(scan.issues) == 1
    assert scan.issues[0]["rule_id"] == "SCAN-PERM-001" and scan.issues[0]["suppressed"] is False


def test_the_safe_band_ends_at_the_score_the_documents_name() -> None:
    assert band(0).recommendation is Recommendation.SAFE
    assert band(SAFE_MAX).recommendation is Recommendation.SAFE
    assert band(SAFE_MAX + 1).recommendation is Recommendation.CAUTION


def test_a_high_finding_alone_is_out_of_the_safe_band_however_unsure_the_rule_is() -> None:
    scored = score_findings([raw(severity=Severity.HIGH, confidence=UNSURE, executable=False)])
    assert scored.score == MIN_WITH_HIGH > SAFE_MAX
    assert scored.band == band(MIN_WITH_HIGH)
    assert scored.band.recommendation is Recommendation.CAUTION


def test_a_critical_finding_alone_is_out_of_the_caution_band_however_unsure_the_rule_is() -> None:
    scored = score_findings([raw(severity=Severity.CRITICAL, confidence=UNSURE, executable=False)])
    assert scored.score == MIN_WITH_CRITICAL > CAUTION_MAX
    assert scored.band.recommendation is Recommendation.DO_NOT_INSTALL


def test_a_medium_and_a_low_finding_can_share_the_safe_band() -> None:
    both = [
        raw("SCAN-PERM-001", Severity.MEDIUM, 0.8, executable=False),
        raw("SCAN-NET-001", Severity.LOW, 0.5, executable=False),
    ]
    scored = score_findings(both)
    assert len(scored.findings) == 2 and scored.score <= SAFE_MAX
    assert scored.band.recommendation is Recommendation.SAFE


def test_the_fixture_skill_of_the_readme_passes_the_lint_gate_with_three_warnings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    printed = run_in_repo(monkeypatch, tmp_path, "lint", "check", PLUG_SKILL, "--json")
    assert printed.exit_code == 0, printed.stderr
    summary = json.loads(printed.stdout)["skills"][0]["summary"]
    assert (summary["gate"], summary["blocking"], summary["warnings"]) == ("pass", 0, 3)


def test_the_documents_say_what_the_real_runs_show(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    issue = _scan_shell_skill(monkeypatch, tmp_path).issues[0]
    severity, rule = issue["severity"], issue["rule_id"]
    claims = (
        Claim(README, f"a score of 0 to {SAFE_MAX}, and a `scan_status` of `pass`", "SAFE band"),
        Claim(
            README,
            f"does not mean that the {N_SCAN_RULES} rules found nothing: findings can be listed",
            "SAFE can list findings",
        ),
        Claim(
            README,
            f"is `SAFE` with the {severity} finding `{rule}`",
            "the real example of a SAFE result with a finding",
        ),
        Claim(
            README,
            f"a high finding puts the score at {MIN_WITH_HIGH} or more and a critical finding at "
            f"{MIN_WITH_CRITICAL} or more, so those two are never listed under `SAFE`",
            "what the band excludes",
        ),
        Claim(
            README,
            "A `gate PASS` means that no finding blocks at your tier and a `SAFE` result that no "
            "high or critical finding was found; both can list other findings",
            "the limits list",
        ),
        Claim(
            SECURITY,
            "do not mean that nothing was found. A `gate PASS` means that no finding blocks at "
            "the tier you asked for, and the warnings that do not block are still printed",
            "what a clean result means",
        ),
        Claim(
            SECURITY,
            f"`SAFE` is a score of {SAFE_MAX} or less, and `pass` adds that the scan was "
            "complete: a medium or a low finding can sit inside that band, but a high finding "
            f"(a score of {MIN_WITH_HIGH} or more) or a critical finding ({MIN_WITH_CRITICAL} or "
            "more) never can",
            "what the band holds",
        ),
        Claim(
            CHANGELOG,
            f"a gate PASS means that no finding blocks, and SAFE means a score of {SAFE_MAX} or "
            "less: both can list findings, and neither says that a skill is safe",
            "the changelog sentence",
        ),
    )
    assert not missing_claims(claims, read_docs(*DOCUMENTS))


@pytest.mark.parametrize("name", DOCUMENTS)
@pytest.mark.parametrize("false", FALSE_SENTENCES, ids=lambda each: each.pattern)
def test_no_document_says_that_a_clean_result_means_that_nothing_was_found(
    name: str, false: FalseSentence
) -> None:
    text = squash(read_doc(name))
    assert re.search(false.pattern, text, re.IGNORECASE) is None, f"{name}: {false.pattern}"


@pytest.mark.parametrize("false", FALSE_SENTENCES, ids=lambda each: each.pattern)
def test_each_pattern_finds_the_wording_it_was_written_from_and_lets_the_corrected_one_pass(
    false: FalseSentence,
) -> None:
    assert re.search(false.pattern, false.old, re.IGNORECASE) is not None
    assert re.search(false.pattern, false.corrected, re.IGNORECASE) is None
