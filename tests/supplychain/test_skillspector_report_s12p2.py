"""S12 contract section 11: how `run_skillspector` reads the report the scanner wrote.

The report is untrusted. A real stand-in executable (see `skillspector_support`) writes whatever
bytes a test gives, so the file goes through the whole path: `core.proc`, the 2 MiB bounded read of
`core.safeio`, the JSON parse and the checks. Pinned tokens: a report that cannot be read as a JSON
object, a link, a file over 2 MiB, a missing or non-boolean `execution_successful`,
`analysis_completeness.is_complete` or `metadata.llm_requested`, a missing section or an unknown
recommendation are `skillspector_report_invalid`; an explicit false `execution_successful` or
`is_complete` is `skillspector_incomplete`; a true `llm_requested` is `skillspector_llm_used` (and
wins over `incomplete`). A valid report maps the recommendation, score, severity and version, keeps
at most 200 issues, and every text of an issue comes back redacted and display-safe, cut to the
seam's limits; a file name that is absolute or climbs with `..` is withheld; an unknown severity is
`info`, a negative or odd line is 0. The code under test is imported inside the test bodies, so that
each test fails on its own while it is absent.
"""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from tests.supplychain.test_skillspector_run_s12p2 import (
    MISSING,
    REPORT_LIMIT,
    good_report,
    issue,
    verdict_for,
)

if TYPE_CHECKING:
    from yakiire.security.extension import ExternalIssue

INVALID = "skillspector_report_invalid"
INCOMPLETE = "skillspector_incomplete"
LLM_USED = "skillspector_llm_used"
WITHHELD = "(path withheld)"
MAX_ISSUES = 200
MAX_MESSAGE = 2000
MAX_RULE = 80
MAX_VERSION = 64
NESTING_DEPTH = 100_000
LONG_VERSION = ("2.13.1+" + ".".join(["build"] * 12))[: MAX_VERSION + 1]


def _aws_key() -> str:
    return "AKIA" + "".join(chr(code) for code in range(ord("A"), ord("A") + 16))


def _github_token() -> str:
    return "gh" + "p_" + "0123456789" + "abcdefghijklmnopqrstuvwxyz"


def _without(report: Mapping[str, object], key: str) -> dict[str, object]:
    return {name: value for name, value in report.items() if name != key}


def _only_issue(tmp_path: Path, found: dict[str, object]) -> "ExternalIssue":
    verdict = verdict_for(tmp_path, good_report(issues=[found]))
    assert verdict.status == "ok"
    assert len(verdict.issues) == 1
    return verdict.issues[0]


INVALID_BODIES: dict[str, bytes] = {
    "not json": b"{not json",
    "a json list": b"[]",
    "a json string": b'"x"',
    "an empty file": b"",
    "not utf-8": b"\xff\xfe{}",
    "a nul byte": b'{"a": 1}\x00',
    "nesting too deep": b"[" * NESTING_DEPTH + b"]" * NESTING_DEPTH,
}

INVALID_REPORTS: dict[str, dict[str, object]] = {
    "execution_successful missing": good_report(successful=MISSING),
    "execution_successful not a boolean": good_report(successful="yes"),
    "is_complete missing": good_report(complete=MISSING),
    "is_complete not a boolean": good_report(complete=1),
    "llm_requested missing": good_report(llm_requested=MISSING),
    "llm_requested not a boolean": good_report(llm_requested="no"),
    "unknown recommendation": good_report(recommendation="MAYBE"),
    "lower case recommendation": good_report(recommendation="safe"),
    "recommendation a list": good_report(recommendation=["SAFE"]),
    "recommendation missing": good_report(recommendation=MISSING),
    "risk_assessment missing": _without(good_report(), "risk_assessment"),
    "metadata missing": _without(good_report(), "metadata"),
    "analysis_completeness missing": _without(good_report(), "analysis_completeness"),
    "risk_assessment not an object": {**good_report(), "risk_assessment": "SAFE"},
}


@pytest.mark.parametrize("body", list(INVALID_BODIES.values()), ids=list(INVALID_BODIES))
def test_a_report_that_cannot_be_read_as_a_json_object_is_invalid(
    tmp_path: Path, body: bytes
) -> None:
    verdict = verdict_for(tmp_path, body)
    assert (verdict.status, verdict.reason) == ("error", INVALID)


@pytest.mark.parametrize("report", list(INVALID_REPORTS.values()), ids=list(INVALID_REPORTS))
def test_a_report_that_lacks_what_is_checked_is_invalid(
    tmp_path: Path, report: dict[str, object]
) -> None:
    verdict = verdict_for(tmp_path, report)
    assert (verdict.status, verdict.reason) == ("error", INVALID)


def test_no_report_at_all_is_invalid(tmp_path: Path) -> None:
    verdict = verdict_for(tmp_path, None)
    assert (verdict.status, verdict.reason) == ("error", INVALID)


def test_a_report_that_is_a_symbolic_link_is_invalid(tmp_path: Path) -> None:
    real = tmp_path / "real.json"
    real.write_text(json.dumps(good_report()), encoding="utf-8")
    verdict = verdict_for(tmp_path, mode="symlink", link_to=real)
    assert (verdict.status, verdict.reason) == ("error", INVALID)


def test_a_report_over_two_mebibytes_is_invalid(tmp_path: Path) -> None:
    verdict = verdict_for(tmp_path, good_report(), pad_to=REPORT_LIMIT + 1)
    assert (verdict.status, verdict.reason) == ("error", INVALID)


def test_a_report_of_exactly_two_mebibytes_is_read(tmp_path: Path) -> None:
    verdict = verdict_for(tmp_path, good_report(), pad_to=REPORT_LIMIT)
    assert (verdict.status, verdict.reason) == ("ok", None)


@pytest.mark.parametrize(
    "report",
    [good_report(successful=False), good_report(complete=False)],
    ids=["execution_successful false", "is_complete false"],
)
def test_a_run_that_says_it_was_not_complete_is_incomplete(
    tmp_path: Path, report: dict[str, object]
) -> None:
    verdict = verdict_for(tmp_path, report)
    assert (verdict.status, verdict.reason) == ("error", INCOMPLETE)


@pytest.mark.parametrize(
    "report",
    [good_report(llm_requested=True), good_report(llm_requested=True, complete=False)],
    ids=["llm_requested true", "llm_requested true and incomplete"],
)
def test_a_report_that_says_a_model_was_asked_is_llm_used(
    tmp_path: Path, report: dict[str, object]
) -> None:
    verdict = verdict_for(tmp_path, report)
    assert (verdict.status, verdict.reason) == ("error", LLM_USED)


def test_a_valid_report_maps_to_the_verdict(tmp_path: Path) -> None:
    issues = [
        issue(rule_id="P1", severity="HIGH", finding="Prompt Injection", start_line=3),
        issue(
            rule_id="YR4",
            severity="CRITICAL",
            finding="YARA Match",
            file="scripts/a.sh",
            start_line=10,
        ),
    ]
    report = good_report(
        recommendation="DO_NOT_INSTALL", score=94, severity="CRITICAL", issues=issues
    )
    verdict = verdict_for(tmp_path, report, exit_code=1)
    assert (verdict.status, verdict.reason, verdict.exit) == ("ok", None, 1)
    assert (verdict.recommendation, verdict.score, verdict.severity) == (
        "DO_NOT_INSTALL",
        94,
        "critical",
    )
    assert verdict.version == "2.13.1"
    assert [(i.rule, i.severity, i.file, i.line, i.message) for i in verdict.issues] == [
        ("P1", "high", "SKILL.md", 3, "Prompt Injection"),
        ("YR4", "critical", "scripts/a.sh", 10, "YARA Match"),
    ]


def test_at_most_two_hundred_issues_are_kept_in_report_order(tmp_path: Path) -> None:
    many = [issue(rule_id=f"R{number}") for number in range(MAX_ISSUES + 50)]
    verdict = verdict_for(tmp_path, good_report(issues=many))
    assert [found.rule for found in verdict.issues] == [f"R{n}" for n in range(MAX_ISSUES)]


def test_what_is_not_an_issue_object_is_skipped_and_a_missing_id_is_unknown(
    tmp_path: Path,
) -> None:
    mixed = ["text", 3, None, [], issue(with_location=False), issue(rule_id=MISSING)]
    verdict = verdict_for(tmp_path, good_report(issues=mixed))
    assert [(i.rule, i.file, i.line) for i in verdict.issues] == [
        ("P1", "", 0),
        ("unknown", "SKILL.md", 3),
    ]


@pytest.mark.parametrize("issues", ["nope", {"a": 1}, 5, None, MISSING], ids=str)
def test_issues_that_are_not_a_list_are_no_issues(tmp_path: Path, issues: object) -> None:
    verdict = verdict_for(tmp_path, good_report(issues=issues))
    assert (verdict.status, verdict.issues) == ("ok", ())


def test_text_from_the_report_is_redacted_and_display_safe(tmp_path: Path) -> None:
    from yakiire.security.extension import is_display_safe

    message = (
        f"before \x1b[31mred\x1b[0m \u202eevil\u202c\nbreak "
        f"{_aws_key()} and {_github_token()} after"
    )
    found = _only_issue(tmp_path, issue(finding=message, rule_id="A\x1bB", file="a\nb.md"))
    for text in (found.rule, found.file, found.message):
        assert is_display_safe(text)
    assert _aws_key() not in found.message
    assert _github_token() not in found.message
    assert "\\x1b" in found.message
    assert "\\u202e" in found.message
    assert "\\n" in found.message
    assert (found.rule, found.file) == ("A\\x1bB", "a\\nb.md")


def test_a_message_that_grows_when_its_escapes_are_shown_is_still_cut_to_the_limit(
    tmp_path: Path,
) -> None:
    from yakiire.security.extension import is_display_safe

    found = _only_issue(tmp_path, issue(finding="\x1b" * MAX_MESSAGE))
    assert len(found.message) == MAX_MESSAGE
    assert found.message.startswith("\\x1b")
    assert is_display_safe(found.message)


def test_a_long_message_and_a_long_rule_are_cut(tmp_path: Path) -> None:
    found = _only_issue(tmp_path, issue(finding="word " * 800, rule_id="r" * 200))
    assert found.message == ("word " * 800)[:MAX_MESSAGE]
    assert found.rule == "r" * MAX_RULE


@pytest.mark.parametrize(
    "name",
    [
        "/etc/passwd",
        "/",
        "../x",
        "..",
        "a/../../b",
        "x/..",
        "C:\\Users\\x",
        "c:/x",
        "\\\\srv\\share",
    ],
)
def test_a_file_that_is_absolute_or_climbs_is_withheld(tmp_path: Path, name: str) -> None:
    assert _only_issue(tmp_path, issue(file=name)).file == WITHHELD


@pytest.mark.parametrize("name", ["SKILL.md", "scripts/run.sh", "a..b/c", "docs/..hidden", ""])
def test_a_relative_file_is_kept(tmp_path: Path, name: str) -> None:
    assert _only_issue(tmp_path, issue(file=name)).file == name


@pytest.mark.parametrize(
    ("given", "expected"),
    [(7, 7), (0, 0), (-3, 0), ("5", 0), (True, 0), (3.0, 0), (None, 0), (MISSING, 0)],
    ids=str,
)
def test_the_line_of_an_issue_is_a_whole_number_or_zero(
    tmp_path: Path, given: object, expected: int
) -> None:
    assert _only_issue(tmp_path, issue(start_line=given)).line == expected


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("HIGH", "high"),
        ("critical", "critical"),
        ("Medium", "medium"),
        ("LOW", "low"),
        ("INFO", "info"),
        ("WEIRD", "info"),
        ("", "info"),
        (5, "info"),
        (None, "info"),
        (MISSING, "info"),
    ],
    ids=str,
)
def test_the_severity_of_an_issue_is_one_of_the_five_or_info(
    tmp_path: Path, given: object, expected: str
) -> None:
    assert _only_issue(tmp_path, issue(severity=given)).severity == expected


@pytest.mark.parametrize(
    ("given", "expected"),
    [("CRITICAL", "critical"), ("low", "low"), ("WEIRD", None), (5, None), (MISSING, None)],
    ids=str,
)
def test_the_severity_of_the_verdict_is_one_of_the_five_or_none(
    tmp_path: Path, given: object, expected: str | None
) -> None:
    assert verdict_for(tmp_path, good_report(severity=given)).severity == expected


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (0, 0),
        (94, 94),
        (94.0, 94),
        (94.5, None),
        (-1, None),
        ("94", None),
        (True, None),
        (None, None),
        (float("inf"), None),
        (MISSING, None),
    ],
    ids=str,
)
def test_the_score_is_a_whole_number_of_at_least_zero_or_none(
    tmp_path: Path, given: object, expected: int | None
) -> None:
    assert verdict_for(tmp_path, good_report(score=given)).score == expected


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("2.13.1", "2.13.1"),
        (LONG_VERSION, LONG_VERSION[:MAX_VERSION]),
        ("2.1\x1b[0m", "2.1\\x1b[0m"),
        ("", None),
        (5, None),
        (MISSING, None),
    ],
    ids=["plain", "65 characters", "escape", "empty", "number", "missing"],
)
def test_the_version_is_scrubbed_cut_to_64_or_none(
    tmp_path: Path, given: object, expected: str | None
) -> None:
    assert verdict_for(tmp_path, good_report(version=given)).version == expected
