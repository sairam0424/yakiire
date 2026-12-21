"""The counts of a CI report: errors, warnings and `passed` (contract F).

The literals below are this module's own copy of the contract, not read back from the module.

Mutation check: counting `passed` once per finding instead of once per check id, counting a
skipped check as passed, leaving a strict-skips error out of the error count, or counting
`passed` for an id that is not registered turns the tests named after each of them red.
"""

import random
from collections.abc import Callable
from typing import Final

import pytest

from tests.market.support import fixtures
from yakiire.market import ci_summary, report
from yakiire.market.report import CheckFinding, Severity

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

IDS: Final = ("MK-001", "MK-002", "MK-003")


def _error(check_id: str, message: str = "broken") -> CheckFinding:
    return report.finding(check_id, "error", message, plugin="alpha")


def _warn(check_id: str) -> CheckFinding:
    return report.finding(check_id, "warn", "careful", plugin="alpha")


def _info(check_id: str) -> CheckFinding:
    return report.finding(check_id, "info", "fyi", plugin="alpha")


def _skip(check_id: str, kind: str) -> CheckFinding:
    return report.skipped(check_id, kind, "did not run")


def _counts(findings: list[CheckFinding], ids: tuple[str, ...] = IDS) -> tuple[int, int, int]:
    summary = ci_summary.summarize(findings, check_ids=ids)
    return (summary.errors, summary.warnings, summary.passed)


def test_no_findings_means_every_registered_check_passed() -> None:
    assert _counts([]) == (0, 0, 3)


def test_no_registered_check_means_nothing_passed() -> None:
    assert _counts([_error("MK-001")], ids=()) == (1, 0, 0)


def test_an_error_counts_as_an_error_and_its_check_did_not_pass() -> None:
    assert _counts([_error("MK-001")]) == (1, 0, 2)


def test_a_warning_counts_as_a_warning_and_its_check_did_not_pass() -> None:
    assert _counts([_warn("MK-002")]) == (0, 1, 2)


@pytest.mark.parametrize("kind", ["not-applicable", "missing-capability"])
def test_a_skipped_check_is_not_passed_and_is_neither_an_error_nor_a_warning(kind: str) -> None:
    assert _counts([_skip("MK-003", kind)]) == (0, 0, 2)


def test_an_info_finding_that_is_not_a_skip_keeps_its_check_passed() -> None:
    assert _counts([_info("MK-001"), _info("MK-001")]) == (0, 0, 3)


def test_passed_is_counted_once_per_check_id_not_once_per_finding() -> None:
    findings = [_error("MK-001"), _error("MK-001", "second"), _warn("MK-001"), _error("MK-002")]
    assert _counts(findings) == (3, 1, 1)


def test_a_check_with_an_info_and_an_error_did_not_pass() -> None:
    assert _counts([_info("MK-001"), _error("MK-001")]) == (1, 0, 2)


def test_a_check_listed_twice_passes_once() -> None:
    assert _counts([], ids=("MK-001", "MK-001", "MK-002")) == (0, 0, 2)


def test_a_finding_of_an_unregistered_check_is_counted_but_changes_no_passed() -> None:
    assert _counts([_error("MK-099"), _warn("MK-098")]) == (1, 1, 3)


def test_a_strict_skips_error_counts_as_an_error_and_its_check_did_not_pass() -> None:
    converted = ci_summary.apply_strict_skips([_skip("MK-017", "missing-capability")])
    assert ci_summary.summarize(converted, check_ids=("MK-017", "MK-018")) == report.CiSummary(
        errors=1, warnings=0, passed=1
    )


def test_a_not_applicable_skip_stays_out_of_the_error_count_under_strict_skips() -> None:
    converted = ci_summary.apply_strict_skips([_skip("MK-018", "not-applicable")])
    assert ci_summary.summarize(converted, check_ids=("MK-018",)) == report.CiSummary(
        errors=0, warnings=0, passed=0
    )


def test_the_order_of_the_findings_does_not_change_the_counts() -> None:
    findings = [
        _error("MK-001"),
        _warn("MK-002"),
        _skip("MK-003", "not-applicable"),
        _info("MK-001"),
        _error("MK-002"),
    ]
    expected = _counts(findings)
    rng = random.Random(20261221)
    for _ in range(10):
        shuffled = list(findings)
        rng.shuffle(shuffled)
        assert _counts(shuffled) == expected


def test_findings_may_come_from_any_iterable() -> None:
    summary = ci_summary.summarize(
        (_error(check_id) for check_id in ("MK-001", "MK-002")), check_ids=iter(IDS)
    )
    assert (summary.errors, summary.warnings, summary.passed) == (2, 0, 1)


def test_the_ids_as_one_text_are_refused_so_a_string_is_not_read_as_characters() -> None:
    with pytest.raises(TypeError, match="check_ids"):
        ci_summary.summarize([], check_ids="MK-001")


def test_the_summary_is_accepted_by_a_report_that_counts_the_same_findings() -> None:
    findings = (_error("MK-001"), _warn("MK-002"), _skip("MK-003", "missing-capability"))
    summary = ci_summary.summarize(findings, check_ids=IDS)
    built = report.CiReport(
        schema=report.CI_SCHEMA,
        base=None,
        head="HEAD",
        event="local",
        pr=None,
        changed_plugins=(),
        checks=report.sort_findings(findings),
        summary=summary,
        plugins_checked=0,
    )
    assert built.summary == report.CiSummary(errors=1, warnings=1, passed=0)


@pytest.mark.parametrize(
    "make",
    [_error, _warn, _info, lambda check_id: _skip(check_id, "missing-capability")],
    ids=["error", "warn", "info", "skip"],
)
def test_summarize_never_changes_its_arguments(make: Callable[[str], CheckFinding]) -> None:
    findings = [make("MK-001")]
    before = list(findings)
    ci_summary.summarize(findings, check_ids=IDS)
    assert findings == before


def test_severity_names_are_the_ones_the_summary_counts() -> None:
    assert [severity.value for severity in Severity] == ["error", "warn", "info"]
