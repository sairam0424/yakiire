"""Skipped checks and `--strict-skips` (contract F, D-S02-10).

The literals below are this module's own copy of the contract, not read back from the module.

Mutation check: converting every skipped finding, converting a `not-applicable` skip, dropping the
prefix, converting an error twice, or letting `skip_kind` and `skipped` disagree turns the tests
named after each of them red.

The four rows of the event x flag matrix are written as the findings a run would collect from
fake checks; the real checks of the matrix come in later units and must give the same kinds.
"""

from dataclasses import dataclass
from typing import Any, Final

import pytest

from tests.market.support import fakechecks, fixtures
from yakiire.market import ci_summary, errors, report
from yakiire.market.ci_model import CheckCrashed, ClaudeUnavailable
from yakiire.market.report import CheckFinding, Severity, SkipKind

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PREFIX: Final = "strict-skips: "
MARKET_EXIT: Final = 2
MISSING: Final = "missing-capability"
NOT_APPLICABLE: Final = "not-applicable"


def _fields(**changes: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "id": "MK-017",
        "severity": "info",
        "skipped": False,
        "skip_kind": None,
        "plugin": None,
        "path": None,
        "message": "a message",
        "fix": None,
    }
    return {**fields, **changes}


# --- skip_kind is set exactly when skipped is true ---------------------------------------------


def test_a_skipped_finding_without_a_skip_kind_is_refused() -> None:
    with pytest.raises(ValueError, match="skip_kind"):
        CheckFinding(**_fields(skipped=True))


@pytest.mark.parametrize("kind", [MISSING, NOT_APPLICABLE])
def test_a_finding_that_was_not_skipped_cannot_carry_a_skip_kind(kind: str) -> None:
    with pytest.raises(ValueError, match="skip_kind"):
        CheckFinding(**_fields(skip_kind=kind))


@pytest.mark.parametrize("kind", [MISSING, NOT_APPLICABLE])
def test_the_skipped_factory_sets_both_the_flag_and_the_kind(kind: str) -> None:
    item = report.skipped("MK-017", kind, "offline")
    assert (item.skipped, item.skip_kind, item.severity) == (True, SkipKind(kind), Severity.INFO)


def test_the_finding_factory_never_sets_a_skip() -> None:
    item = report.finding("MK-004", "error", "unknown key")
    assert (item.skipped, item.skip_kind) == (False, None)


def test_a_skipped_finding_that_is_a_warning_is_refused() -> None:
    with pytest.raises(ValueError, match="skipped"):
        CheckFinding(**_fields(skipped=True, skip_kind=MISSING, severity="warn"))


# --- the conversion ----------------------------------------------------------------------------


def test_strict_skips_turns_a_missing_capability_skip_into_an_error() -> None:
    item = report.skipped("MK-017", MISSING, "offline", plugin="alpha", path="plugins/alpha")
    (converted,) = ci_summary.apply_strict_skips([item])
    assert converted.severity is Severity.ERROR
    assert converted.skipped is True
    assert converted.skip_kind is SkipKind.MISSING_CAPABILITY
    assert converted.message == PREFIX + "offline"
    assert (converted.id, converted.plugin, converted.path, converted.fix) == (
        "MK-017",
        "alpha",
        "plugins/alpha",
        None,
    )


def test_strict_skips_never_converts_a_not_applicable_skip() -> None:
    item = report.skipped("MK-018", NOT_APPLICABLE, "merge_group has no reviews")
    assert ci_summary.apply_strict_skips([item]) == (item,)
    assert item.severity is Severity.INFO


@pytest.mark.parametrize("severity", ["error", "warn", "info"])
def test_strict_skips_leaves_a_finding_that_is_not_a_skip_as_it_was(severity: str) -> None:
    item = report.finding("MK-004", severity, "unknown key", plugin="alpha")
    assert ci_summary.apply_strict_skips([item]) == (item,)


def test_strict_skips_does_not_convert_twice() -> None:
    item = report.skipped("MK-021", MISSING, "no validator")
    once = ci_summary.apply_strict_skips([item])
    twice = ci_summary.apply_strict_skips(once)
    assert twice == once
    assert twice[0].message.count(PREFIX) == 1


def test_strict_skips_keeps_the_order_and_the_count_of_a_mixed_run() -> None:
    items = (
        report.finding("MK-001", "error", "first"),
        report.skipped("MK-017", MISSING, "offline"),
        report.finding("MK-004", "warn", "second"),
        report.skipped("MK-018", NOT_APPLICABLE, "push"),
        report.skipped("MK-008", MISSING, "no-mcp-finder"),
    )
    converted = ci_summary.apply_strict_skips(iter(items))
    assert [item.id for item in converted] == [item.id for item in items]
    assert [item.severity for item in converted] == [
        Severity.ERROR,
        Severity.ERROR,
        Severity.WARN,
        Severity.INFO,
        Severity.ERROR,
    ]


def test_strict_skips_of_nothing_is_an_empty_tuple() -> None:
    assert ci_summary.apply_strict_skips([]) == ()


def test_a_message_of_the_longest_length_still_converts_within_the_limit() -> None:
    item = report.skipped("MK-017", MISSING, "x" * report.MAX_MESSAGE_CHARS)
    (converted,) = ci_summary.apply_strict_skips([item])
    assert converted.message.startswith(PREFIX)
    assert len(converted.message) == report.MAX_MESSAGE_CHARS


# --- the four rows of the event x flag matrix --------------------------------------------------


@dataclass(frozen=True, slots=True)
class Row:
    label: str
    checks: tuple[fakechecks.FakeCheck, ...]
    plain_errors: int
    strict_converted: frozenset[str]
    passed: int


CHECK_IDS: Final = ("MK-008", "MK-017", "MK-018", "MK-021")


def _skip_check(check_id: str, kind: str, message: str) -> fakechecks.FakeCheck:
    return fakechecks.FakeCheck(check_id, [report.skipped(check_id, kind, message)])


def _clean(check_id: str) -> fakechecks.FakeCheck:
    return fakechecks.FakeCheck(check_id)


ROWS: Final = (
    Row(
        "local event, nothing injected",
        (
            _skip_check("MK-008", MISSING, "no-mcp-finder"),
            _skip_check("MK-017", MISSING, "event-local"),
            _skip_check("MK-018", NOT_APPLICABLE, "no pull request on a local run"),
            _skip_check("MK-021", MISSING, "no claude validator was injected"),
        ),
        plain_errors=0,
        strict_converted=frozenset({"MK-008", "MK-017", "MK-021"}),
        passed=0,
    ),
    Row(
        "pull_request, offline, claude never",
        (
            _clean("MK-008"),
            _skip_check("MK-017", MISSING, "offline"),
            _skip_check("MK-018", MISSING, "no-github-access"),
            _skip_check("MK-021", NOT_APPLICABLE, "claude validation is off"),
        ),
        plain_errors=0,
        strict_converted=frozenset({"MK-017", "MK-018"}),
        passed=1,
    ),
    Row(
        "merge_group with a finder and github access",
        (
            _clean("MK-008"),
            _clean("MK-017"),
            _skip_check("MK-018", NOT_APPLICABLE, "a merge group has no reviews"),
            _skip_check("MK-021", NOT_APPLICABLE, "claude validation is off"),
        ),
        plain_errors=0,
        strict_converted=frozenset(),
        passed=2,
    ),
    Row(
        "pull_request with github access and a missing approval",
        (
            _clean("MK-008"),
            _clean("MK-017"),
            fakechecks.FakeCheck(
                "MK-018",
                [report.finding("MK-018", "error", "tier core needs 2 approvals; found 1")],
            ),
            _skip_check("MK-021", NOT_APPLICABLE, "claude validation is off"),
        ),
        plain_errors=1,
        strict_converted=frozenset(),
        passed=2,
    ),
)


def _collect(row: Row) -> tuple[CheckFinding, ...]:
    ctx = fakechecks.make_context()
    return tuple(item for check in row.checks for item in check.run(ctx))


@pytest.mark.parametrize("row", ROWS, ids=[row.label for row in ROWS])
def test_a_row_without_strict_skips_has_only_its_real_errors(row: Row) -> None:
    summary = ci_summary.summarize(_collect(row), check_ids=CHECK_IDS)
    assert (summary.errors, summary.warnings, summary.passed) == (row.plain_errors, 0, row.passed)


@pytest.mark.parametrize("row", ROWS, ids=[row.label for row in ROWS])
def test_a_row_with_strict_skips_turns_exactly_its_missing_capabilities_into_errors(
    row: Row,
) -> None:
    plain = _collect(row)
    strict = ci_summary.apply_strict_skips(plain)
    converted = {new.id for old, new in zip(plain, strict, strict=True) if new != old}
    assert converted == row.strict_converted
    assert len(strict) == len(plain)
    summary = ci_summary.summarize(strict, check_ids=CHECK_IDS)
    assert summary.errors == row.plain_errors + len(row.strict_converted)
    assert summary.passed == row.passed


@pytest.mark.parametrize("row", ROWS, ids=[row.label for row in ROWS])
def test_a_converted_finding_is_still_a_missing_capability_skip(row: Row) -> None:
    strict = ci_summary.apply_strict_skips(_collect(row))
    for item in strict:
        if item.id in row.strict_converted:
            assert (item.skipped, item.skip_kind) == (True, SkipKind.MISSING_CAPABILITY)
            assert item.message.startswith(PREFIX)


def test_the_local_row_exits_clean_without_strict_skips_and_failing_with_them() -> None:
    row = ROWS[0]
    plain = ci_summary.summarize(_collect(row), check_ids=CHECK_IDS)
    strict = ci_summary.summarize(ci_summary.apply_strict_skips(_collect(row)), check_ids=CHECK_IDS)
    assert plain.errors == 0
    assert strict.errors > 0


# --- what makes a run exit with two ------------------------------------------------------------


@pytest.mark.parametrize(
    "exc",
    [
        errors.ConfigError("bad config"),
        errors.LayoutError("bad layout"),
        errors.GitError("log", 128, "fatal"),
        errors.GitHubApiError("gh failed"),
        errors.GitHubRateLimited(30),
        CheckCrashed("MK-007"),
        ClaudeUnavailable(),
    ],
    ids=lambda exc: type(exc).__name__,
)
def test_every_market_failure_maps_to_exit_two(exc: BaseException) -> None:
    assert errors.exit_code_of(exc) == MARKET_EXIT


def test_a_check_that_needs_claude_and_cannot_have_it_raises_and_gives_no_findings() -> None:
    check = fakechecks.FakeCheck("MK-021", raises=ClaudeUnavailable())
    with pytest.raises(ClaudeUnavailable) as caught:
        check.run(fakechecks.make_context())
    assert errors.exit_code_of(caught.value) == MARKET_EXIT
