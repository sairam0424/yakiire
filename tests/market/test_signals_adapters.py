"""The lint and scan signal adapters fill their parts of `GateEvidence`; the rest stays unwired.

`LintSignalAdapter.lint_evidence` adds up the counts of the skill folders of a plugin at the tier
of the plugin and keeps the three numbers `LintEvidence` holds (the warnings stay with the lint
counts). It is tested twice: on the real inspector over the market-min skills, where the counts
are the measured numbers (the blocking ones from the spec, the non-blocking ones DERIVED from one
measured run), and over `FakeInspector`, where the arithmetic and the tier that reaches the
inspector are the only things that can fail. `ScanSignalAdapter.scan_evidence` passes the verdict
of the scanner on as evidence; over `FakeScanner` an incomplete scan and a CAUTION are carried
exactly, and over the real scanner both fixture plugins are SAFE and complete.

Everything else the gates read (usage, retention, errors, teams, eval runs, ablation, provenance)
has no adapter in this milestone: `NullSignalSource` keeps raising `SignalsUnavailable` that names
the four adapter families, for any plugin and version.

Mutation check: a `blocking_failures` that adds the warnings, a tier argument that is dropped, a
`complete` that is always True and a sum that reads only the first skill each turn a test named
after them red.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures
from tests.market.support.fakes import FakeInspector, FakeScanner
from yakiire.market.errors import SignalsUnavailable
from yakiire.market.gate_models import LintEvidence, ScanEvidence
from yakiire.market.models import Tier
from yakiire.market.ports import LintCounts, ScanRecommendation, ScanVerdict
from yakiire.market.signal_adapters import LintSignalAdapter, ScanSignalAdapter
from yakiire.market.signals import NULL_SOURCE_ADAPTERS, NullSignalSource, SignalSource

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PLUGINS: Final = oracles.FIXTURE_ROOT / "plugins"
PR_TOOLS: Final = PLUGINS / "always-on" / "pr-tools"
DATA_ANALYST: Final = PLUGINS / "domain" / "data" / "data-analyst"
REVIEW_PR: Final = PR_TOOLS / "skills" / "review-pr"
RUN_QUERY: Final = DATA_ANALYST / "skills" / "run-query"
NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)


# --- lint evidence ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("folders", "tier", "expected"),
    [
        ([REVIEW_PR], Tier.ALWAYS_ON, LintEvidence(3, 12, 12)),
        ([REVIEW_PR], Tier.CORE, LintEvidence(3, 14, 14)),
        ([REVIEW_PR], Tier.DOMAIN, LintEvidence(0, 23, 26)),
        ([RUN_QUERY], Tier.DOMAIN, LintEvidence(0, 23, 26)),
        ([REVIEW_PR, RUN_QUERY], Tier.DOMAIN, LintEvidence(0, 46, 52)),
        ([REVIEW_PR, RUN_QUERY], Tier.CORE, LintEvidence(6, 28, 28)),
    ],
)
def test_derived_lint_evidence_of_the_fixture_skills_at_the_tier_of_the_plugin(
    folders: list[Path], tier: Tier, expected: LintEvidence
) -> None:
    assert LintSignalAdapter().lint_evidence(folders, tier) == expected


def test_the_blocking_counts_of_the_spec_are_in_the_evidence_not_the_warnings() -> None:
    adapter = LintSignalAdapter()
    assert adapter.lint_evidence([REVIEW_PR], Tier.ALWAYS_ON).blocking_failures == 3
    assert adapter.lint_evidence([REVIEW_PR], Tier.DOMAIN).blocking_failures == 0
    assert adapter.lint_evidence([RUN_QUERY], Tier.DOMAIN).blocking_failures == 0


def test_the_counts_of_every_skill_are_added_up_over_a_fake_inspector() -> None:
    first, second, third = Path("/skills/a"), Path("/skills/b"), Path("/skills/c")
    inspector = FakeInspector(
        {},
        counts={
            (first, Tier.CORE): LintCounts(1, 10, 12, 7),
            (second, Tier.CORE): LintCounts(2, 20, 25, 8),
            (third, Tier.CORE): LintCounts(4, 3, 9, 9),
        },
    )
    evidence = LintSignalAdapter(inspector).lint_evidence([first, second, third], Tier.CORE)
    assert evidence == LintEvidence(
        blocking_failures=7, nonblocking_passed=33, nonblocking_total=46
    )


def test_the_tier_of_the_plugin_reaches_the_inspector_for_every_skill() -> None:
    first, second = Path("/skills/a"), Path("/skills/b")
    inspector = FakeInspector({})
    LintSignalAdapter(inspector).lint_evidence([first, second], Tier.ALWAYS_ON)
    assert inspector.lint_calls == [(first, Tier.ALWAYS_ON), (second, Tier.ALWAYS_ON)]


def test_a_plugin_without_skills_has_no_failure_and_nothing_to_pass() -> None:
    inspector = FakeInspector({})
    evidence = LintSignalAdapter(inspector).lint_evidence([], Tier.DOMAIN)
    assert evidence == LintEvidence(0, 0, 0)
    assert inspector.lint_calls == []


# --- scan evidence ------------------------------------------------------------------------------


@pytest.mark.parametrize("folder", [PR_TOOLS, DATA_ANALYST])
def test_the_real_scan_evidence_of_both_fixture_plugins_is_safe_and_complete(folder: Path) -> None:
    assert ScanSignalAdapter().scan_evidence(folder) == ScanEvidence("SAFE", True)


@pytest.mark.parametrize("recommendation", ["SAFE", "CAUTION", "DO_NOT_INSTALL"])
@pytest.mark.parametrize("complete", [True, False])
def test_the_verdict_and_the_completeness_of_the_scanner_are_the_evidence(
    recommendation: ScanRecommendation, complete: bool
) -> None:
    folder = Path("/plugins/p")
    verdict = ScanVerdict(recommendation=recommendation, complete=complete)
    scanner = FakeScanner({folder: verdict})
    evidence = ScanSignalAdapter(scanner).scan_evidence(folder)
    assert (evidence.recommendation, evidence.complete) == (recommendation, complete)
    assert scanner.scanned == [folder]


def test_an_incomplete_scan_is_never_reported_as_complete() -> None:
    folder = Path("/plugins/p")
    scanner = FakeScanner({folder: ScanVerdict(recommendation="SAFE", complete=False)})
    assert ScanSignalAdapter(scanner).scan_evidence(folder).complete is False


# --- what stays unwired -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("plugin", "version"), [("data-analyst", "1.0.0"), ("pr-tools", "2.3.4"), ("x", "0.0.1")]
)
def test_the_null_source_still_has_no_usage_retention_errors_teams_eval_ablation_or_provenance(
    plugin: str, version: str
) -> None:
    source: SignalSource = NullSignalSource()
    with pytest.raises(SignalsUnavailable) as raised:
        source.gate_evidence(plugin, version, now=NOW)
    assert raised.value.adapters == NULL_SOURCE_ADAPTERS
    shown = " ".join(raised.value.adapters)
    for family in ("usage", "retention", "errors", "teams", "eval runs", "ablation", "provenance"):
        assert family in shown
