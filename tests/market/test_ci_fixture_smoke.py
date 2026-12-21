"""The whole engine on the two fixtures: the 25 registered rules, the real adapters, no network.

What is pinned here (OD-W2-27 B, S02 section 6):

- `all_checks()` holds exactly MK-001..MK-025, sorted, so a rule dropped from the registry fails;
- `market-min` run locally with the real hasher, skill inspector, scanner, MCP finder and the real
  validator wrapper (mode `never`, so no program starts) exits 1 with EXACTLY three MK-007 errors
  (`review-pr` at tier always-on) and three MK-007 warnings (`run-query` at tier domain), and its
  skipped info entries are exactly MK-017 `missing-capability`, MK-018 `not-applicable` and MK-021
  `not-applicable`;
- `market-clean` (the twin of `market-min` whose pinned bytes lint clean) exits 1 with exactly one
  error, MK-016 `.github/CODEOWNERS is missing`, because the fixture has no CODEOWNERS by design;
  with the generated file added (`injections.clean_tree`) it exits 0 with no error, no warning and
  the same three skips;
- the report JSON is byte-stable across two runs and across `jobs` 1 and 4;
- under `--strict-skips` only the `missing-capability` skip becomes an error (MK-017 here), the two
  `not-applicable` entries stay info;
- without an injected MCP finder `market-min` shows one more skip (MK-008 `no-mcp-finder`), so the
  injection is what the three-skip result rests on.

Mutants this module is written to catch: one check removed from the registry, lint at tier domain
only, `not-applicable` counted under strict-skips, an MCP finder that is not injected.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, injections, prworld
from yakiire.market import ci
from yakiire.market.checks import registry
from yakiire.market.ci_model import CiEvent, CiOptions, PullContext
from yakiire.market.report import CiReport, Severity, SkipKind, report_to_json

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

EXPECTED_SKIPS: Final = [
    ("MK-017", SkipKind.MISSING_CAPABILITY.value),
    ("MK-018", SkipKind.NOT_APPLICABLE.value),
    ("MK-021", SkipKind.NOT_APPLICABLE.value),
]
PR_TOOLS: Final = "pr-tools"
DATA_ANALYST: Final = "data-analyst"
DATA_PLUGIN: Final = "plugins/domain/data/data-analyst"
ALL_PLUGINS: Final = CiOptions(all_plugins=True)


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


def _run_min(options: CiOptions = ALL_PLUGINS) -> CiReport:
    return injections.run_full(injections.MIN_ROOT, options=options)


def _run_clean(tmp_path: Path, options: CiOptions = ALL_PLUGINS) -> CiReport:
    return injections.run_full(injections.clean_tree(tmp_path / "tree"), options=options)


# --- the registry ---------------------------------------------------------------------------------


def test_the_registry_holds_exactly_mk_001_to_mk_025_sorted() -> None:
    ids = [check.id for check in registry.all_checks()]

    assert ids == [f"MK-{number:03d}" for number in range(1, 26)]
    assert len(set(ids)) == 25


# --- market-min -----------------------------------------------------------------------------------


def test_market_min_exits_1_with_three_mk_007_errors_on_review_pr_at_always_on() -> None:
    report = _run_min()

    errors = injections.errors_of(report)
    assert ci.ci_exit_code(report) == 1
    assert [(item.id, item.skipped) for item in errors] == [("MK-007", False)] * 3
    assert {item.plugin for item in errors} == {PR_TOOLS}
    assert all(" in pr-tools:review-pr at tier always-on" in item.message for item in errors)
    assert report.summary.errors == 3


def test_market_min_has_three_mk_007_warnings_on_run_query_at_domain() -> None:
    report = _run_min()

    warnings = [item for item in injections.warnings_of(report) if item.plugin == DATA_ANALYST]
    assert [(item.id, item.skipped) for item in warnings] == [("MK-007", False)] * 3
    assert all(" in data-analyst:run-query at tier domain" in item.message for item in warnings)


def test_market_min_review_pr_also_has_the_three_lint_warnings_of_the_m1_oracle() -> None:
    report = _run_min()

    warnings = [item for item in injections.warnings_of(report) if item.plugin == PR_TOOLS]
    assert [(item.id, item.skipped) for item in warnings] == [("MK-007", False)] * 3
    assert all(" in pr-tools:review-pr at tier always-on" in item.message for item in warnings)
    assert report.summary.warnings == 6


def test_market_min_skips_exactly_mk_017_mk_018_and_mk_021_as_info() -> None:
    report = _run_min()

    assert injections.skipped_pairs(report) == EXPECTED_SKIPS
    skipped = [item for item in report.checks if item.skipped]
    assert {item.severity for item in skipped} == {Severity.INFO}


def test_market_min_says_nothing_else_and_every_other_rule_passes() -> None:
    report = _run_min()

    speaking = {item.id for item in report.checks}
    assert speaking == {"MK-007", "MK-017", "MK-018", "MK-021"}
    registered = len(registry.all_checks())
    assert report.summary.passed == registered - len(speaking)
    assert report.plugins_checked == 2


def test_market_min_without_an_injected_mcp_finder_shows_one_more_skip() -> None:
    report = injections.run_full(injections.MIN_ROOT, options=ALL_PLUGINS, mcp_finder=None)

    pairs = injections.skipped_pairs(report)
    assert ("MK-008", SkipKind.MISSING_CAPABILITY.value) in pairs
    assert pairs != EXPECTED_SKIPS
    assert len(pairs) == len(EXPECTED_SKIPS) + 1


# --- market-clean --------------------------------------------------------------------------------


def test_the_pinned_market_clean_has_no_codeowners_and_that_is_its_one_error() -> None:
    report = injections.run_full(injections.CLEAN_ROOT, options=ALL_PLUGINS)

    errors = injections.errors_of(report)
    assert ci.ci_exit_code(report) == 1
    assert [(item.id, item.path) for item in errors] == [("MK-016", ".github/CODEOWNERS")]
    assert errors[0].message == ".github/CODEOWNERS is missing"
    assert injections.warnings_of(report) == []


def test_market_clean_with_its_generated_codeowners_exits_0_and_has_the_same_three_skips(
    tmp_path: Path,
) -> None:
    report = _run_clean(tmp_path)

    assert ci.ci_exit_code(report) == 0
    assert injections.errors_of(report) == []
    assert injections.warnings_of(report) == []
    assert injections.skipped_pairs(report) == EXPECTED_SKIPS
    assert {item.id for item in report.checks} == {"MK-017", "MK-018", "MK-021"}
    assert (report.summary.errors, report.summary.warnings) == (0, 0)
    assert report.summary.passed == len(registry.all_checks()) - len(EXPECTED_SKIPS)
    assert report.plugins_checked == 2


# --- strict skips ---------------------------------------------------------------------------------


def test_strict_skips_turns_only_the_missing_capability_skip_into_an_error(tmp_path: Path) -> None:
    report = _run_clean(tmp_path, CiOptions(all_plugins=True, strict_skips=True))

    errors = injections.errors_of(report)
    assert ci.ci_exit_code(report) == 1
    assert [(item.id, item.skipped, item.skip_kind) for item in errors] == [
        ("MK-017", True, SkipKind.MISSING_CAPABILITY)
    ]
    assert errors[0].message.startswith("strict-skips: ")
    kept = [item for item in report.checks if item.skipped and item.severity is Severity.INFO]
    assert [(item.id, item.skip_kind) for item in kept] == [
        ("MK-018", SkipKind.NOT_APPLICABLE),
        ("MK-021", SkipKind.NOT_APPLICABLE),
    ]
    assert report.summary.errors == 1


# --- byte stability -------------------------------------------------------------------------------


@pytest.mark.parametrize("fixture", ["market-min", "market-clean"])
def test_the_report_json_is_byte_stable_across_runs_and_across_jobs(
    fixture: str, tmp_path: Path
) -> None:
    root = injections.MIN_ROOT if fixture == "market-min" else injections.clean_tree(tmp_path / "t")

    def render(jobs: int) -> str:
        options = CiOptions(all_plugins=True, jobs=jobs)
        return report_to_json(injections.run_full(root, options=options))

    first = render(1)
    assert render(1) == first
    assert render(4) == first


# --- a real pull-request world --------------------------------------------------------------------


@pytest.mark.git
def test_a_pull_request_world_runs_on_real_git_and_is_independent_of_jobs(tmp_path: Path) -> None:
    world = injections.inject(tmp_path, {f"{DATA_PLUGIN}/NOTES.md": b"edited\n"})
    pull = PullContext(repo="acme/skills", number=7, head_sha=world.head, author="octo")

    one = injections.run_world(world, pr=pull, options=CiOptions(jobs=1))
    four = injections.run_world(world, pr=pull, options=CiOptions(jobs=4))

    assert (one.base, one.head, one.event, one.pr) == (
        world.base,
        world.head,
        CiEvent.PULL_REQUEST.value,
        7,
    )
    assert DATA_ANALYST in {item.name for item in one.changed_plugins}
    assert report_to_json(four) == report_to_json(one)
