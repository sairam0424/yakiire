"""The real adapters behind the inspector and scanner ports, on the market-min fixture.

The numbers are the outcomes measured on the fixture in wave 1 and named by the spec of the
lint and scan ports: `review-pr` is linted at its own tier and fails three blocking workflow rules
(SK-WF-001, SK-WF-002, SK-WF-003) at `always-on` and at `core`, passes them as three warnings at
`domain`; `run-query` at `domain` has no blocking failure and the same three warnings; the scan of
both plugins is SAFE and complete. The counts of the non-blocking rules (passed and applicable)
are DERIVED from one measured run: they follow the S01 rule set, not a line of the spec, and are
named that way in the tests that pin them.

`inspect` is checked against the fixture (the five lines of each SKILL.md, the Stage 1 fields),
against the core `count_lines` of the decoded text, and on a one-mebibyte SKILL.md whose body is
not UTF-8, which only a reader that never decodes the body can measure. `scanner_verdict` is
tested through result stubs because the three real outcomes are SAFE: every recommendation, an
incomplete scan and the values that are not known are covered there.

Mutation check: linting at `domain` whatever the tier argument is, a `blocking_failures` that
counts warnings, a `complete` that is always True, an inspector that decodes the whole body for
its line count, and a table that maps CAUTION to SAFE each turn a test named after them red.
"""

import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.core.lint.engine import lint_paths
from yakiire.core.lint.models import LintContext
from yakiire.core.skillfmt.parser import STAGE1_READ_BYTES
from yakiire.core.skillfmt.tokens import count_lines
from yakiire.market.errors import MarketError
from yakiire.market.models import Tier
from yakiire.market.ports import LintCounts, PluginScannerPort, ScanVerdict, SkillInspector
from yakiire.market.signal_adapters import (
    CoreLintInspector,
    CoreScanner,
    CoreSkillInspector,
    StageOneInspector,
    scanner_verdict,
)
from yakiire.security import PluginScanner, Recommendation

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PLUGINS: Final = oracles.FIXTURE_ROOT / "plugins"
PR_TOOLS: Final = PLUGINS / "always-on" / "pr-tools"
DATA_ANALYST: Final = PLUGINS / "domain" / "data" / "data-analyst"
REVIEW_PR: Final = PR_TOOLS / "skills" / "review-pr"
RUN_QUERY: Final = DATA_ANALYST / "skills" / "run-query"
SK_WF_IDS: Final = ("SK-WF-001", "SK-WF-002", "SK-WF-003")
ONE_MIB: Final = 1024 * 1024
STAGE1_FIELDS: Final = {
    "review-pr": ("Reviews a pull request. Use when the user asks for a review.", None, 5),
    "run-query": ("Runs a read-only warehouse query. Use when the user asks for data.", None, 5),
}


@dataclass(frozen=True)
class ResultStub:
    """A scan result as `scanner_verdict` reads it: a recommendation and a completeness."""

    recommendation: object
    is_complete: bool


class OtherEnum(Enum):
    """An enum that is not the recommendation enum: its member is named for what it is not."""

    BOGUS = "SAFE"


class NumberedEnum(Enum):
    """A member named like a recommendation whose value is not its text."""

    CAUTION = 2


def independent_line_count(data: bytes) -> int:
    return data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


def make_skill(root: Path, name: str, data: bytes) -> Path:
    folder = root / name
    folder.mkdir()
    (folder / "SKILL.md").write_bytes(data)
    return folder


# --- lint, at the tier of the plugin ------------------------------------------------------------


@pytest.mark.parametrize(
    ("tier", "blocking"),
    [(Tier.ALWAYS_ON, 3), (Tier.CORE, 3), (Tier.DOMAIN, 0)],
)
def test_review_pr_blocking_failures_follow_the_tier_it_is_linted_at(
    tier: Tier, blocking: int
) -> None:
    counts = CoreLintInspector().lint(REVIEW_PR, tier)
    assert counts.blocking_failures == blocking, (
        f"review-pr at {tier.value}: expected {blocking} blocking failures"
        f" (rules {', '.join(SK_WF_IDS)}), got {counts.blocking_failures}"
    )


@pytest.mark.parametrize("tier", [Tier.ALWAYS_ON, Tier.CORE, Tier.DOMAIN])
def test_review_pr_has_three_warnings_whatever_the_tier(tier: Tier) -> None:
    assert CoreLintInspector().lint(REVIEW_PR, tier).warnings == 3


def test_run_query_at_domain_has_no_blocking_failure_and_three_warnings() -> None:
    counts = CoreLintInspector().lint(RUN_QUERY, Tier.DOMAIN)
    assert (counts.blocking_failures, counts.warnings) == (0, 3), (
        f"run-query at domain: the three warnings are {', '.join(SK_WF_IDS)}"
    )


@pytest.mark.parametrize(
    ("tier", "blocking_ids"),
    [(Tier.ALWAYS_ON, SK_WF_IDS), (Tier.CORE, SK_WF_IDS), (Tier.DOMAIN, ())],
)
def test_the_blocking_findings_of_review_pr_are_the_three_workflow_rules(
    tier: Tier, blocking_ids: tuple[str, ...]
) -> None:
    report = lint_paths([REVIEW_PR], LintContext(tier=tier.value))
    (result,) = report.skills
    blocking = tuple(sorted(item.rule_id for item in result.findings if item.blocking))
    assert blocking == blocking_ids
    assert tuple(sorted(item.rule_id for item in result.findings)) == SK_WF_IDS


@pytest.mark.parametrize(
    ("folder", "tier", "passed", "total"),
    [
        (REVIEW_PR, Tier.ALWAYS_ON, 12, 12),
        (REVIEW_PR, Tier.CORE, 14, 14),
        (REVIEW_PR, Tier.DOMAIN, 23, 26),
        (RUN_QUERY, Tier.DOMAIN, 23, 26),
    ],
)
def test_derived_non_blocking_counts_of_the_fixture_skills(
    folder: Path, tier: Tier, passed: int, total: int
) -> None:
    counts = CoreLintInspector().lint(folder, tier)
    assert (counts.nonblocking_passed, counts.nonblocking_total) == (passed, total)
    assert counts.nonblocking_passed <= counts.nonblocking_total


def test_lint_gives_the_value_type_of_the_ports() -> None:
    counts = CoreLintInspector().lint(RUN_QUERY, Tier.DOMAIN)
    assert isinstance(counts, LintCounts)


def test_lint_of_a_folder_without_a_skill_file_is_a_market_error(tmp_path: Path) -> None:
    with pytest.raises(MarketError) as raised:
        CoreLintInspector().lint(tmp_path, Tier.DOMAIN)
    assert str(tmp_path) in str(raised.value)


def test_lint_of_a_plugin_root_is_a_market_error_because_it_is_not_one_skill() -> None:
    with pytest.raises(MarketError) as raised:
        CoreLintInspector().lint(PR_TOOLS, Tier.ALWAYS_ON)
    assert "not one skill" in str(raised.value)


# --- inspect: the listing fields and the line count ---------------------------------------------


@pytest.mark.parametrize("folder", [REVIEW_PR, RUN_QUERY])
def test_inspect_gives_the_stage_one_fields_and_five_lines_of_the_fixture(folder: Path) -> None:
    doc = StageOneInspector().inspect(folder)
    description, when_to_use, lines = STAGE1_FIELDS[folder.name]
    assert (doc.name, doc.description, doc.when_to_use, doc.lines) == (
        folder.name,
        description,
        when_to_use,
        lines,
    )


@pytest.mark.parametrize(
    "data",
    [
        b"---\nname: a\ndescription: A skill. Use it.\n---\n",
        b"---\nname: a\ndescription: A skill. Use it.\n---\nbody",
        b"---\nname: a\ndescription: A skill. Use it.\n---\r\nbody\r\nmore\r\n",
        b"---\nname: a\ndescription: A skill. Use it.\n---\n\n\n\n",
        b"---\nname: a\ndescription: A skill. Use it.\nwhen_to_use: Always.\n---\n\xc3\xa9\n",
    ],
)
def test_inspect_agrees_with_the_core_line_count_of_the_decoded_text(
    tmp_path: Path, data: bytes
) -> None:
    folder = make_skill(tmp_path, "a", data)
    doc = StageOneInspector().inspect(folder)
    assert doc.lines == count_lines(data.decode("utf-8")) == independent_line_count(data)
    assert doc.name == "a"


def test_inspect_keeps_the_fields_and_counts_the_lines_of_a_one_mebibyte_body_that_is_not_utf_8(
    tmp_path: Path,
) -> None:
    head = b"---\nname: big\ndescription: A big skill. Use it for big things.\n---\n"
    padding = b"plain ascii line\n" * ((STAGE1_READ_BYTES // 17) + 8)
    tail = b"\xff\xfe\x80 not utf-8 \xc3\x28\n" * 1000
    data = head + padding + tail
    data += b"\xfe" * (ONE_MIB - len(data) - 5) + b"\nend\n"[:5]
    assert len(data) == ONE_MIB
    with pytest.raises(UnicodeDecodeError):
        data.decode("utf-8")
    doc = StageOneInspector().inspect(make_skill(tmp_path, "big", data))
    assert (doc.name, doc.description) == ("big", "A big skill. Use it for big things.")
    assert doc.lines == independent_line_count(data)
    assert doc.lines > 1000


def test_proposal_inspect_names_a_skill_without_readable_frontmatter_by_its_folder(
    tmp_path: Path,
) -> None:
    doc = StageOneInspector().inspect(make_skill(tmp_path, "plain", b"no frontmatter\nat all\n"))
    assert (doc.name, doc.description, doc.when_to_use, doc.lines) == ("plain", "", None, 2)


def test_inspect_of_a_folder_without_a_skill_file_is_a_market_error(tmp_path: Path) -> None:
    with pytest.raises(MarketError) as raised:
        StageOneInspector().inspect(tmp_path)
    assert str(tmp_path) in str(raised.value)


def test_inspect_refuses_a_skill_file_that_is_a_link(tmp_path: Path) -> None:
    outside = tmp_path / "outside.md"
    outside.write_bytes(b"---\nname: x\ndescription: X. Use it.\n---\n")
    folder = tmp_path / "linked"
    folder.mkdir()
    os.symlink(outside, folder / "SKILL.md")
    with pytest.raises(MarketError):
        StageOneInspector().inspect(folder)


def test_inspect_refuses_a_skill_file_that_is_a_folder(tmp_path: Path) -> None:
    folder = tmp_path / "odd"
    (folder / "SKILL.md").mkdir(parents=True)
    with pytest.raises(MarketError):
        StageOneInspector().inspect(folder)


def test_the_real_inspector_and_scanner_satisfy_their_ports() -> None:
    assert isinstance(CoreSkillInspector(), SkillInspector)
    assert isinstance(CoreScanner(), PluginScannerPort)
    inspector = CoreSkillInspector()
    assert inspector.inspect(RUN_QUERY) == StageOneInspector().inspect(RUN_QUERY)
    assert inspector.lint(RUN_QUERY, Tier.DOMAIN) == CoreLintInspector().lint(
        RUN_QUERY, Tier.DOMAIN
    )


# --- scan ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("folder", [PR_TOOLS, DATA_ANALYST])
def test_both_fixture_plugins_scan_as_safe_and_complete(folder: Path) -> None:
    assert CoreScanner().scan(folder) == ScanVerdict(recommendation="SAFE", complete=True)
    raw = PluginScanner().scan(folder)
    assert (raw.recommendation, raw.is_complete) == (Recommendation.SAFE, True)


def test_a_scan_that_cannot_run_is_a_market_error_naming_the_folder(tmp_path: Path) -> None:
    missing = tmp_path / "absent"
    with pytest.raises(MarketError) as raised:
        CoreScanner().scan(missing)
    assert str(missing) in str(raised.value)


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (Recommendation.SAFE, "SAFE"),
        (Recommendation.CAUTION, "CAUTION"),
        (Recommendation.DO_NOT_INSTALL, "DO_NOT_INSTALL"),
        ("SAFE", "SAFE"),
        ("CAUTION", "CAUTION"),
        ("DO_NOT_INSTALL", "DO_NOT_INSTALL"),
    ],
)
@pytest.mark.parametrize("complete", [True, False])
def test_every_recommendation_maps_to_its_own_verdict_and_keeps_the_completeness(
    given: object, expected: str, complete: bool
) -> None:
    verdict = scanner_verdict(ResultStub(given, complete))
    assert (verdict.recommendation, verdict.complete) == (expected, complete)


def test_an_enum_member_is_read_by_its_name_and_never_by_its_value() -> None:
    assert scanner_verdict(ResultStub(NumberedEnum.CAUTION, True)).recommendation == "CAUTION"
    with pytest.raises(MarketError):
        scanner_verdict(ResultStub(OtherEnum.BOGUS, True))


@pytest.mark.parametrize("given", ["UNKNOWN", "safe", "", "BOGUS", None, 3, ["SAFE"]])
def test_an_unknown_recommendation_is_a_market_error_that_does_not_show_it(given: object) -> None:
    with pytest.raises(MarketError) as raised:
        scanner_verdict(ResultStub(given, True))
    assert "UNKNOWN" not in str(raised.value)
