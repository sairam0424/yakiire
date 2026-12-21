"""MK-011 scan and MK-020 always-on-budget.

What is pinned here:

- MK-011 turns the verdict of the injected scanner into findings: `CAUTION` is a warn in the domain
  tier and an error in core and always-on, `DO_NOT_INSTALL` is an error in every tier, a scan that
  is not complete is an error even when it says `SAFE`, a complete `SAFE` gives nothing, only the
  selected plugins are scanned, a scanner that fails ends the run, and the real `CoreScanner` finds
  `market-min` SAFE and complete.
- MK-020 is evaluated when a selected plugin is always-on or `--all` was given, and counts every
  always-on plugin at head, selected or not. The skill cap is 100 (101 is an error), the characters
  warn above 8,000 and are an error above 40,000, an error on the characters replaces the warn, the
  limits are read from the JUDGING configuration, the fixture `market-min` holds 1 skill and 80
  characters, and a matrix of totals shows that MK-020 errs exactly when the M1 gate row A4 fails.

Mutants this module is written to catch: CAUTION is a warn in every tier, an incomplete scan
passes, `>=` for the 100-skill cap (also in the per-limit message split, where one limit at its
boundary and the other over must give exactly one error), `>=` for the 40,000-character budget,
only the selected always-on plugins are counted, the warn and error thresholds swapped, and the
judging configuration replaced by the head configuration. A limit missing from the judging
configuration is a ConfigError, never a silent pass.
"""

from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market.support import fixtures, prworld
from tests.market.support.fakechecks import make_context
from tests.market.support.fakegit import FakeGit
from tests.market.support.fakes import FakeScanner
from tests.market.support.records import make_record, make_skill
from yakiire.market import ci
from yakiire.market.checks import registry
from yakiire.market.checks.budget import AlwaysOnTotals, BudgetCheck, always_on_totals
from yakiire.market.checks.scan import ScanCheck
from yakiire.market.ci_model import CheckContext, CiEvent, CiOptions
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig, effective_gates
from yakiire.market.discover import CoreFolderHasher, discover_plugins
from yakiire.market.errors import ConfigError, MarketError
from yakiire.market.gate_always_on import a4_budget
from yakiire.market.gate_models import AlwaysOnBudget
from yakiire.market.models import PluginRecord, SkillRecord, Tier
from yakiire.market.ports import PluginScannerPort, Ports, ScanRecommendation, ScanVerdict
from yakiire.market.report import Severity
from yakiire.market.signal_adapters import CoreScanner, CoreSkillInspector

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SKILL_CAP: Final = 100
WARN_CHARS: Final = 8_000
BUDGET_CHARS: Final = 40_000
LISTING_PATH: Final = "plugins/always-on"
ALL_TIERS: Final = (Tier.DOMAIN, Tier.CORE, Tier.ALWAYS_ON)
CAUTION_BY_TIER: Final = (
    (Tier.DOMAIN, Severity.WARN),
    (Tier.CORE, Severity.ERROR),
    (Tier.ALWAYS_ON, Severity.ERROR),
)


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


def _now() -> datetime:
    return datetime(2026, 12, 20, tzinfo=UTC)


def _record(tier: Tier, name: str, *, skills: int = 1, chars: int = 40) -> PluginRecord:
    held: tuple[SkillRecord, ...] = tuple(
        make_skill(
            name=f"{name}-{index}",
            qualified=f"{name}:{name}-{index}",
            path=f"plugins/{tier}/{name}/skills/{name}-{index}",
        )
        for index in range(skills)
    )
    return make_record(
        name=name,
        dir_name=name,
        tier=tier,
        path=f"plugins/{tier}/{name}",
        skills=held,
        listing_chars=chars,
    )


def _config(
    *,
    max_skills: int = SKILL_CAP,
    max_chars: int = BUDGET_CHARS,
    warn_chars: int = WARN_CHARS,
) -> MarketConfig:
    tiers = DEFAULT_CONFIG.tiers
    always_on = replace(
        tiers.always_on,
        max_skills=max_skills,
        listing_budget_chars=max_chars,
        listing_warn_chars=warn_chars,
    )
    return replace(DEFAULT_CONFIG, tiers=replace(tiers, always_on=always_on))


# --- MK-011 on fakes ----------------------------------------------------------------------------


def _scan_context(
    tmp_path: Path,
    records: Sequence[PluginRecord],
    verdicts: Sequence[ScanVerdict],
    *,
    selected: Sequence[PluginRecord] | None = None,
) -> tuple[CheckContext, FakeScanner]:
    table = {
        tmp_path / record.path: verdict for record, verdict in zip(records, verdicts, strict=True)
    }
    scanner = FakeScanner(table)
    ports = replace(make_context().ports, scanner=scanner)
    chosen = tuple(records if selected is None else selected)
    context = make_context(root=tmp_path, ports=ports, plugins=tuple(records), selected=chosen)
    return context, scanner


def _verdict(recommendation: ScanRecommendation, *, complete: bool = True) -> ScanVerdict:
    return ScanVerdict(recommendation=recommendation, complete=complete)


@pytest.mark.parametrize(("tier", "severity"), CAUTION_BY_TIER)
def test_caution_is_a_warn_in_domain_and_an_error_in_core_and_always_on(
    tmp_path: Path, tier: Tier, severity: Severity
) -> None:
    record = _record(tier, "demo")
    context, _ = _scan_context(tmp_path, [record], [_verdict("CAUTION")])
    (item,) = ScanCheck().run(context)
    assert (item.id, item.severity, item.skipped) == ("MK-011", severity, False)
    assert "CAUTION" in item.message
    assert (item.plugin, item.path) == ("demo", record.path)
    assert item.fix


@pytest.mark.parametrize("tier", ALL_TIERS)
def test_do_not_install_is_an_error_in_every_tier(tmp_path: Path, tier: Tier) -> None:
    context, _ = _scan_context(tmp_path, [_record(tier, "demo")], [_verdict("DO_NOT_INSTALL")])
    (item,) = ScanCheck().run(context)
    assert (item.id, item.severity, item.skipped) == ("MK-011", Severity.ERROR, False)
    assert "DO_NOT_INSTALL" in item.message


@pytest.mark.parametrize("tier", ALL_TIERS)
def test_an_incomplete_scan_is_an_error_even_when_it_says_safe(tmp_path: Path, tier: Tier) -> None:
    record = _record(tier, "demo")
    context, _ = _scan_context(tmp_path, [record], [_verdict("SAFE", complete=False)])
    (item,) = ScanCheck().run(context)
    assert (item.id, item.severity, item.skipped) == ("MK-011", Severity.ERROR, False)
    assert "incomplete" in item.message
    assert (item.plugin, item.path) == ("demo", record.path)


def test_an_incomplete_scan_that_also_says_do_not_install_gives_both_errors(
    tmp_path: Path,
) -> None:
    context, _ = _scan_context(
        tmp_path, [_record(Tier.CORE, "demo")], [_verdict("DO_NOT_INSTALL", complete=False)]
    )
    found = ScanCheck().run(context)
    assert len(found) == 2
    assert {item.severity for item in found} == {Severity.ERROR}
    assert any("incomplete" in item.message for item in found)
    assert any("DO_NOT_INSTALL" in item.message for item in found)


@pytest.mark.parametrize("tier", ALL_TIERS)
def test_a_complete_safe_scan_gives_nothing(tmp_path: Path, tier: Tier) -> None:
    context, scanner = _scan_context(tmp_path, [_record(tier, "demo")], [_verdict("SAFE")])
    assert ScanCheck().run(context) == ()
    assert scanner.scanned == [tmp_path / "plugins" / str(tier) / "demo"]


def test_only_the_selected_plugins_are_scanned(tmp_path: Path) -> None:
    touched, left_alone = _record(Tier.CORE, "touched"), _record(Tier.CORE, "left")
    context, scanner = _scan_context(
        tmp_path,
        [touched, left_alone],
        [_verdict("SAFE"), _verdict("DO_NOT_INSTALL")],
        selected=[touched],
    )
    assert ScanCheck().run(context) == ()
    assert scanner.scanned == [tmp_path / touched.path]


def test_each_selected_plugin_is_judged_on_its_own_verdict(tmp_path: Path) -> None:
    first, second = _record(Tier.DOMAIN, "alpha"), _record(Tier.DOMAIN, "beta")
    context, _ = _scan_context(tmp_path, [first, second], [_verdict("SAFE"), _verdict("CAUTION")])
    (item,) = ScanCheck().run(context)
    assert (item.plugin, item.severity) == ("beta", Severity.WARN)


def test_a_scanner_that_fails_ends_the_run_and_is_not_swallowed(tmp_path: Path) -> None:
    class FailingScanner:
        def scan(self, d: Path) -> ScanVerdict:
            raise MarketError(f"cannot scan the plugin folder {d.name}")

    ports = replace(make_context().ports, scanner=FailingScanner())
    record = _record(Tier.CORE, "demo")
    context = make_context(root=tmp_path, ports=ports, plugins=(record,), selected=(record,))
    with pytest.raises(MarketError, match="cannot scan"):
        ScanCheck().run(context)


# --- MK-011 on the real scanner -----------------------------------------------------------------


def _real_ports(scanner: PluginScannerPort | None = None) -> Ports:
    return Ports(
        hasher=CoreFolderHasher(),
        inspector=CoreSkillInspector(),
        scanner=CoreScanner() if scanner is None else scanner,
        git=None,
        clock=_now,
    )


def _discover_market_min(tmp_path: Path) -> tuple[Path, tuple[PluginRecord, ...]]:
    root = prworld.copy_fixture(tmp_path / "repo", "market-min")
    records = tuple(discover_plugins(root, DEFAULT_CONFIG, _real_ports(FakeScanner({}))))
    return root, records


def test_the_real_scanner_finds_market_min_safe_and_complete(tmp_path: Path) -> None:
    root, records = _discover_market_min(tmp_path)
    assert len(records) == 2
    for record in records:
        verdict = CoreScanner().scan(root / record.path)
        assert (verdict.recommendation, verdict.complete) == ("SAFE", True)
    context = make_context(root=root, ports=_real_ports(), plugins=records, selected=records)
    assert ScanCheck().run(context) == ()


# --- MK-020 on fakes ----------------------------------------------------------------------------


def _budget_context(
    plugins: Sequence[PluginRecord],
    *,
    selected: Sequence[PluginRecord] | None = None,
    cfg: MarketConfig = DEFAULT_CONFIG,
    head_cfg: MarketConfig | None = None,
    options: CiOptions | None = None,
) -> CheckContext:
    chosen = tuple(plugins if selected is None else selected)
    return make_context(
        plugins=tuple(plugins),
        selected=chosen,
        cfg=cfg,
        head_cfg=cfg if head_cfg is None else head_cfg,
        options=options or CiOptions(),
    )


@pytest.mark.parametrize(
    ("skills", "severities"),
    [(SKILL_CAP - 1, ()), (SKILL_CAP, ()), (SKILL_CAP + 1, (Severity.ERROR,))],
)
def test_the_skill_cap_is_100_and_101_is_an_error(
    skills: int, severities: tuple[Severity, ...]
) -> None:
    found = BudgetCheck().run(_budget_context([_record(Tier.ALWAYS_ON, "tools", skills=skills)]))
    assert tuple(item.severity for item in found) == severities
    assert all(item.id == "MK-020" and not item.skipped for item in found)
    assert all(item.path == LISTING_PATH and item.fix for item in found)
    assert all(str(skills) in item.message for item in found)


@pytest.mark.parametrize(
    ("chars", "severities"),
    [
        (WARN_CHARS - 1, ()),
        (WARN_CHARS, ()),
        (WARN_CHARS + 1, (Severity.WARN,)),
        (BUDGET_CHARS - 1, (Severity.WARN,)),
        (BUDGET_CHARS, (Severity.WARN,)),
        (BUDGET_CHARS + 1, (Severity.ERROR,)),
    ],
)
def test_the_listing_warns_above_8000_and_fails_above_40000(
    chars: int, severities: tuple[Severity, ...]
) -> None:
    found = BudgetCheck().run(_budget_context([_record(Tier.ALWAYS_ON, "tools", chars=chars)]))
    assert tuple(item.severity for item in found) == severities
    assert all(str(chars) in item.message for item in found)


def test_both_limits_broken_give_one_error_each_and_no_warn() -> None:
    plugin = _record(Tier.ALWAYS_ON, "tools", skills=SKILL_CAP + 1, chars=BUDGET_CHARS + 1)
    found = BudgetCheck().run(_budget_context([plugin]))
    assert [item.severity for item in found] == [Severity.ERROR, Severity.ERROR]
    assert len({item.message for item in found}) == 2


def test_skills_at_the_cap_and_characters_over_give_only_the_characters_error() -> None:
    plugin = _record(Tier.ALWAYS_ON, "tools", skills=SKILL_CAP, chars=BUDGET_CHARS + 1)
    found = BudgetCheck().run(_budget_context([plugin]))
    assert [item.severity for item in found] == [Severity.ERROR]
    assert f"{BUDGET_CHARS + 1} characters" in found[0].message
    assert "skills" not in found[0].message


def test_characters_at_the_budget_and_skills_over_give_the_skills_error_and_a_warn() -> None:
    plugin = _record(Tier.ALWAYS_ON, "tools", skills=SKILL_CAP + 1, chars=BUDGET_CHARS)
    found = BudgetCheck().run(_budget_context([plugin]))
    assert [item.severity for item in found] == [Severity.ERROR, Severity.WARN]
    assert f"{SKILL_CAP + 1} skills" in found[0].message
    assert "characters" not in found[0].message
    assert f"{BUDGET_CHARS} characters" in found[1].message


@pytest.mark.parametrize("missing", ["max_skills", "listing_budget_chars", "listing_warn_chars"])
def test_a_limit_missing_from_the_judging_configuration_is_a_config_error(missing: str) -> None:
    tiers = DEFAULT_CONFIG.tiers
    overrides: dict[str, Any] = {missing: None}
    broken_tier = replace(tiers.always_on, **overrides)
    cfg = replace(DEFAULT_CONFIG, tiers=replace(tiers, always_on=broken_tier))
    context = _budget_context([_record(Tier.ALWAYS_ON, "tools")], cfg=cfg)
    with pytest.raises(ConfigError, match=missing):
        BudgetCheck().run(context)


def test_always_on_plugins_the_pull_request_leaves_alone_are_counted() -> None:
    changed = _record(Tier.ALWAYS_ON, "changed", skills=60)
    untouched = _record(Tier.ALWAYS_ON, "untouched", skills=SKILL_CAP - 59)
    found = BudgetCheck().run(_budget_context([changed, untouched], selected=[changed]))
    assert [item.severity for item in found] == [Severity.ERROR]
    assert str(SKILL_CAP + 1) in found[0].message


def test_the_characters_of_unselected_always_on_plugins_are_counted() -> None:
    changed = _record(Tier.ALWAYS_ON, "changed", chars=WARN_CHARS)
    untouched = _record(Tier.ALWAYS_ON, "untouched", chars=1)
    found = BudgetCheck().run(_budget_context([changed, untouched], selected=[changed]))
    assert [item.severity for item in found] == [Severity.WARN]


def test_plugins_of_other_tiers_take_no_room_in_the_always_on_listing() -> None:
    always_on = _record(Tier.ALWAYS_ON, "tools")
    crowd = [
        _record(Tier.CORE, "core-crowd", skills=SKILL_CAP + 1, chars=BUDGET_CHARS + 1),
        _record(Tier.DOMAIN, "domain-crowd", skills=SKILL_CAP + 1, chars=BUDGET_CHARS + 1),
    ]
    assert BudgetCheck().run(_budget_context([always_on, *crowd], selected=[always_on])) == ()


def test_the_check_is_not_evaluated_when_no_selected_plugin_is_always_on() -> None:
    crowded = _record(Tier.ALWAYS_ON, "crowded", skills=SKILL_CAP + 1)
    core = _record(Tier.CORE, "demo")
    assert BudgetCheck().run(_budget_context([crowded, core], selected=[core])) == ()
    assert BudgetCheck().run(_budget_context([crowded, core], selected=[])) == ()


def test_all_plugins_evaluates_the_budget_even_when_no_selected_plugin_is_always_on() -> None:
    crowded = _record(Tier.ALWAYS_ON, "crowded", skills=SKILL_CAP + 1)
    core = _record(Tier.CORE, "demo")
    context = _budget_context([crowded, core], selected=[core], options=CiOptions(all_plugins=True))
    assert [item.severity for item in BudgetCheck().run(context)] == [Severity.ERROR]


def test_no_always_on_plugin_gives_nothing_even_with_all() -> None:
    context = _budget_context([_record(Tier.CORE, "demo")], options=CiOptions(all_plugins=True))
    assert BudgetCheck().run(context) == ()


def test_the_limits_come_from_the_judging_configuration_not_the_head_configuration() -> None:
    plugin = _record(Tier.ALWAYS_ON, "tools", skills=3, chars=200)
    strict = _config(max_skills=2, max_chars=150, warn_chars=100)
    judged_strict = BudgetCheck().run(
        _budget_context([plugin], cfg=strict, head_cfg=DEFAULT_CONFIG)
    )
    assert [item.severity for item in judged_strict] == [Severity.ERROR, Severity.ERROR]
    judged_default = BudgetCheck().run(
        _budget_context([plugin], cfg=DEFAULT_CONFIG, head_cfg=strict)
    )
    assert judged_default == ()


def test_the_totals_of_the_always_on_plugins_are_skills_and_listing_characters() -> None:
    plugins = [
        _record(Tier.ALWAYS_ON, "one", skills=2, chars=30),
        _record(Tier.ALWAYS_ON, "two", skills=3, chars=12),
        _record(Tier.CORE, "core", skills=9, chars=999),
    ]
    assert always_on_totals(plugins) == AlwaysOnTotals(skills=5, chars=42)
    assert always_on_totals([]) == AlwaysOnTotals(skills=0, chars=0)


# --- MK-020 against the gate row A4 -------------------------------------------------------------

_SKILL_GRID: Final = (0, 1, SKILL_CAP - 1, SKILL_CAP, SKILL_CAP + 1, 150)
_CHAR_GRID: Final = (0, WARN_CHARS, WARN_CHARS + 1, BUDGET_CHARS, BUDGET_CHARS + 1, 100_000)
_SMALL_CONFIG: Final = _config(max_skills=3, max_chars=500, warn_chars=100)


@pytest.mark.parametrize("cfg", [DEFAULT_CONFIG, _SMALL_CONFIG], ids=["default", "small"])
@pytest.mark.parametrize("skills", _SKILL_GRID)
@pytest.mark.parametrize("chars", _CHAR_GRID)
def test_mk_020_errs_exactly_when_the_gate_row_a4_fails(
    cfg: MarketConfig, skills: int, chars: int
) -> None:
    plugin = _record(Tier.ALWAYS_ON, "tools", skills=skills, chars=chars)
    found = BudgetCheck().run(_budget_context([plugin], cfg=cfg))
    always_on = cfg.tiers.always_on
    row = a4_budget(
        effective_gates(cfg, Tier.ALWAYS_ON),
        AlwaysOnBudget(skills, chars, 0, 0),
        max_skills=always_on.max_skills,
        max_chars=always_on.listing_budget_chars,
    )
    errors = [item for item in found if item.severity is Severity.ERROR]
    assert bool(errors) is (not row.passed)
    over_skills = skills > always_on.max_skills
    over_chars = chars > always_on.listing_budget_chars
    assert len(errors) == int(over_skills) + int(over_chars)
    assert sum(f"{skills} skills" in item.message for item in errors) == int(over_skills)
    assert sum(f"{chars} characters" in item.message for item in errors) == int(over_chars)
    warns = [item for item in found if item.severity is Severity.WARN]
    assert len(warns) == int(always_on.listing_warn_chars < chars <= always_on.listing_budget_chars)


# --- the fixture, the engine and the registry ---------------------------------------------------


def test_market_min_holds_one_always_on_skill_and_eighty_characters(tmp_path: Path) -> None:
    root, records = _discover_market_min(tmp_path)
    assert always_on_totals(records) == AlwaysOnTotals(skills=1, chars=80)
    context = make_context(
        root=root,
        plugins=records,
        selected=records,
        options=CiOptions(all_plugins=True),
    )
    assert BudgetCheck().run(context) == ()


def test_the_engine_runs_both_checks_on_market_min_with_the_real_scanner(
    tmp_path: Path,
) -> None:
    root, records = _discover_market_min(tmp_path)
    ports = replace(_real_ports(), git=FakeGit.from_files({"README.md": b"hello\n"}))
    report = ci.run_ci(
        root,
        DEFAULT_CONFIG,
        base=None,
        head="HEAD",
        event=CiEvent.LOCAL,
        pr=None,
        ports=ports,
        checks=[ScanCheck(), BudgetCheck()],
    )
    assert (report.summary.errors, report.summary.warnings) == (0, 0)
    assert len(records) == 2


def test_the_registry_lists_mk_011_and_mk_020() -> None:
    by_id = {check.id: check for check in registry.all_checks()}
    assert isinstance(by_id["MK-011"], ScanCheck)
    assert isinstance(by_id["MK-020"], BudgetCheck)
    assert by_id["MK-011"].name == "scan"
    assert by_id["MK-020"].name == "always-on-budget"
