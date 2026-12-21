"""MK-007 skill-lint, MK-008 no-mcp and MK-009 code-components.

What is pinned here:

- MK-007 asks the inspector for the lint counts of each skill of each selected plugin at the tier
  of the plugin that owns it (a recording inspector sees one call per skill with that tier), gives
  one error per blocking failure and one warn per warning, caps each severity per skill and says
  `of N` with the true count; on the real inspector `market-min` gives exactly three errors
  (`review-pr`, always-on) and three warnings (`run-query`, domain), `market-clean` gives none.
- MK-008 uses only the injected finder: the real `find_mcp_surfaces` finds `.mcp.json` and
  `mcpServers` of `plugin.json` (exit 1), a `warn` hit gives no finding, a missing finder gives one
  `missing-capability` skip that `--strict-skips` turns into an error, a finder that raises ends the
  run with exit 2, and the module imports nothing of `yakiire.core`.
- MK-009 judges code components against the JUDGING configuration: errors in a domain plugin with
  `hooks/hooks.json` and `bin/x`, none in core or always-on, none when the base configuration
  allows code in the domain tier even if the head configuration does not, and the reverse.

Mutants this module is written to catch: lint at tier domain for every skill, one finding per skill
instead of per failure, warn surfaces reported as errors, no finder passing silently, code allowed
in the domain tier, warnings treated as errors, and `checks/mcp.py` importing `core.mcpsurfaces`.
"""

import ast
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, prworld
from tests.market.support.fakechecks import make_context
from tests.market.support.fakegit import FakeGit
from tests.market.support.fakes import FakeInspector, FakeScanner
from tests.market.support.records import make_record, make_skill
from yakiire.core.mcpsurfaces import McpScanLimit, find_mcp_surfaces
from yakiire.market import ci
from yakiire.market.checks import mcp as mcp_module
from yakiire.market.checks import registry
from yakiire.market.checks.code import CodeComponentsCheck
from yakiire.market.checks.lint import MAX_FINDINGS_PER_SKILL, SkillLintCheck
from yakiire.market.checks.mcp import NO_FINDER_MESSAGE, NoMcpCheck
from yakiire.market.ci_model import (
    Check,
    CheckContext,
    CheckCrashed,
    CiEvent,
    CiOptions,
    McpFinder,
    SurfaceHit,
)
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig
from yakiire.market.discover import CoreFolderHasher, discover_plugins
from yakiire.market.errors import exit_code_of
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.ports import LintCounts, Ports
from yakiire.market.report import STRICT_SKIPS_PREFIX, CiReport, Severity, SkipKind
from yakiire.market.signal_adapters import CoreSkillInspector

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

ANALYST: Final = "plugins/domain/data/data-analyst"
PR_TOOLS: Final = "plugins/always-on/pr-tools"
CLEAN_COUNTS: Final = LintCounts(
    blocking_failures=0, nonblocking_passed=0, nonblocking_total=0, warnings=0
)


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


def _now() -> datetime:
    return datetime(2026, 12, 20, tzinfo=UTC)


def _counts(blocking: int = 0, warnings: int = 0) -> LintCounts:
    return LintCounts(
        blocking_failures=blocking,
        nonblocking_passed=0,
        nonblocking_total=0,
        warnings=warnings,
    )


def _record_at(tier: Tier, name: str, **overrides: object) -> PluginRecord:
    skill = make_skill(
        name=f"{name}-skill",
        qualified=f"{name}:{name}-skill",
        path=f"plugins/{tier}/{name}/skills/{name}-skill",
    )
    return make_record(
        name=name,
        dir_name=name,
        tier=tier,
        path=f"plugins/{tier}/{name}",
        skills=(skill,),
        **overrides,
    )


def _real_ports() -> Ports:
    return Ports(
        hasher=CoreFolderHasher(),
        inspector=CoreSkillInspector(),
        scanner=FakeScanner({}),
        git=None,
        clock=_now,
    )


def _discover(root: Path) -> tuple[PluginRecord, ...]:
    return tuple(discover_plugins(root, DEFAULT_CONFIG, _real_ports()))


def _run_ci(
    root: Path,
    checks: Sequence[Check],
    *,
    ports: Ports | None = None,
    mcp_finder: McpFinder | None = None,
    options: CiOptions | None = None,
    cfg: MarketConfig = DEFAULT_CONFIG,
    head_cfg: MarketConfig | None = None,
) -> CiReport:
    git = FakeGit.from_files({"README.md": b"hello\n"})
    return ci.run_ci(
        root,
        cfg,
        base=None,
        head="HEAD",
        event=CiEvent.LOCAL,
        pr=None,
        ports=replace(ports or _real_ports(), git=git),
        options=options,
        head_cfg=head_cfg,
        mcp_finder=mcp_finder,
        checks=checks,
    )


# --- MK-007 on fakes ----------------------------------------------------------------------------


def _lint_context(
    tmp_path: Path,
    records: Sequence[PluginRecord],
    counts: Mapping[tuple[Path, Tier], LintCounts],
    *,
    selected: Sequence[PluginRecord] | None = None,
) -> tuple[CheckContext, FakeInspector]:
    inspector = FakeInspector({}, counts=counts)
    ports = replace(make_context().ports, inspector=inspector)
    chosen = tuple(records if selected is None else selected)
    context = make_context(root=tmp_path, ports=ports, plugins=tuple(records), selected=chosen)
    return context, inspector


def _skill_dir(root: Path, record: PluginRecord) -> Path:
    return root / record.skills[0].path


def test_two_blocking_failures_are_two_errors_that_say_which_one_of_how_many(
    tmp_path: Path,
) -> None:
    record = _record_at(Tier.CORE, "demo")
    context, _ = _lint_context(
        tmp_path, [record], {(_skill_dir(tmp_path, record), Tier.CORE): _counts(blocking=2)}
    )
    found = SkillLintCheck().run(context)
    assert [item.message for item in found] == [
        "skill-lint: blocking finding 1 of 2 in demo:demo-skill at tier core",
        "skill-lint: blocking finding 2 of 2 in demo:demo-skill at tier core",
    ]
    assert {(item.id, item.severity, item.skipped) for item in found} == {
        ("MK-007", Severity.ERROR, False)
    }
    assert {(item.plugin, item.path) for item in found} == {("demo", record.skills[0].path)}
    assert all(item.fix for item in found)


def test_one_warning_is_one_warn_and_never_an_error(tmp_path: Path) -> None:
    record = _record_at(Tier.DOMAIN, "demo")
    context, _ = _lint_context(
        tmp_path, [record], {(_skill_dir(tmp_path, record), Tier.DOMAIN): _counts(warnings=1)}
    )
    (item,) = SkillLintCheck().run(context)
    assert (item.id, item.severity, item.skipped) == ("MK-007", Severity.WARN, False)
    assert item.message == "skill-lint: warning 1 of 1 in demo:demo-skill at tier domain"


def test_blocking_failures_and_warnings_keep_their_own_severity(tmp_path: Path) -> None:
    record = _record_at(Tier.CORE, "demo")
    context, _ = _lint_context(
        tmp_path,
        [record],
        {(_skill_dir(tmp_path, record), Tier.CORE): _counts(blocking=1, warnings=2)},
    )
    found = SkillLintCheck().run(context)
    assert [item.severity for item in found] == [Severity.ERROR, Severity.WARN, Severity.WARN]


def test_a_clean_skill_gives_nothing(tmp_path: Path) -> None:
    record = _record_at(Tier.CORE, "demo")
    context, inspector = _lint_context(tmp_path, [record], {})
    assert SkillLintCheck().run(context) == ()
    assert len(inspector.lint_calls) == 1


def test_each_skill_is_linted_at_the_tier_of_its_own_plugin(tmp_path: Path) -> None:
    records = [
        _record_at(Tier.ALWAYS_ON, "alpha"),
        _record_at(Tier.CORE, "beta"),
        _record_at(Tier.DOMAIN, "gamma"),
    ]
    context, inspector = _lint_context(tmp_path, records, {})
    SkillLintCheck().run(context)
    assert inspector.lint_calls == [
        (tmp_path / "plugins/always-on/alpha/skills/alpha-skill", Tier.ALWAYS_ON),
        (tmp_path / "plugins/core/beta/skills/beta-skill", Tier.CORE),
        (tmp_path / "plugins/domain/gamma/skills/gamma-skill", Tier.DOMAIN),
    ]


def test_every_skill_of_a_plugin_is_linted_and_named_by_its_qualified_name(
    tmp_path: Path,
) -> None:
    first = make_skill(name="one", qualified="demo:one", path="plugins/core/demo/skills/one")
    second = make_skill(name="two", qualified="demo:two", path="plugins/core/demo/skills/two")
    record = make_record(skills=(first, second))
    counts = {
        (tmp_path / first.path, Tier.CORE): _counts(blocking=1),
        (tmp_path / second.path, Tier.CORE): _counts(warnings=1),
    }
    inspector = FakeInspector({}, counts=counts)
    ports = replace(make_context().ports, inspector=inspector)
    context = make_context(root=tmp_path, ports=ports, plugins=(record,), selected=(record,))
    found = SkillLintCheck().run(context)
    assert [(item.severity, item.path) for item in found] == [
        (Severity.ERROR, first.path),
        (Severity.WARN, second.path),
    ]
    assert "demo:one" in found[0].message
    assert "demo:two" in found[1].message


def test_a_plugin_that_was_not_selected_is_not_linted(tmp_path: Path) -> None:
    kept = _record_at(Tier.CORE, "kept")
    other = _record_at(Tier.CORE, "other")
    context, inspector = _lint_context(tmp_path, [kept, other], {}, selected=[kept])
    SkillLintCheck().run(context)
    assert inspector.lint_calls == [(_skill_dir(tmp_path, kept), Tier.CORE)]


def test_findings_per_skill_are_capped_and_the_message_keeps_the_true_count(
    tmp_path: Path,
) -> None:
    record = _record_at(Tier.CORE, "demo")
    counts = {(_skill_dir(tmp_path, record), Tier.CORE): _counts(blocking=50, warnings=30)}
    context, _ = _lint_context(tmp_path, [record], counts)
    found = SkillLintCheck().run(context)
    errors = [item for item in found if item.severity is Severity.ERROR]
    warns = [item for item in found if item.severity is Severity.WARN]
    assert (len(errors), len(warns)) == (MAX_FINDINGS_PER_SKILL, MAX_FINDINGS_PER_SKILL)
    assert MAX_FINDINGS_PER_SKILL == 20
    assert errors[-1].message.startswith("skill-lint: blocking finding 20 of 50 in ")
    assert warns[-1].message.startswith("skill-lint: warning 20 of 30 in ")


# --- MK-007 on the real inspector ---------------------------------------------------------------


def test_market_min_has_exactly_three_errors_and_three_domain_warnings_for_run_query(
    tmp_path: Path,
) -> None:
    root = prworld.copy_fixture(tmp_path / "tree", "market-min")
    report = _run_ci(root, [SkillLintCheck()])
    errors = [item for item in report.checks if item.severity is Severity.ERROR]
    warns = [item for item in report.checks if item.severity is Severity.WARN]
    assert len(errors) == 3
    assert {item.path for item in errors} == {f"{PR_TOOLS}/skills/review-pr"}
    assert all("at tier always-on" in item.message for item in errors)
    by_path = Counter(item.path for item in warns)
    assert by_path == {f"{ANALYST}/skills/run-query": 3, f"{PR_TOOLS}/skills/review-pr": 3}
    domain = [item for item in warns if item.path is not None and item.path.startswith(ANALYST)]
    assert all("at tier domain" in item.message for item in domain)
    always_on = [item for item in warns if item.path is not None and item.path.startswith(PR_TOOLS)]
    assert all("at tier always-on" in item.message for item in always_on)
    assert (report.summary.errors, report.summary.warnings) == (3, 6)
    assert ci.ci_exit_code(report) == 1


def test_market_clean_has_no_lint_finding_and_exits_zero(tmp_path: Path) -> None:
    root = prworld.copy_fixture(tmp_path / "tree", "market-clean")
    report = _run_ci(root, [SkillLintCheck()])
    assert report.checks == ()
    assert ci.ci_exit_code(report) == 0


# --- MK-008 -------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Hit:
    id: str
    kind: str
    path: str
    severity: str


def _stub_finder(
    table: Mapping[Path, Sequence[_Hit]], calls: list[Path] | None = None
) -> Callable[[Path], Sequence[SurfaceHit]]:
    def find(root: Path) -> Sequence[SurfaceHit]:
        if calls is not None:
            calls.append(root)
        return tuple(table.get(root, ()))

    return find


def _mcp_context(
    tmp_path: Path,
    records: Sequence[PluginRecord],
    finder: McpFinder | None,
    *,
    selected: Sequence[PluginRecord] | None = None,
) -> CheckContext:
    chosen = tuple(records if selected is None else selected)
    return make_context(root=tmp_path, plugins=tuple(records), selected=chosen, mcp_finder=finder)


def test_the_real_finder_reports_a_dot_mcp_json_as_an_error_and_the_run_exits_one(
    tmp_path: Path,
) -> None:
    root = prworld.copy_fixture(tmp_path / "tree", "market-clean")
    (root / ANALYST / ".mcp.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")
    report = _run_ci(root, [NoMcpCheck()], mcp_finder=find_mcp_surfaces)
    (item,) = report.checks
    assert (item.id, item.severity, item.skipped) == ("MK-008", Severity.ERROR, False)
    assert item.path == f"{ANALYST}/.mcp.json"
    assert item.plugin == "data-analyst"
    assert item.message.startswith("BAN-1 mcp-json: ")
    assert ci.ci_exit_code(report) == 1


def test_the_real_finder_reports_mcp_servers_in_plugin_json(tmp_path: Path) -> None:
    root = prworld.copy_fixture(tmp_path / "tree", "market-clean")
    manifest = root / ANALYST / ".claude-plugin" / "plugin.json"
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(text.replace("{", '{"mcpServers":{"x":{"command":"y"}},', 1), "utf-8")
    report = _run_ci(root, [NoMcpCheck()], mcp_finder=find_mcp_surfaces)
    (item,) = report.checks
    assert (item.severity, item.path) == (Severity.ERROR, f"{ANALYST}/.claude-plugin/plugin.json")
    assert item.message.startswith("BAN-3 manifest-mcpservers: ")
    assert ci.ci_exit_code(report) == 1


def test_a_clean_tree_with_the_real_finder_passes(tmp_path: Path) -> None:
    root = prworld.copy_fixture(tmp_path / "tree", "market-clean")
    report = _run_ci(root, [NoMcpCheck()], mcp_finder=find_mcp_surfaces)
    assert report.checks == ()
    assert (report.summary.errors, report.summary.passed) == (0, 1)
    assert ci.ci_exit_code(report) == 0


@pytest.mark.parametrize("tier", [Tier.DOMAIN, Tier.CORE, Tier.ALWAYS_ON])
def test_an_error_surface_is_an_error_in_every_tier(tmp_path: Path, tier: Tier) -> None:
    record = _record_at(tier, "demo")
    hit = _Hit("BAN-1", "mcp-json", ".mcp.json", "error")
    finder = _stub_finder({tmp_path / record.path: [hit]})
    (item,) = NoMcpCheck().run(_mcp_context(tmp_path, [record], finder))
    assert (item.id, item.severity, item.path) == (
        "MK-008",
        Severity.ERROR,
        f"{record.path}/.mcp.json",
    )


def test_a_warn_surface_gives_no_finding_and_no_skip(tmp_path: Path) -> None:
    record = _record_at(Tier.DOMAIN, "demo")
    hits = [
        _Hit("BAN-9", "something", "a.txt", "warn"),
        _Hit("BAN-10", "other", "b.txt", "warn"),
    ]
    finder = _stub_finder({tmp_path / record.path: hits})
    assert NoMcpCheck().run(_mcp_context(tmp_path, [record], finder)) == ()


def test_a_severity_the_check_does_not_know_fails_closed(tmp_path: Path) -> None:
    record = _record_at(Tier.DOMAIN, "demo")
    finder = _stub_finder({tmp_path / record.path: [_Hit("BAN-X", "new", "x.json", "fatal")]})
    (item,) = NoMcpCheck().run(_mcp_context(tmp_path, [record], finder))
    assert item.severity is Severity.ERROR


def test_with_no_finder_the_check_gives_one_missing_capability_skip(tmp_path: Path) -> None:
    records = [_record_at(Tier.DOMAIN, "one"), _record_at(Tier.CORE, "two")]
    (item,) = NoMcpCheck().run(_mcp_context(tmp_path, records, None))
    assert (item.id, item.severity, item.skipped) == ("MK-008", Severity.INFO, True)
    assert item.skip_kind is SkipKind.MISSING_CAPABILITY
    assert item.message == NO_FINDER_MESSAGE == "no-mcp-finder"


def test_a_missing_finder_is_an_error_under_strict_skips_and_the_run_exits_one(
    tmp_path: Path,
) -> None:
    root = prworld.copy_fixture(tmp_path / "tree", "market-clean")
    report = _run_ci(root, [NoMcpCheck()])
    (item,) = report.checks
    assert (item.skipped, item.severity) == (True, Severity.INFO)
    assert ci.ci_exit_code(report) == 0
    strict = _run_ci(root, [NoMcpCheck()], options=CiOptions(strict_skips=True))
    (converted,) = strict.checks
    assert (converted.severity, converted.skipped) == (Severity.ERROR, True)
    assert converted.skip_kind is SkipKind.MISSING_CAPABILITY
    assert converted.message.startswith(STRICT_SKIPS_PREFIX)
    assert ci.ci_exit_code(strict) == 1


def test_only_the_selected_plugins_are_searched_each_at_its_own_folder(tmp_path: Path) -> None:
    kept = _record_at(Tier.CORE, "kept")
    other = _record_at(Tier.CORE, "other")
    calls: list[Path] = []
    NoMcpCheck().run(
        _mcp_context(tmp_path, [kept, other], _stub_finder({}, calls), selected=[kept])
    )
    assert calls == [tmp_path / kept.path]


def test_a_finder_that_raises_ends_the_run_with_exit_two_and_never_a_pass(
    tmp_path: Path,
) -> None:
    root = prworld.copy_fixture(tmp_path / "tree", "market-clean")

    def unreadable(_: Path) -> Sequence[SurfaceHit]:
        raise PermissionError("denied")

    with pytest.raises(CheckCrashed) as crashed:
        _run_ci(root, [NoMcpCheck()], mcp_finder=unreadable)
    assert str(crashed.value) == "MK-008 crashed"
    assert exit_code_of(crashed.value) == 2

    def too_big(_: Path) -> Sequence[SurfaceHit]:
        raise McpScanLimit("too many entries")

    with pytest.raises(McpScanLimit) as limited:
        _run_ci(root, [NoMcpCheck()], mcp_finder=too_big)
    assert exit_code_of(limited.value) == 2


def _imported_modules(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            names.add(node.module)
    return names


def test_the_module_imports_nothing_of_the_core_package() -> None:
    imported = _imported_modules(Path(mcp_module.__file__ or ""))
    assert imported
    assert not {name for name in imported if name.startswith("yakiire.core")}


# --- MK-009 -------------------------------------------------------------------------------------


def _with_code(root: Path, plugin: str) -> None:
    hooks = root / plugin / "hooks"
    hooks.mkdir()
    (hooks / "hooks.json").write_text("{}\n", encoding="utf-8")
    bin_dir = root / plugin / "bin"
    bin_dir.mkdir()
    (bin_dir / "x").write_text("#!/bin/sh\n", encoding="utf-8")


def _allow_code_in_domain(cfg: MarketConfig, allowed: bool) -> MarketConfig:
    domain = replace(cfg.tiers.domain, allow_code_components=allowed)
    return replace(cfg, tiers=replace(cfg.tiers, domain=domain))


def test_code_components_in_a_domain_plugin_are_errors_and_the_run_exits_one(
    tmp_path: Path,
) -> None:
    root = prworld.copy_fixture(tmp_path / "tree", "market-clean")
    _with_code(root, ANALYST)
    report = _run_ci(root, [CodeComponentsCheck()])
    assert sorted(item.message for item in report.checks) == [
        "code component bin is not allowed at tier domain",
        "code component hooks-dir is not allowed at tier domain",
    ]
    assert {(item.id, item.severity, item.path) for item in report.checks} == {
        ("MK-009", Severity.ERROR, ANALYST)
    }
    assert ci.ci_exit_code(report) == 1


def test_the_same_components_in_core_and_always_on_are_allowed(tmp_path: Path) -> None:
    root = prworld.copy_fixture(tmp_path / "tree", "market-clean")
    _with_code(root, ANALYST)
    _with_code(root, PR_TOOLS)
    records = _discover(root)
    analyst = next(item for item in records if item.path == ANALYST)
    assert analyst.code_components == ("hooks-dir", "bin")
    as_core = replace(analyst, tier=Tier.CORE)
    pr_tools = next(item for item in records if item.path == PR_TOOLS)
    context = make_context(root=root, plugins=(as_core, pr_tools), selected=(as_core, pr_tools))
    assert pr_tools.tier is Tier.ALWAYS_ON
    assert CodeComponentsCheck().run(context) == ()


def test_a_plugin_that_was_not_selected_is_not_judged(tmp_path: Path) -> None:
    record = _record_at(Tier.DOMAIN, "demo", code_components=("bin",))
    assert CodeComponentsCheck().run(make_context(plugins=(record,), selected=())) == ()


def test_a_plugin_without_code_components_passes_in_every_tier() -> None:
    records = tuple(_record_at(tier, f"p{index}") for index, tier in enumerate(Tier))
    context = make_context(plugins=records, selected=records)
    assert CodeComponentsCheck().run(context) == ()


def test_the_judging_configuration_decides_not_the_head_configuration() -> None:
    record = _record_at(Tier.DOMAIN, "demo", code_components=("hooks-json",))
    allowing = _allow_code_in_domain(DEFAULT_CONFIG, True)
    judged_by_base = make_context(
        cfg=DEFAULT_CONFIG, head_cfg=allowing, plugins=(record,), selected=(record,)
    )
    (item,) = CodeComponentsCheck().run(judged_by_base)
    assert item.severity is Severity.ERROR
    allowed_by_base = make_context(
        cfg=allowing, head_cfg=DEFAULT_CONFIG, plugins=(record,), selected=(record,)
    )
    assert CodeComponentsCheck().run(allowed_by_base) == ()


# --- registration -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("check", "check_id", "name"),
    [
        (SkillLintCheck(), "MK-007", "skill-lint"),
        (NoMcpCheck(), "MK-008", "no-mcp"),
        (CodeComponentsCheck(), "MK-009", "code-components"),
    ],
)
def test_the_checks_are_registered_and_have_their_ids(
    check: Check, check_id: str, name: str
) -> None:
    assert isinstance(check, Check)
    assert (check.id, check.name) == (check_id, name)
    assert check_id in {item.id for item in registry.all_checks()}
