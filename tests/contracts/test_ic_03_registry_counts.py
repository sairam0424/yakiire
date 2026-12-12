"""IC-03, counts re-derived from the registries.

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-03 Counts re-derived from the registries (46/44/2/18/12/2 and 36).

What each number means (part B and C of the same text): 46 is every lint rule; 44 the rules that
run on a skill (scope `skill` or `both`); 2 the rules that only run on a plugin root (SK-PLG-001
and SK-EXT-001); 18 the rules of default severity `error` among the 44 (the rules that fail the
gate at tier domain); 12 the warn rules that start to block at tier core; 2 the warn rules that
start to block at always-on (so the gate holds 18, 30 and 32 rules at the three tiers); and 36
the rules of the scanner.

Every number is derived here from the code objects (`core.lint.registry.list_rules`,
`security.catalog.CATALOG`) and then compared with the number of the plan. The plan also lists the
rules by name in each group, so each group is compared as a set of ids too: a rule that changed
severity or tier moves between groups and shows up by name, not only as a changed count. The
derived 44 is finally held against what `lint check --tier always-on` reports for the clean
fixture (`rules_applicable` 44, `rules_passed` 44), and the 36 against `scan rules`.
"""

import json
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import (
    as_dict,
    as_int,
    as_list,
    as_str,
    flat,
    invoke,
    isolate,
    lint_report,
    parse_object,
)
from tests.support.paths import FIXTURES
from yakiire.core.lint.models import RuleSpec
from yakiire.core.lint.registry import list_rules
from yakiire.security.catalog import CATALOG

PLAN_TOTAL: Final = 46
PLAN_ON_A_SKILL: Final = 44
PLAN_PLUGIN_ONLY: Final = 2
PLAN_DEFAULT_ERROR: Final = 18
PLAN_BLOCK_AT_CORE: Final = 12
PLAN_BLOCK_AT_ALWAYS_ON: Final = 2
PLAN_NEVER_BLOCK: Final = 12
PLAN_GATE_RULES: Final = {"domain": 18, "core": 30, "always-on": 32}
# 36 in part C of the plan; wave B1 step 15 adds SCAN-EXEC-006 and SCAN-NET-003 (decision OD3)
PLAN_SCAN_RULES: Final = 38


def _ids(prefix: str, names: str) -> frozenset[str]:
    return frozenset(f"{prefix}{name}" for name in names.split())


# The groups as the plan names them (part B of the contract text).
PLAN_DEFAULT_ERROR_IDS: Final = _ids(
    "SK-",
    "LAY-001 LAY-002 FM-001 FM-002 FM-003 FM-004 FM-006 FM-007 HOOK-001 NAME-001 NAME-002 "
    "NAME-003 NAME-004 DESC-001 DESC-002 REF-001 SEC-001 SEC-003",
)
PLAN_CORE_IDS: Final = _ids(
    "SK-",
    "LAY-003 FM-005 DESC-004 DESC-005 BODY-001 BODY-002 BODY-003 REF-002 WF-001 WF-002 WF-003 "
    "SCRIPT-001",
)
PLAN_ALWAYS_ON_IDS: Final = _ids("SK-", "BODY-004 SEC-002")
PLAN_NEVER_BLOCK_IDS: Final = _ids(
    "SK-",
    "NAME-005 DESC-003 DESC-006 DESC-007 REF-003 REF-004 WF-004 PORT-001 PORT-002 PORT-003 "
    "PORT-004 CFG-001",
)
PLAN_PLUGIN_ONLY_IDS: Final = _ids("SK-", "PLG-001 EXT-001")

# The scanner's catalogue as the plan lists it (part C): family and how many rules it holds.
PLAN_SCAN_FAMILIES: Final = {
    "AST": 6,
    "INJ": 7,
    "EXT": 2,
    "DYN": 1,
    "MEM": 1,
    "EXEC": 6,
    "PLAT": 1,
    "CRED": 2,
    "ENV": 2,
    "NET": 3,
    "CHAIN": 1,
    "SECRET": 1,
    "PERM": 2,
    "DEP": 2,
    "DOC": 1,
}


def _by_scope(specs: tuple[RuleSpec, ...], *scopes: str) -> tuple[RuleSpec, ...]:
    return tuple(spec for spec in specs if spec.scope in scopes)


def _ids_of(specs: tuple[RuleSpec, ...]) -> frozenset[str]:
    return frozenset(spec.id for spec in specs)


ALL: Final = list_rules()
ON_A_SKILL: Final = _by_scope(ALL, "skill", "both")
PLUGIN_ONLY: Final = _by_scope(ALL, "plugin")
DEFAULT_ERROR: Final = tuple(spec for spec in ON_A_SKILL if spec.severity == "error")
BLOCK_AT_CORE: Final = tuple(spec for spec in ALL if spec.blocking_at == "core")
BLOCK_AT_ALWAYS_ON: Final = tuple(spec for spec in ALL if spec.blocking_at == "always-on")
NEVER_BLOCK: Final = tuple(
    spec for spec in ON_A_SKILL if spec.severity != "error" and spec.blocking_at is None
)


def test_there_are_46_lint_rules_44_on_a_skill_and_2_on_a_plugin_only() -> None:
    assert len(ALL) == PLAN_TOTAL
    assert len(ON_A_SKILL) == PLAN_ON_A_SKILL
    assert len(PLUGIN_ONLY) == PLAN_PLUGIN_ONLY
    assert len(ON_A_SKILL) + len(PLUGIN_ONLY) == len(ALL)


def test_18_rules_are_errors_12_block_at_core_and_2_at_always_on() -> None:
    assert len(DEFAULT_ERROR) == PLAN_DEFAULT_ERROR
    assert len(BLOCK_AT_CORE) == PLAN_BLOCK_AT_CORE
    assert len(BLOCK_AT_ALWAYS_ON) == PLAN_BLOCK_AT_ALWAYS_ON
    assert len(NEVER_BLOCK) == PLAN_NEVER_BLOCK


def test_the_four_groups_cover_the_44_rules_of_a_skill_exactly_once() -> None:
    groups = (DEFAULT_ERROR, BLOCK_AT_CORE, BLOCK_AT_ALWAYS_ON, NEVER_BLOCK)
    covered = [spec.id for group in groups for spec in group]
    assert len(covered) == len(set(covered)) == PLAN_ON_A_SKILL
    assert set(covered) == _ids_of(ON_A_SKILL)


def test_the_gate_holds_18_30_and_32_rules_at_the_three_tiers() -> None:
    at_domain = len(DEFAULT_ERROR)
    at_core = at_domain + len(BLOCK_AT_CORE)
    at_always_on = at_core + len(BLOCK_AT_ALWAYS_ON)
    assert {"domain": at_domain, "core": at_core, "always-on": at_always_on} == PLAN_GATE_RULES


def test_each_group_holds_the_rules_the_plan_names() -> None:
    assert _ids_of(DEFAULT_ERROR) == PLAN_DEFAULT_ERROR_IDS
    assert _ids_of(BLOCK_AT_CORE) == PLAN_CORE_IDS
    assert _ids_of(BLOCK_AT_ALWAYS_ON) == PLAN_ALWAYS_ON_IDS
    assert _ids_of(NEVER_BLOCK) == PLAN_NEVER_BLOCK_IDS
    assert _ids_of(PLUGIN_ONLY) == PLAN_PLUGIN_ONLY_IDS


def test_a_rule_that_blocks_somewhere_is_a_warn_rule() -> None:
    assert {spec.severity for spec in (*BLOCK_AT_CORE, *BLOCK_AT_ALWAYS_ON)} == {"warn"}


def test_lint_rules_prints_one_row_for_each_of_the_46() -> None:
    run = invoke("lint", "rules", "--json")
    assert run.exit_code == 0
    rows = [as_dict(row) for row in as_list(json.loads(run.stdout))]
    assert len(rows) == PLAN_TOTAL
    by_scope = [as_str(row["scope"]) for row in rows]
    assert by_scope.count("plugin") == PLAN_PLUGIN_ONLY
    assert len(rows) - by_scope.count("plugin") == PLAN_ON_A_SKILL
    errors = [row for row in rows if row["severity"] == "error" and row["scope"] != "plugin"]
    assert len(errors) == PLAN_DEFAULT_ERROR
    assert [row["blocking_at"] for row in rows].count("core") == PLAN_BLOCK_AT_CORE
    assert [row["blocking_at"] for row in rows].count("always-on") == PLAN_BLOCK_AT_ALWAYS_ON


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return isolate(monkeypatch, tmp_path / "home", tmp_path / "work")


def test_a_clean_skill_at_always_on_has_44_rules_applicable_and_all_pass(work: Path) -> None:
    fixture = FIXTURES / "skills" / "checking-api-health"
    _, report = lint_report(str(fixture), "--tier", "always-on")
    (result,) = [as_dict(item) for item in as_list(report["skills"])]
    summary = as_dict(result["summary"])
    assert as_int(summary["rules_applicable"]) == PLAN_ON_A_SKILL
    assert as_int(summary["rules_passed"]) == PLAN_ON_A_SKILL


def test_there_are_36_scan_rules_in_the_families_the_plan_lists() -> None:
    assert len(CATALOG) == PLAN_SCAN_RULES
    families: dict[str, int] = {}
    for spec in CATALOG:
        family = spec.id.split("-")[1]
        families[family] = families.get(family, 0) + 1
    assert families == PLAN_SCAN_FAMILIES
    assert sum(PLAN_SCAN_FAMILIES.values()) == PLAN_SCAN_RULES


def test_the_scan_catalogue_holds_exactly_the_36_ids_the_plan_lists_each_once() -> None:
    listed = [spec.id for spec in CATALOG]
    expected = {
        f"SCAN-{family}-{number:03d}"
        for family, count in PLAN_SCAN_FAMILIES.items()
        for number in range(1, count + 1)
    }
    assert len(listed) == len(set(listed)) == PLAN_SCAN_RULES
    assert set(listed) == expected


def test_scan_rules_prints_the_36_and_says_so() -> None:
    run = invoke("scan", "rules")
    assert run.exit_code == 0
    last = flat(run.stdout.rstrip().splitlines()[-1])
    assert last == f"{PLAN_SCAN_RULES} rules, ruleset 1.0.0"
    json_run = invoke("scan", "rules", "--json")
    rows = as_list(parse_object(json_run.stdout)["rules"])
    assert len(rows) == PLAN_SCAN_RULES
