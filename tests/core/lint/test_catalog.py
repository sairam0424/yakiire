"""The catalog of the 46 rules (S01 5.4): the metadata `lint rules` and `lint explain` print.

The table below is the spec's table, row by row (id, default severity, the tier a warn starts to
block at, the tags, the scope, the evidence tags); a test that compares it with the catalog fails
when a row changes without the ruleset version. The counts the plan names are pinned separately:
over the 44 skill-scope rules there are 18 errors, 12 that block at core, 2 at always-on and 12 that
never block; the two plugin-scope rules (SK-PLG-001 an error, SK-EXT-001 a warn that never blocks)
make 19, 12, 2 and 13 over all 46. The prose columns (title, rationale, fix, the two examples) are
ours: they are checked for being present, one line where one line is promised, and different from
each other.
"""

import json
import re
from collections import Counter
from collections.abc import Mapping

import pytest

from yakiire.core.lint.catalog import BY_ID, CATALOG
from yakiire.core.lint.models import RuleSpec
from yakiire.core.skillfmt.constants import SEVERITIES, TARGETS, TIERS

SPEC = "F:agentskills-spec-lint-sources-"
PLATFORM = "F:claude-skills-plugins-marketplace-"
DOCS = "F:claude-docs-tail-"
WORKFLOW = (f"{SPEC}27", f"{SPEC}28", "U:Measurement and quality")

# id: (severity, blocking_at, tags, scope, citations)
TABLE: Mapping[str, tuple[str, str | None, tuple[str, ...], str, tuple[str, ...]]] = {
    "SK-LAY-001": ("error", None, ("@spec",), "skill", (f"{SPEC}1", f"{SPEC}10")),
    "SK-LAY-002": ("error", None, ("@spec",), "skill", ("F:adr-reference-11", "OWN:D-S01-13")),
    "SK-LAY-003": ("warn", "core", ("@ours",), "skill", (f"{DOCS}39", "OWN:D-S01-13")),
    "SK-FM-001": ("error", None, ("@spec",), "skill", (f"{PLATFORM}2",)),
    "SK-FM-002": ("error", None, ("@spec",), "skill", (f"{SPEC}7",)),
    "SK-FM-003": ("error", None, ("@spec",), "skill", (f"{SPEC}8", f"{SPEC}12", "OWN:D-S01-13")),
    "SK-FM-004": ("error", None, ("@spec",), "skill", (f"{SPEC}1",)),
    "SK-FM-005": ("warn", "core", ("@ours",), "skill", (f"{PLATFORM}1", "OWN:D-S01-3")),
    "SK-FM-006": ("error", None, ("@spec",), "skill", (f"{SPEC}4", f"{PLATFORM}1", f"{PLATFORM}2")),
    "SK-FM-007": ("error", None, ("@spec",), "skill", (f"{SPEC}4", f"{SPEC}6")),
    "SK-HOOK-001": ("error", None, ("@ours",), "skill", (f"{DOCS}21", f"{DOCS}20", "OWN:D-S01-13")),
    "SK-NAME-001": ("error", None, ("@spec",), "skill", (f"{SPEC}2",)),
    "SK-NAME-002": ("error", None, ("@spec",), "skill", (f"{SPEC}6",)),
    "SK-NAME-003": ("error", None, ("@spec",), "skill", (f"{SPEC}2", f"{SPEC}6")),
    "SK-NAME-004": ("error", None, ("@platform",), "skill", (f"{PLATFORM}2", f"{SPEC}9")),
    "SK-NAME-005": ("warn", None, ("@platform",), "skill", (f"{SPEC}9",)),
    "SK-DESC-001": ("error", None, ("@spec",), "skill", (f"{SPEC}3", f"{SPEC}8")),
    "SK-DESC-002": ("error", None, ("@spec",), "skill", (f"{SPEC}3",)),
    "SK-DESC-003": ("warn", None, ("@platform",), "skill", (f"{PLATFORM}2",)),
    "SK-DESC-004": ("warn", "core", ("@platform",), "skill", (f"{SPEC}15",)),
    "SK-DESC-005": ("warn", "core", ("@platform",), "skill", (f"{SPEC}14",)),
    "SK-DESC-006": ("warn", None, ("@platform",), "skill", (f"{SPEC}15",)),
    "SK-DESC-007": ("warn", None, ("@platform",), "skill", (f"{SPEC}10", f"{SPEC}12")),
    "SK-BODY-001": ("warn", "core", ("@uber-derived",), "skill", (f"{SPEC}5", "U:What a skill is")),
    "SK-BODY-002": ("warn", "core", ("@platform",), "skill", (f"{SPEC}5", f"{PLATFORM}12")),
    "SK-BODY-003": ("warn", "core", ("@ours",), "skill", (f"{SPEC}1", "OWN:D-S01-3")),
    "SK-BODY-004": (
        "warn",
        "always-on",
        ("@uber-derived",),
        "skill",
        (f"{SPEC}3", "U:What a skill is", "OWN:D-S01-8"),
    ),
    "SK-REF-001": ("error", None, ("@uber-derived",), "skill", (f"{SPEC}5", f"{SPEC}30")),
    "SK-REF-002": ("warn", "core", ("@platform",), "skill", (f"{SPEC}16",)),
    "SK-REF-003": ("warn", None, ("@platform",), "skill", (f"{SPEC}16",)),
    "SK-REF-004": ("warn", None, ("@platform",), "skill", (f"{SPEC}18",)),
    "SK-WF-001": ("warn", "core", ("@uber",), "skill", WORKFLOW),
    "SK-WF-002": ("warn", "core", ("@uber",), "skill", WORKFLOW),
    "SK-WF-003": ("warn", "core", ("@uber",), "skill", WORKFLOW),
    "SK-WF-004": ("info", None, ("@platform",), "skill", (f"{SPEC}21", f"{SPEC}22")),
    "SK-PORT-001": (
        "warn",
        None,
        ("@ours",),
        "skill",
        (f"{PLATFORM}3", "F:gap-agent-run-contracts-37"),
    ),
    "SK-PORT-002": (
        "warn",
        None,
        ("@uber-derived",),
        "skill",
        (f"{SPEC}30", "F:adr-reference-30", "OWN:D-S01-3"),
    ),
    "SK-PORT-003": ("info", None, ("@uber-derived",), "skill", (f"{SPEC}30",)),
    "SK-PORT-004": ("warn", None, ("@platform",), "skill", (f"{SPEC}17",)),
    "SK-SCRIPT-001": ("warn", "core", ("@platform",), "skill", (f"{SPEC}20",)),
    "SK-SEC-001": (
        "error",
        None,
        ("@uber", "@ours"),
        "both",
        (
            f"{SPEC}30",
            "F:skill-security-prior-art-38",
            "U:Marketplace architecture",
            "OWN:D-S01-14",
        ),
    ),
    "SK-SEC-002": (
        "warn",
        "always-on",
        ("@ours",),
        "skill",
        ("F:gap-agent-run-contracts-37", f"{PLATFORM}7", "OWN:D-S01-3"),
    ),
    "SK-SEC-003": (
        "error",
        None,
        ("@ours",),
        "skill",
        ("F:skill-security-prior-art-16", f"{PLATFORM}2", "OWN:D-S01-15"),
    ),
    "SK-CFG-001": ("warn", None, ("@ours",), "skill", ("OWN:D-S01-12",)),
    "SK-PLG-001": ("error", None, ("@ours",), "plugin", (f"{DOCS}27", f"{DOCS}42", "OWN:D-S01-14")),
    "SK-EXT-001": ("warn", None, ("@ours",), "plugin", (f"{DOCS}40", f"{DOCS}41", "OWN:D-S01-18")),
}
CLAUDE_AI_ERROR = {"SK-PORT-001", "SK-DESC-007", "SK-NAME-004"}
PLUGIN_ONLY = {"SK-PLG-001", "SK-EXT-001"}


def _skill_scope() -> tuple[RuleSpec, ...]:
    return tuple(spec for spec in CATALOG if spec.scope != "plugin")


def _ids(specs: tuple[RuleSpec, ...]) -> set[str]:
    return {spec.id for spec in specs}


# --- the shape of the catalog ----------------------------------------------------------------


def test_the_catalog_holds_the_46_rules_sorted_by_id() -> None:
    assert len(CATALOG) == 46
    assert [spec.id for spec in CATALOG] == sorted(TABLE)
    assert isinstance(CATALOG, tuple)


def test_the_ids_are_unique_and_in_the_sk_namespace() -> None:
    ids = [spec.id for spec in CATALOG]
    assert len(set(ids)) == len(ids)
    assert all(re.fullmatch(r"SK-[A-Z]+-\d{3}", identifier) for identifier in ids)
    assert all(identifier.startswith("SK-") for identifier in ids)


def test_the_lookup_by_id_holds_the_very_rows_of_the_catalog() -> None:
    assert len(BY_ID) == 46
    for spec in CATALOG:
        assert BY_ID[spec.id] is spec


@pytest.mark.parametrize("identifier", sorted(TABLE))
def test_a_row_is_the_row_of_the_spec_table(identifier: str) -> None:
    severity, blocking_at, tags, scope, citations = TABLE[identifier]
    spec = BY_ID[identifier]
    assert (spec.severity, spec.blocking_at, spec.tags, spec.scope) == (
        severity,
        blocking_at,
        tags,
        scope,
    )
    assert spec.citations == citations


# --- the counts the plan names ---------------------------------------------------------------


def test_the_44_skill_scope_rules_split_into_18_12_2_and_12() -> None:
    skill_scope = _skill_scope()
    assert len(skill_scope) == 44
    assert sum(spec.severity == "error" for spec in skill_scope) == 18
    assert sum(spec.blocking_at == "core" for spec in skill_scope) == 12
    assert sum(spec.blocking_at == "always-on" for spec in skill_scope) == 2
    never = [spec for spec in skill_scope if spec.severity != "error" and spec.blocking_at is None]
    assert len(never) == 12


def test_over_all_46_rules_the_same_counts_are_19_12_2_and_13() -> None:
    assert sum(spec.severity == "error" for spec in CATALOG) == 19
    assert sum(spec.blocking_at == "core" for spec in CATALOG) == 12
    assert sum(spec.blocking_at == "always-on" for spec in CATALOG) == 2
    assert sum(spec.severity != "error" and spec.blocking_at is None for spec in CATALOG) == 13


def test_only_a_warn_rule_names_a_blocking_tier() -> None:
    for spec in CATALOG:
        if spec.blocking_at is not None:
            assert spec.severity == "warn", spec.id
        assert spec.blocking_at in (None, *TIERS)


def test_the_two_info_rules_are_the_command_and_the_workflow_hint() -> None:
    assert {spec.id for spec in CATALOG if spec.severity == "info"} == {"SK-PORT-003", "SK-WF-004"}


def test_the_two_plugin_only_rules_are_the_eval_path_and_the_claude_validate_adapter() -> None:
    assert _ids(tuple(spec for spec in CATALOG if spec.scope == "plugin")) == PLUGIN_ONLY
    assert BY_ID["SK-PLG-001"].severity == "error"
    assert BY_ID["SK-EXT-001"].severity == "warn"
    assert BY_ID["SK-EXT-001"].blocking_at is None


def test_the_mcp_ban_runs_on_skills_and_on_plugin_roots() -> None:
    assert [spec.id for spec in CATALOG if spec.scope == "both"] == ["SK-SEC-001"]
    assert sum(spec.scope == "skill" for spec in CATALOG) == 43


def test_the_tag_counts_are_13_14_4_5_and_11() -> None:
    counts = Counter(tag for spec in CATALOG for tag in spec.tags)
    assert counts == {"@spec": 13, "@platform": 14, "@uber": 4, "@uber-derived": 5, "@ours": 11}


def test_the_mcp_ban_is_the_only_rule_with_two_tags() -> None:
    assert [spec.id for spec in CATALOG if len(spec.tags) == 2] == ["SK-SEC-001"]
    assert BY_ID["SK-SEC-001"].tags == ("@uber", "@ours")


def test_the_layout_size_caps_are_a_spec_rule_so_an_oversized_file_is_not_spec_valid() -> None:
    assert BY_ID["SK-LAY-002"].tags == ("@spec",)


def test_only_three_rules_are_an_error_for_the_claude_ai_target() -> None:
    with_override = {spec.id for spec in CATALOG if spec.severity_by_target}
    assert with_override == CLAUDE_AI_ERROR
    for identifier in CLAUDE_AI_ERROR:
        assert dict(BY_ID[identifier].severity_by_target) == {"claude-ai": "error"}
    for spec in CATALOG:
        assert set(spec.severity_by_target) <= set(TARGETS)
        assert set(spec.severity_by_target.values()) <= set(SEVERITIES)


# --- the prose --------------------------------------------------------------------------------


@pytest.mark.parametrize("spec", CATALOG, ids=[spec.id for spec in CATALOG])
def test_every_row_has_its_prose_and_one_line_examples(spec: RuleSpec) -> None:
    for text in (spec.title, spec.rationale, spec.fix, spec.example_fail, spec.example_pass):
        assert text.strip() == text
        assert text
    assert "\n" not in spec.title
    assert "\n" not in spec.example_fail
    assert "\n" not in spec.example_pass
    assert spec.example_fail != spec.example_pass
    assert spec.citations
    assert all(re.match(r"(F|U|P|OWN):\S", cite) for cite in spec.citations)


def test_the_titles_are_distinct() -> None:
    titles = [spec.title for spec in CATALOG]
    assert len(set(titles)) == len(titles)


def test_the_catalog_serialises_to_json_in_the_shape_of_lint_rules() -> None:
    rows = json.loads(json.dumps([spec.to_dict() for spec in CATALOG]))
    assert [row["id"] for row in rows] == sorted(TABLE)
    assert set(rows[0]) == {
        "id",
        "title",
        "severity",
        "blocking_at",
        "tags",
        "severity_by_target",
        "scope",
        "rationale",
        "fix",
        "citations",
    }
