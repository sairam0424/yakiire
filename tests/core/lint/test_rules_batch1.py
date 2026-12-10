"""The first batch of rules as a whole: layout, frontmatter, hooks, names, descriptions and the body
(27 of the 46 rules of the catalog, plan S5).

Each family module builds its rules from the catalog (a check never restates what a rule is) and
the package assembles them in id order; the registry then gives them to a run. The two committed
fixtures pass every one of them at every tier, and no rule raises, whatever a file holds: a check
that cannot judge an input is skipped by the engine (`needs`) or says so itself, and the run has no
internal error.
"""

from pathlib import Path
from types import ModuleType

import pytest

from tests.core.lint.helpers import lint_folder, lint_text, skill_text, write_files
from tests.support.paths import FIXTURES
from yakiire.core.lint import rules as rules_package
from yakiire.core.lint.catalog import BY_ID
from yakiire.core.lint.models import Rule
from yakiire.core.lint.registry import list_rules, rules
from yakiire.core.lint.rules import body, description, fm_types, frontmatter, hooks, layout, name
from yakiire.core.skillfmt.constants import TIERS, Tier

NEEDS = {
    "SK-LAY-001": "none",
    "SK-LAY-002": "none",
    "SK-LAY-003": "none",
    "SK-FM-001": "none",
    "SK-FM-002": "text",
    "SK-FM-003": "text",
    "SK-FM-004": "fm",
    "SK-FM-005": "fm",
    "SK-FM-006": "fm",
    "SK-FM-007": "fm",
    "SK-HOOK-001": "fm",
    "SK-NAME-001": "fm",
    "SK-NAME-002": "fm",
    "SK-NAME-003": "fm",
    "SK-NAME-004": "fm",
    "SK-NAME-005": "fm",
    "SK-DESC-001": "fm",
    "SK-DESC-002": "fm",
    "SK-DESC-003": "fm",
    "SK-DESC-004": "fm",
    "SK-DESC-005": "fm",
    "SK-DESC-006": "fm",
    "SK-DESC-007": "fm",
    "SK-BODY-001": "text",
    "SK-BODY-002": "body",
    "SK-BODY-003": "body",
    "SK-BODY-004": "fm",
}
FAMILIES = ("SK-LAY", "SK-FM", "SK-HOOK", "SK-NAME", "SK-DESC", "SK-BODY")
MODULES: dict[str, tuple[ModuleType, ...]] = {
    "SK-LAY": (layout,),
    "SK-FM": (frontmatter, fm_types),
    "SK-HOOK": (hooks,),
    "SK-NAME": (name,),
    "SK-DESC": (description,),
    "SK-BODY": (body,),
}


def _built_in() -> dict[str, Rule]:
    found = {item.spec.id: item for item in rules_package.ALL_RULES if isinstance(item, Rule)}
    return {rule_id: found[rule_id] for rule_id in NEEDS}


# --- the assembly -----------------------------------------------------------------------------


def test_the_batch_is_twenty_seven_rules_of_the_catalog() -> None:
    assert len(NEEDS) == 27
    assert all(rule_id in BY_ID for rule_id in NEEDS)
    assert {rule_id.rpartition("-")[0] for rule_id in NEEDS} == set(FAMILIES)


def test_every_rule_of_the_batch_is_in_the_assembly_exactly_once_with_the_catalog_spec() -> None:
    ids = [item.spec.id for item in rules_package.ALL_RULES]
    for rule_id, item in _built_in().items():
        assert ids.count(rule_id) == 1
        assert item.spec is BY_ID[rule_id]


def test_each_rule_needs_the_input_the_plan_gives_it() -> None:
    assert {rule_id: item.needs for rule_id, item in _built_in().items()} == NEEDS


def test_every_rule_of_the_batch_is_a_skill_rule_with_no_plugin_check() -> None:
    for item in _built_in().values():
        assert item.spec.scope == "skill"
        assert item.plugin_check is None


def test_the_assembly_is_in_id_order() -> None:
    ids = [item.spec.id for item in rules_package.ALL_RULES]
    assert ids == sorted(ids)


def test_each_family_module_holds_the_rules_of_its_family_in_id_order() -> None:
    for prefix, modules in MODULES.items():
        held = sorted(item.spec.id for module in modules for item in module.RULES)
        assert held == sorted(rule_id for rule_id in NEEDS if rule_id.startswith(prefix + "-"))
        for module in modules:
            ids = [item.spec.id for item in module.RULES]
            assert ids == sorted(ids)


def test_the_registry_gives_a_run_the_rules_of_the_batch() -> None:
    held = {item.spec.id for item in rules()}
    assert set(NEEDS) <= held
    assert {spec.id for spec in list_rules()} >= set(NEEDS)


def test_a_check_is_a_function_of_the_module_that_defines_it() -> None:
    for item in _built_in().values():
        assert item.check.__module__.startswith("yakiire.core.lint.rules.")
        assert item.check.__name__ == item.spec.id.removeprefix("SK-").lower().replace("-", "_")


# --- the fixtures and hostile files -----------------------------------------------------------


@pytest.mark.parametrize("fixture", ["checking-api-health", "plug-skill"])
@pytest.mark.parametrize("tier", TIERS)
def test_a_committed_fixture_passes_all_twenty_seven_rules_at_every_tier(
    fixture: str, tier: Tier
) -> None:
    result = lint_folder(FIXTURES / "skills" / fixture, *FAMILIES, tier=tier)
    assert result.findings == ()
    assert [item.status for item in result.outcomes if item.status != "n/a"] == ["pass"] * 27
    assert (result.summary.gate, result.internal_errors, result.partial) == ("pass", (), False)


HOSTILE = [
    "",
    "---",
    "---\n",
    "---\n---\n",
    "\ufeff---\nname: a\n---\n",
    "---\n- a\n- b\n---\n",
    "---\nname: 5\ndescription: [a, b]\n---\n",
    "---\nname: {a: b}\ndescription: ~\nhooks: 7\nmetadata: x\n---\n",
    "---\nname: a\nname: b\n---\n",
    "---\nname: !!python/object:os.system x\n---\n",
    "---\nhooks:\n  Stop: [1, 2]\n  PreToolUse:\n    - hooks: {a: b}\n---\n",
    "---\nmetadata:\n  1: [a]\n  ? [x, y]\n  : z\n---\n",
    "---\nname: a\n" + "k: [" * 40 + "\n---\n",
    "---\nname: " + "x" * 70_000 + "\n---\n",
    "---\nname: a\r\ndescription: b\r\n---\r\nbody\r\n",
    "---\nname: \x85\ndescription:  \n---\n",
    "---\ntrue: 1\n0x10: 2\nnull: 3\n---\nbody\n",
    "---\neffort: [a]\ncontext: {}\nshell: ~\ncompatibility: {}\n---\n",
    "x\n" * 3000,
]


@pytest.mark.parametrize("text", HOSTILE, ids=[f"hostile-{n}" for n in range(len(HOSTILE))])
@pytest.mark.parametrize("tier", ["domain", "always-on"])
def test_no_rule_of_the_batch_raises_whatever_the_file_holds(text: str, tier: Tier) -> None:
    result = lint_text(text, *FAMILIES, tier=tier, dir_name="demo")
    assert result.internal_errors == ()
    assert result.partial is False


def test_a_skill_that_is_not_text_does_not_raise_either(tmp_path: Path) -> None:
    root = write_files(tmp_path / "demo", {"SKILL.md": "x"})
    (root / "SKILL.md").write_bytes(b"\xff\xfe\x00---\n")
    assert lint_folder(root, *FAMILIES).internal_errors == ()


EVERY_FIELD = """\
name: demo
description: Runs the demo checks. Use when the user asks for a demo.
when_to_use: Use it when the demo is asked for.
argument-hint: "[file]"
arguments: [first, second]
disable-model-invocation: false
user-invocable: yes
allowed-tools: Read Grep
disallowed-tools: Bash
model: opus
effort: max
context: fork
agent: reviewer
background: 0
hooks:
  PreToolUse:
    - matcher: Bash
      hooks:
        - type: command
          command: ./check.sh
          if: "Bash(git *)"
paths: src/**
shell: powershell
metadata:
  author: ada
license: MIT
compatibility: Needs git and Python 3.12
"""


@pytest.mark.parametrize("tier", TIERS)
def test_a_skill_that_uses_all_twenty_fields_well_passes_every_rule(tier: Tier) -> None:
    result = lint_text(skill_text(EVERY_FIELD.rstrip("\n")), *FAMILIES, tier=tier)
    assert result.findings == ()
    assert result.internal_errors == ()
    assert [item.status for item in result.outcomes if item.status != "n/a"] == ["pass"] * 27
