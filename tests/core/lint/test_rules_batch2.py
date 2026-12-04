"""The second batch of rules as a whole: references, portability, scripts, security, configuration
and the plugin rule (14 of the 46 rules of the catalog, plan S6).

Each family module builds its rules from the catalog, the package assembles them in id order and
the registry gives them to a run. The two committed fixtures pass every one of them at every tier
and for every target, and no rule raises whatever a file or a folder holds: a check that cannot
judge an input is skipped by the engine (`needs`) or says so itself, and the run has no internal
error. SK-EXT-001, the opt-in rule, is in the assembly too and left out of every default selection
(`test_rules_ext_registered.py`).
"""

import dataclasses
import os
from pathlib import Path
from types import ModuleType

import pytest

from tests.core.lint.folders import Files, skill_folder
from tests.core.lint.helpers import lint_folder, lint_text, skill_text, verdicts, write_files
from tests.support.paths import FIXTURES
from yakiire.core.lint import rules as rules_package
from yakiire.core.lint.catalog import BY_ID
from yakiire.core.lint.engine import lint_plugin
from yakiire.core.lint.models import PluginRule, Rule
from yakiire.core.lint.rules import config_rule, links, paths, plugin, portability, refs, security
from yakiire.core.skillfmt.constants import TARGETS, TIERS, Target, Tier
from yakiire.core.skillfmt.models import PluginRef

NEEDS = {
    "SK-REF-001": "body",
    "SK-REF-002": "body",
    "SK-REF-003": "none",
    "SK-REF-004": "body",
    "SK-PORT-001": "fm",
    "SK-PORT-002": "text",
    "SK-PORT-003": "body",
    "SK-PORT-004": "body",
    "SK-SCRIPT-001": "none",
    "SK-SEC-001": "none",
    "SK-SEC-002": "fm",
    "SK-SEC-003": "text",
    "SK-CFG-001": "body",
}
FAMILIES = ("SK-REF", "SK-PORT", "SK-SCRIPT", "SK-SEC", "SK-CFG")
MODULES: dict[str, tuple[ModuleType, ...]] = {
    "SK-REF": (refs,),
    "SK-PORT": (portability,),
    "SK-SCRIPT": (portability,),
    "SK-SEC": (security,),
    "SK-CFG": (config_rule,),
}


def _built_in() -> dict[str, Rule]:
    found = {item.spec.id: item for item in rules_package.ALL_RULES if isinstance(item, Rule)}
    return {rule_id: found[rule_id] for rule_id in NEEDS}


# --- the assembly ----------------------------------------------------------------------------


def test_the_batch_is_thirteen_skill_rules_and_one_plugin_rule_of_the_catalog() -> None:
    assert len(NEEDS) == 13
    assert all(rule_id in BY_ID for rule_id in NEEDS)
    assert {rule_id.rpartition("-")[0] for rule_id in NEEDS} == set(FAMILIES) | {"SK-SCRIPT"}


def test_every_rule_of_the_batch_is_in_the_assembly_exactly_once_with_the_catalog_spec() -> None:
    ids = [item.spec.id for item in rules_package.ALL_RULES]
    for rule_id, item in _built_in().items():
        assert ids.count(rule_id) == 1
        assert item.spec is BY_ID[rule_id]
    assert ids.count("SK-PLG-001") == 1


def test_each_rule_needs_the_input_the_plan_gives_it() -> None:
    assert {rule_id: item.needs for rule_id, item in _built_in().items()} == NEEDS


def test_only_the_security_rule_that_also_runs_on_a_plugin_has_a_plugin_check() -> None:
    for rule_id, item in _built_in().items():
        assert (item.plugin_check is not None) == (rule_id == "SK-SEC-001")
        assert item.spec.scope == ("both" if rule_id == "SK-SEC-001" else "skill")


def test_the_plugin_rule_is_a_plugin_rule_with_the_catalog_spec() -> None:
    (item,) = [item for item in rules_package.ALL_RULES if item.spec.id == "SK-PLG-001"]
    assert isinstance(item, PluginRule)
    assert item.spec is BY_ID["SK-PLG-001"]
    assert item.check is plugin.plg_001


def test_each_family_module_holds_the_rules_of_its_family_in_id_order() -> None:
    for prefix, modules in MODULES.items():
        held = sorted(item.spec.id for module in modules for item in module.RULES)
        assert [rule_id for rule_id in held if rule_id.startswith(prefix + "-")] == sorted(
            rule_id for rule_id in NEEDS if rule_id.startswith(prefix + "-")
        )
        for module in modules:
            ids = [item.spec.id for item in module.RULES]
            assert ids == sorted(ids)


def test_a_check_is_a_function_of_the_module_that_defines_it() -> None:
    for item in _built_in().values():
        assert item.check.__module__.startswith("yakiire.core.lint.rules.")
        assert item.check.__name__ == item.spec.id.removeprefix("SK-").lower().replace("-", "_")


def test_the_plugin_side_of_the_security_rule_has_its_own_function() -> None:
    (item,) = [item for item in rules_package.ALL_RULES if item.spec.id == "SK-SEC-001"]
    assert isinstance(item, Rule)
    assert item.plugin_check is security.sec_001_plugin


# --- the values of the helper modules --------------------------------------------------------


@pytest.mark.parametrize("cls", [paths.Resolved, links.Reference], ids=["Resolved", "Reference"])
def test_a_value_of_the_file_rules_is_a_frozen_slotted_dataclass_that_compares_by_value(
    cls: type,
) -> None:
    params = vars(cls)["__dataclass_params__"]
    assert (params.frozen, params.eq) == (True, True)
    assert "__slots__" in vars(cls)
    assert dataclasses.is_dataclass(cls)


# --- the fixtures ----------------------------------------------------------------------------


@pytest.mark.parametrize("fixture", ["checking-api-health", "plug-skill"])
@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize("target", TARGETS)
def test_a_committed_fixture_passes_all_thirteen_rules_at_every_tier_for_every_target(
    fixture: str, tier: Tier, target: Target
) -> None:
    result = lint_folder(FIXTURES / "skills" / fixture, *FAMILIES, tier=tier, targets=(target,))
    assert result.findings == ()
    assert [item.status for item in result.outcomes if item.status != "n/a"] == ["pass"] * 13
    assert (result.summary.gate, result.internal_errors, result.partial) == ("pass", (), False)


@pytest.mark.parametrize("tier", TIERS)
def test_the_committed_plugin_fixture_passes_the_plugin_rules(tier: Tier) -> None:
    from tests.core.lint.helpers import context

    ctx = context(select=("SK-SEC-001", "SK-PLG-001"), tier=tier)
    result = lint_plugin(PluginRef(path=FIXTURES / "plugins" / "minimal", display="minimal"), ctx)
    assert result.findings == ()
    assert [item.status for item in result.outcomes if item.status != "n/a"] == ["pass", "pass"]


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
paths: src/**
shell: powershell
metadata:
  author: ada
license: MIT
compatibility: Needs git and Python 3.12
"""


@pytest.mark.parametrize("tier", TIERS)
def test_a_skill_that_uses_nineteen_fields_well_passes_every_rule_for_claude_code(
    tier: Tier,
) -> None:
    result = lint_text(
        skill_text(EVERY_FIELD.rstrip("\n")), *FAMILIES, tier=tier, targets=("claude-code",)
    )
    assert result.findings == ()
    assert result.internal_errors == ()


def test_the_twentieth_field_is_the_one_security_flags() -> None:
    hooks = "hooks:\n  Stop:\n    - hooks:\n        - type: command\n          command: ./check.sh"
    result = lint_text(
        skill_text(EVERY_FIELD.rstrip("\n") + "\n" + hooks), *FAMILIES, targets=("claude-code",)
    )
    assert verdicts(result) == [("SK-SEC-002", "warn", "frontmatter_hooks")]


# --- hostile input ---------------------------------------------------------------------------

HOSTILE = [
    "",
    "---",
    "---\n---\n",
    "\ufeff---\nname: a\n---\n",
    "---\nname: 5\ndescription: [a, b]\nhooks: 7\nallowed-tools: {a: b}\n---\n",
    "---\nname: a\n---\n" + "[a](" * 5_000 + "\n",
    "---\nname: a\n---\n" + "](<" * 4_000 + "\n",
    "---\nname: a\n---\n" + "`" * 9_000 + "\n",
    "---\nname: a\n---\n" + "scripts/a " * 1_500 + "\n",
    "---\nname: a\n---\n" + "<details>\n" * 500,
    "---\nname: a\n---\n" + "## Old patterns\n" * 500 + "currently\n",
    "---\nname: a\n---\n" + "yakiire:ignore\n" * 300,
    "---\nname: a\n---\n" + "\u200b" * 50_000 + "\n",
    "---\nname: a\n---\n" + "x" * 200_000,
    "---\nname: a\r\ndescription: b\r\n---\r\nbody scripts\\a.py\r\n",
    "---\nname: \x85\ndescription: \u2028\n---\n[a](%00%0a%2e%2e/%2e%2e/x)\n",
    "---\nname: a\n---\n[a](" + "%2e%2e/" * 3_000 + "x)\n",
    "---\nname: a\n---\n" + "```\n" * 2_000,
    "x\n" * 3_000,
]


@pytest.mark.parametrize("text", HOSTILE, ids=[f"hostile-{n}" for n in range(len(HOSTILE))])
@pytest.mark.parametrize("tier", ["domain", "always-on"])
def test_no_rule_of_the_batch_raises_whatever_the_file_holds(text: str, tier: Tier) -> None:
    result = lint_text(text, *FAMILIES, tier=tier, dir_name="demo")
    assert result.internal_errors == ()
    assert result.partial is False or len(result.findings) >= 10_000


def test_no_rule_of_the_batch_raises_whatever_the_folder_holds(tmp_path: Path) -> None:
    files: Files = {
        "scripts/bin": b"\xff\xfe\x00input(",
        "scripts/ok.py": "input()\n",
        "references/long.md": "x\n" * 300,
        "references/bad.md": b"\xff[a](b.md)",
        f"references/{'d' * 100}/{'e' * 100}/deep.md": "[a](../../x.md)\n",
        "a\nb\x1b/odd.md": "[x](../up.md)\n",
        "assets/data.json": "{}",
    }
    root = skill_folder(
        tmp_path,
        "scripts/ok.py references/long.md references/bad.md [a](../up.md) scripts\\ok.py\n"
        "[l](references/loop/x.md) [d](references/dangling.md)\n",
        files,
    )
    os.symlink("loop", root / "references" / "loop")
    os.symlink("nowhere", root / "references" / "dangling.md")
    os.symlink("/dev/null", root / "scripts" / "null.py")
    os.mkfifo(root / "scripts" / "pipe")
    result = lint_folder(root, *FAMILIES)
    assert result.internal_errors == ()
    assert result.partial is False


def test_a_skill_with_thirty_thousand_distinct_missing_files_ends_at_the_cap(
    tmp_path: Path,
) -> None:
    body = "\n".join(f"scripts/m{number}.py" for number in range(30_000)) + "\n"
    result = lint_folder(skill_folder(tmp_path, body), "SK-REF-001")
    assert len(result.findings) == 10_000
    assert result.partial is True
    assert result.internal_errors == ()


def test_two_runs_on_one_folder_give_the_same_findings_in_the_same_order(tmp_path: Path) -> None:
    root = skill_folder(
        tmp_path,
        "scripts/a.py [x](../up.md) currently /Users/ada brew\n\n```\nbrew install x\n```\n",
        {"scripts/ask.py": "input()\n", "references/long.md": "x\n" * 150},
    )
    first = lint_folder(root, *FAMILIES, tier="core")
    second = lint_folder(root, *FAMILIES, tier="core")
    assert verdicts(first) == verdicts(second)
    assert [item.to_dict() for item in first.findings] == [
        item.to_dict() for item in second.findings
    ]
    keys = [(item.file, item.line, item.col, item.rule_id) for item in first.findings]
    assert keys == sorted(keys)
    assert len(keys) >= 6


def test_a_plain_skill_text_with_a_stray_hidden_character_is_found_by_the_family_run() -> None:
    result = lint_text(
        skill_text("name: demo\ndescription: Use when asked.", "a\u200bb\n"), *FAMILIES
    )
    assert verdicts(result) == [("SK-SEC-003", "error", "invisible_character")]


def test_the_manifest_of_a_plugin_that_declares_servers_and_a_missing_folder_gets_both_findings(
    tmp_path: Path,
) -> None:
    from tests.core.lint.helpers import context

    manifest = '{"mcpServers": {}, "experimental": {"evals": "gone"}}'
    root = write_files(tmp_path / "plug", {".claude-plugin/plugin.json": manifest})
    ctx = context(select=("SK-SEC-001", "SK-PLG-001"))
    result = lint_plugin(PluginRef(path=root, display="plug"), ctx)
    assert verdicts(result) == [
        ("SK-PLG-001", "error", "eval_dir_missing"),
        ("SK-SEC-001", "error", "mcp_surface"),
    ]
    assert result.summary.gate == "fail"
