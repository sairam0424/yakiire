"""The assembly of the 46 rules is complete, and the workflow family is part of it (plan S7).

`test_rules_assembly.py` promised this test for the step that builds the last family: every one of
the 46 catalog ids has exactly one check, and every check is a catalog id. The two workflow modules
(`workflow_steps` holds the reading of the body, `workflow` the four rules) import neither the YAML
nor the Markdown library, like the rest of the rules; the Markdown parser is loaded by the first
rule that needs it.
"""

import subprocess
import sys

import pytest

from tests.support.paths import SRC
from yakiire.core.lint.catalog import BY_ID, CATALOG
from yakiire.core.lint.models import PluginRule, Rule
from yakiire.core.lint.registry import rules
from yakiire.core.lint.rules import ALL_RULES, workflow
from yakiire.core.lint.rules.workflow import wf_001, wf_002, wf_003, wf_004

WF_IDS = ["SK-WF-001", "SK-WF-002", "SK-WF-003", "SK-WF-004"]


def _probe(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, cwd=SRC, check=False
    )


def test_every_catalog_rule_has_exactly_one_check_and_every_check_is_a_catalog_rule() -> None:
    ids = [item.spec.id for item in ALL_RULES]
    assert len(ids) == 46
    assert sorted(ids) == sorted(spec.id for spec in CATALOG)
    assert set(ids) == set(BY_ID)


def test_the_registry_starts_from_the_whole_assembly() -> None:
    assert rules()[: len(ALL_RULES)] == ALL_RULES


def test_the_workflow_rules_are_four_skill_rules_with_the_catalog_spec() -> None:
    assert [item.spec.id for item in workflow.RULES] == WF_IDS
    for item in workflow.RULES:
        assert isinstance(item, Rule)
        assert item.spec is BY_ID[item.spec.id]
        assert item.spec.scope == "skill"
        assert item.plugin_check is None
        assert item.needs == "body"


def test_the_workflow_rules_run_the_checks_of_the_module() -> None:
    assert [item.check for item in workflow.RULES] == [wf_001, wf_002, wf_003, wf_004]


def test_the_assembly_holds_the_workflow_rules_once_each_in_id_order() -> None:
    ids = [item.spec.id for item in ALL_RULES]
    assert [rule_id for rule_id in ids if rule_id.startswith("SK-WF-")] == WF_IDS
    assert ids == sorted(ids)
    for rule_id in WF_IDS:
        found = [item for item in ALL_RULES if item.spec.id == rule_id]
        assert len(found) == 1
        assert not isinstance(found[0], PluginRule)


def test_the_catalog_gives_the_workflow_rules_their_severities_and_tiers() -> None:
    assert [(BY_ID[rule_id].severity, BY_ID[rule_id].blocking_at) for rule_id in WF_IDS] == [
        ("warn", "core"),
        ("warn", "core"),
        ("warn", "core"),
        ("info", None),
    ]
    assert [BY_ID[rule_id].tags for rule_id in WF_IDS] == [
        ("@uber",),
        ("@uber",),
        ("@uber",),
        ("@platform",),
    ]


@pytest.mark.parametrize("module", ["workflow_steps", "workflow"])
def test_a_workflow_module_imports_neither_the_yaml_nor_the_markdown_library(module: str) -> None:
    code = (
        "import sys\n"
        f"import yakiire.core.lint.rules.{module}\n"
        "print(','.join(sorted(m for m in ('ruamel', 'markdown_it', 'typer') if m in sys.modules)))"
    )
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_the_markdown_library_is_loaded_by_the_first_rule_that_reads_a_body() -> None:
    code = (
        "import sys\n"
        "from yakiire.core.lint.rules.workflow_steps import extract_steps\n"
        "print('markdown_it' in sys.modules)\n"
        "extract_steps('1. a\\n2. b\\n', 1)\n"
        "print('markdown_it' in sys.modules)\n"
    )
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["False", "True"]
