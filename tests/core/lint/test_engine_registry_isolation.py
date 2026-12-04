"""The rule registry as the engine test modules see it: empty, so only invented rules run.

`conftest.py` of this folder empties the built-in rules (`registry.ALL_RULES`) for every test
module whose file name starts with `test_engine`, and restores them afterwards. That is the premise
the engine tests were written under (step 4, a registry of invented `SK-TST-nnn` rules): an
outcome row of a run is a row of one of those rules, however many built-in rules exist by now.
This module is itself an engine test module, so it sees the empty registry;
`test_rules_registry_isolation.py` is a rule test module and sees the real one.
"""

from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.core.lint.helpers import (
    GOOD_SKILL,
    context,
    parsed,
    plugin_rule,
    rule,
    write_files,
)
from yakiire.core.lint import registry
from yakiire.core.lint import rules as rules_package
from yakiire.core.lint.engine import lint_paths, lint_plugin, lint_skill
from yakiire.core.lint.registry import resolve_selection
from yakiire.core.skillfmt.models import PluginRef

REAL_RULE_IDS = frozenset(item.spec.id for item in rules_package.ALL_RULES)


def _built_in_rules_are_registered() -> bool:
    return registry.rules()[: len(rules_package.ALL_RULES)] == rules_package.ALL_RULES


@pytest.fixture(scope="module", autouse=True)
def _real_rules_are_back_once_the_module_is_done() -> Iterator[None]:
    """Runs before the first test of the module and after the last, outside the conftest fixture
    (a module fixture is set up before a function fixture and torn down after it)."""
    assert _built_in_rules_are_registered()
    yield
    assert _built_in_rules_are_registered()


def test_an_engine_test_module_sees_no_built_in_rule() -> None:
    assert REAL_RULE_IDS
    assert not _built_in_rules_are_registered()
    assert not {item.spec.id for item in registry.rules()} & REAL_RULE_IDS


def test_the_selection_of_an_engine_test_holds_no_built_in_rule() -> None:
    chosen = resolve_selection((), (), "domain")
    assert not {item.spec.id for item in chosen.rules} & REAL_RULE_IDS


def test_the_outcomes_of_a_skill_are_the_invented_rules_and_nothing_else() -> None:
    result = lint_skill(parsed(), context(rule("SK-TST-002"), rule("SK-TST-001")))
    assert [item.spec.id for item in result.outcomes] == ["SK-TST-001", "SK-TST-002"]


def test_the_outcomes_of_a_plugin_are_the_invented_rules_and_nothing_else(tmp_path: Path) -> None:
    root = write_files(tmp_path / "plug", {".claude-plugin/plugin.json": "{}"})
    ref = PluginRef(path=root, display="plug")
    result = lint_plugin(ref, context(plugin_rule("SK-TST-001")))
    assert [item.spec.id for item in result.outcomes] == ["SK-TST-001"]


def test_every_result_of_a_whole_run_holds_the_invented_rules_and_nothing_else(
    tmp_path: Path,
) -> None:
    write_files(tmp_path, {"a/SKILL.md": GOOD_SKILL, "z/.claude-plugin/plugin.json": "{}"})
    ctx = context(rule("SK-TST-001"), plugin_rule("SK-TST-002"))
    report = lint_paths([tmp_path / "a", tmp_path / "z"], ctx)
    assert [[item.spec.id for item in result.outcomes] for result in report.skills] == [
        ["SK-TST-001"],
        ["SK-TST-002"],
    ]
