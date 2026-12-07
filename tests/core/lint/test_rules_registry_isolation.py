"""The rule registry as a rule test module sees it: the real built-in rules, whole.

`conftest.py` of this folder empties the registry only for the modules whose file name starts with
`test_engine` (see `test_engine_registry_isolation.py`, which sees it empty). A rule test, or a test
of a whole run, must see every real rule, and must see it again after the engine modules have run
in the same session: in the full run this module comes after them, so it also holds that the
conftest restores what it emptied.
"""

from tests.core.lint.helpers import context, parsed, rule
from yakiire.core.lint import registry
from yakiire.core.lint import rules as rules_package
from yakiire.core.lint.engine import lint_skill
from yakiire.core.lint.registry import resolve_selection

# An opt-in rule (SK-EXT-001) is a built-in rule that every selection leaves out unless the run asks
# for `claude_validate`: the ids a default selection holds are the built-in ones without it.
BUILT_IN_IDS = frozenset(
    item.spec.id for item in rules_package.ALL_RULES if item.spec.id not in registry.OPT_IN_RULES
)
BUILT_IN_SKILL_IDS = frozenset(
    item.spec.id for item in rules_package.ALL_RULES if item.spec.scope == "skill"
)


def test_a_rule_test_module_sees_every_built_in_rule() -> None:
    assert registry.rules()[: len(rules_package.ALL_RULES)] == rules_package.ALL_RULES


def test_the_selection_of_a_rule_test_holds_every_built_in_rule_beside_an_invented_one() -> None:
    chosen = resolve_selection((), (), "domain", (rule("SK-TST-001"),))
    chosen_ids = {item.spec.id for item in chosen.rules}
    assert chosen_ids >= BUILT_IN_IDS
    assert "SK-TST-001" in chosen_ids


def test_the_outcomes_of_a_skill_hold_the_built_in_rules_beside_the_invented_one() -> None:
    result = lint_skill(parsed(), context(rule("SK-TST-001")))
    outcome_ids = {item.spec.id for item in result.outcomes}
    assert BUILT_IN_SKILL_IDS
    assert outcome_ids >= BUILT_IN_SKILL_IDS
    assert "SK-TST-001" in outcome_ids
