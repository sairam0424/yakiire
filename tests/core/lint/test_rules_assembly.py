"""`ALL_RULES`: the built-in rules, each one a catalog row with its check (S01 3, plan S4 to S7).

The families of checks arrive in later steps and add themselves to the assembly; what has to hold at
every step is pinned here: every rule is a catalog rule carrying the catalog's own `RuleSpec`
object, no id appears twice, and a rule has the class its scope names. The test that every one of
the 46 catalog ids has exactly one check (and the other way round) is added by the step that builds
the last family, S7, when it can pass.
"""

from yakiire.core.lint.catalog import BY_ID
from yakiire.core.lint.models import PluginRule, Rule
from yakiire.core.lint.rules import ALL_RULES


def test_the_assembly_is_a_tuple_of_rules() -> None:
    assert isinstance(ALL_RULES, tuple)
    assert all(isinstance(item, Rule | PluginRule) for item in ALL_RULES)


def test_every_built_in_rule_is_a_catalog_rule_with_the_catalog_spec() -> None:
    for item in ALL_RULES:
        assert item.spec.id in BY_ID
        assert item.spec is BY_ID[item.spec.id]


def test_no_rule_id_appears_twice() -> None:
    ids = [item.spec.id for item in ALL_RULES]
    assert len(set(ids)) == len(ids)


def test_a_plugin_scope_rule_is_a_plugin_rule_and_the_others_are_rules() -> None:
    for item in ALL_RULES:
        assert isinstance(item, PluginRule) == (item.spec.scope == "plugin")
