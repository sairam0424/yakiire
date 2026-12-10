"""SK-EXT-001 is a built-in rule of the assembly and an opt-in one of every selection.

The rule maps what `claude plugin validate` says into findings. It is registered in `ALL_RULES` like
every other built-in rule, and `registry.OPT_IN_RULES` keeps it out of every selection made without
`claude_validate`: a default run has no row for it, not even an `n/a` one, and a run that asks for
the validation takes it in. These tests use the real registry and the real rule, not an invented
one.
"""

from pathlib import Path

from tests.core.lint.helpers import write_files
from yakiire.core.lint import registry
from yakiire.core.lint import rules as rules_package
from yakiire.core.lint.engine import lint_plugin
from yakiire.core.lint.models import LintContext, PluginRule
from yakiire.core.lint.registry import OPT_IN_RULES, Selection, resolve_selection
from yakiire.core.lint.rules import plugin
from yakiire.core.skillfmt.models import PluginRef

EXT_ID = "SK-EXT-001"
OWN_TAG = "@ours"


def _ids(chosen: Selection) -> set[str]:
    return {item.spec.id for item in chosen.rules}


def test_the_opt_in_rule_is_in_the_assembly_once_as_the_rule_the_plugin_module_built() -> None:
    held = [item for item in rules_package.ALL_RULES if item.spec.id == EXT_ID]
    assert len(held) == 1
    assert held[0] is plugin.EXT_RULE
    assert isinstance(held[0], PluginRule)


def test_the_registry_lists_the_opt_in_rule_with_the_built_in_rules() -> None:
    assert plugin.EXT_RULE in registry.rules()


def test_the_assembly_keeps_its_id_order_with_the_opt_in_rule_in_it() -> None:
    ids = [item.spec.id for item in rules_package.ALL_RULES]
    assert EXT_ID in ids
    assert ids == sorted(ids)


def test_the_opt_in_rule_is_the_one_built_in_rule_the_registry_leaves_out_by_default() -> None:
    built_in = {item.spec.id for item in rules_package.ALL_RULES}
    assert EXT_ID in OPT_IN_RULES
    assert built_in & OPT_IN_RULES == {EXT_ID}


def test_a_default_selection_leaves_the_opt_in_rule_out_and_keeps_every_other_built_in() -> None:
    chosen = resolve_selection((), (), "domain")
    expected = {item.spec.id for item in rules_package.ALL_RULES} - {EXT_ID}
    assert _ids(chosen) >= expected
    assert EXT_ID not in _ids(chosen)
    assert EXT_ID not in chosen.active
    assert "SK-PLG-001" in chosen.active
    assert EXT_ID not in {item.spec.id for item in chosen.for_scope("plugin")}


def test_naming_the_opt_in_rule_does_not_take_it_in_without_the_validation() -> None:
    for token in (EXT_ID, "SK-EXT", OWN_TAG):
        chosen = resolve_selection((token,), (), "domain")
        assert EXT_ID not in _ids(chosen)
        assert EXT_ID not in chosen.active


def test_a_selection_that_asks_for_the_validation_holds_the_opt_in_rule_and_runs_it() -> None:
    chosen = resolve_selection((), (), "domain", claude_validate=True)
    assert EXT_ID in _ids(chosen)
    assert EXT_ID in chosen.active
    assert EXT_ID in {item.spec.id for item in chosen.for_scope("plugin")}
    assert EXT_ID not in {item.spec.id for item in chosen.for_scope("skill")}
    assert _ids(chosen) >= {item.spec.id for item in rules_package.ALL_RULES}


def test_selecting_the_opt_in_rule_with_the_validation_runs_it_alone() -> None:
    for token in (EXT_ID, "SK-EXT"):
        chosen = resolve_selection((token,), (), "domain", claude_validate=True)
        assert chosen.active == frozenset({EXT_ID})


def test_the_tag_of_the_rule_with_the_validation_runs_it_with_the_other_rules_of_the_tag() -> None:
    chosen = resolve_selection((OWN_TAG,), (), "domain", claude_validate=True)
    assert EXT_ID in chosen.active
    assert "SK-PLG-001" in chosen.active


def test_the_opt_in_rule_can_be_ignored_like_any_warning() -> None:
    chosen = resolve_selection((), (EXT_ID,), "domain", claude_validate=True)
    assert EXT_ID in _ids(chosen)
    assert EXT_ID not in chosen.active


def test_a_default_run_on_a_plugin_has_no_row_for_the_opt_in_rule(tmp_path: Path) -> None:
    root = write_files(tmp_path / "plug", {".claude-plugin/plugin.json": "{}", "README.md": "x"})
    result = lint_plugin(PluginRef(path=root, display="plug"), LintContext())
    assert [item.spec.id for item in result.outcomes] == ["SK-PLG-001", "SK-SEC-001"]
