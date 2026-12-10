"""Which rules a run uses: `--select`, `--ignore`, the opt-in rule and the in-process registry.

A token starting with `@` is a tag; any other token is an id or a prefix that ends at a hyphen
(`SK-FM` selects `SK-FM-001`, `SK-F` selects nothing). The tokens are a union; none at all means
every rule, except the opt-in `SK-EXT-001`, which needs `--claude-validate`. A token that names
nothing known is a usage error that lists the valid tags. `--ignore` deselects a rule (it shows as
`n/a`) and is legal only for a default-warn or default-info rule and only at tier domain. The tests
run on synthetic rules (ids `SK-TST-nnn`, `SK-TSX-nnn`); the catalog supplies the known ids, tags
and prefixes, so a token like `SK-FM` is valid before any real rule is built.
"""

from collections.abc import Iterable, Iterator
from typing import Final

import pytest

from tests.core.lint.helpers import emits, plugin_rule, rule, spec
from yakiire.core.lint import registry
from yakiire.core.lint.catalog import CATALOG
from yakiire.core.lint.models import AnyRule, Rule
from yakiire.core.lint.registry import (
    OPT_IN_RULES,
    list_rules,
    register_rule,
    resolve_selection,
    rules,
)
from yakiire.core.skillfmt.constants import Severity, Tier
from yakiire.core.skillfmt.errors import UsageError

SYNTHETIC_PREFIXES: Final = ("SK-TST-", "SK-TSX-")


@pytest.fixture
def clean_registry(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """An empty in-process registry, restored when the test ends."""
    monkeypatch.setattr(registry, "_registered", ())
    yield


def _tagged(identifier: str, *tags: str, severity: Severity = "warn") -> Rule:
    return Rule(spec(identifier, severity, None, tags=tags), emits(()))


def _pool() -> tuple[AnyRule, ...]:
    return (
        _tagged("SK-TST-001", "@spec", severity="error"),
        _tagged("SK-TST-002", "@ours"),
        _tagged("SK-TST-003", "@ours", "@uber"),
        _tagged("SK-TSX-001", "@platform", severity="info"),
        plugin_rule("SK-TSX-002"),
    )


def _synthetic(ids: Iterable[str]) -> set[str]:
    """The invented ids among `ids`: the built-in rules that exist later take part in a run but
    never change what these tests count."""
    return {identifier for identifier in ids if identifier.startswith(SYNTHETIC_PREFIXES)}


def _active(*select: str, ignore: tuple[str, ...] = (), tier: Tier = "domain") -> set[str]:
    return _synthetic(resolve_selection(select, ignore, tier, _pool()).active)


# --- tokens -----------------------------------------------------------------------------------


def test_no_token_selects_every_rule() -> None:
    chosen = resolve_selection((), (), "domain", _pool())
    assert _synthetic(chosen.active) == {rule.spec.id for rule in _pool()}


def test_an_exact_id_selects_that_rule_only() -> None:
    assert _active("SK-TST-002") == {"SK-TST-002"}


def test_a_prefix_ends_at_a_hyphen() -> None:
    assert _active("SK-TST") == {"SK-TST-001", "SK-TST-002", "SK-TST-003"}
    assert _active("SK-TSX") == {"SK-TSX-001", "SK-TSX-002"}
    assert _active("SK") == {rule.spec.id for rule in _pool()}


def test_a_prefix_does_not_take_a_family_that_only_starts_with_the_same_letters() -> None:
    pool = (*_pool(), _tagged("SK-TSTX-001"))
    chosen = resolve_selection(("SK-TST",), (), "domain", pool)
    assert "SK-TSTX-001" not in chosen.active
    assert {"SK-TST-001", "SK-TST-002", "SK-TST-003"} <= set(chosen.active)
    own = resolve_selection(("SK-TSTX",), (), "domain", pool)
    assert "SK-TSTX-001" in own.active
    assert not _synthetic(own.active)


@pytest.mark.parametrize("token", ["SK-TS", "SK-TST-00", "SK-", "sk-tst-001", "SK-TST-001-"])
def test_a_token_that_is_neither_an_id_nor_a_prefix_at_a_hyphen_is_refused(token: str) -> None:
    with pytest.raises(UsageError, match="unknown"):
        resolve_selection((token,), (), "domain", _pool())


def test_a_tag_selects_every_rule_that_carries_it_and_a_two_tag_rule_answers_to_both() -> None:
    # the plugin rule of the pool carries the default tag of `spec`, `@ours`, like SK-TST-002
    assert _active("@ours") == {"SK-TST-002", "SK-TST-003", "SK-TSX-002"}
    assert _active("@uber") == {"SK-TST-003"}
    assert _active("@spec") == {"SK-TST-001"}


def test_a_tag_selects_its_own_rules_and_not_those_of_a_tag_that_it_is_the_start_of() -> None:
    pool = (*_pool(), _tagged("SK-TSX-003", "@uber-derived"))
    own = _synthetic(resolve_selection(("@uber",), (), "domain", pool).active)
    assert own == {"SK-TST-003"}
    longer = _synthetic(resolve_selection(("@uber-derived",), (), "domain", pool).active)
    assert longer == {"SK-TSX-003"}


def test_the_tokens_are_a_union() -> None:
    assert _active("@spec", "SK-TSX-001", "SK-TST-003") == {
        "SK-TST-001",
        "SK-TSX-001",
        "SK-TST-003",
    }


def test_the_same_rule_named_twice_is_one_rule() -> None:
    assert _active("SK-TST-001", "@spec", "SK-TST") == {"SK-TST-001", "SK-TST-002", "SK-TST-003"}


def test_an_unknown_tag_is_refused_with_the_list_of_valid_tags() -> None:
    with pytest.raises(UsageError) as error:
        resolve_selection(("@nonsense",), (), "domain", _pool())
    text = str(error.value)
    for tag in ("@spec", "@platform", "@uber", "@uber-derived", "@ours"):
        assert tag in text
    assert "@nonsense" in text


def test_the_catalog_supplies_the_known_prefixes_and_tags_before_a_rule_is_built() -> None:
    chosen = resolve_selection(("SK-FM", "@spec", "SK-WF-001"), (), "domain")
    assert set(chosen.active) <= {rule.spec.id for rule in rules()}
    narrow = resolve_selection(("SK-FM",), (), "domain", _pool())
    assert set(narrow.active) <= {rule.spec.id for rule in rules()} | {
        rule.spec.id for rule in _pool()
    }
    assert not {rule.spec.id for rule in _pool()} & set(narrow.active)


def _refusal(*, select: tuple[str, ...] = (), ignore: tuple[str, ...] = ()) -> str:
    with pytest.raises(UsageError) as error:
        resolve_selection(select, ignore, "domain", _pool())
    return str(error.value)


def test_a_refused_token_is_explained_in_words() -> None:
    assert _refusal(select=("SK-TS",)) == (
        "unknown rule id or prefix 'SK-TS'; a prefix ends at a hyphen, like SK-FM"
    )
    assert _refusal(select=("@nonsense",)) == (
        "unknown tag '@nonsense'; the valid tags are @ours, @platform, @spec, @uber, @uber-derived"
    )
    assert _refusal(ignore=("SK-NOPE-001",)) == "unknown rule id for --ignore: 'SK-NOPE-001'"
    assert _refusal(ignore=("SK-TST-001",)) == "SK-TST-001 is an error rule and cannot be ignored"


def test_a_tag_that_only_the_second_tag_of_a_rule_names_is_known() -> None:
    pool = (*_pool(), _tagged("SK-TSX-004", "@ours", "@second-only"))
    chosen = resolve_selection(("@second-only",), (), "domain", pool)
    assert _synthetic(chosen.active) == {"SK-TSX-004"}


def test_a_blank_token_is_refused() -> None:
    with pytest.raises(UsageError, match="unknown"):
        resolve_selection(("",), (), "domain", _pool())


# --- the rules of a run and what is deselected ------------------------------------------------


def test_the_rules_of_a_run_come_in_id_order_and_the_deselected_ones_stay_in_the_list() -> None:
    chosen = resolve_selection(("SK-TST-002",), (), "domain", tuple(reversed(_pool())))
    ids = [rule.spec.id for rule in chosen.rules if rule.spec.id.startswith("SK-TS")]
    assert ids == sorted(ids)
    assert set(ids) == {rule.spec.id for rule in _pool()}
    assert "SK-TST-001" not in chosen.active


def test_the_rules_that_apply_to_a_skill_or_to_a_plugin_are_told_apart_by_scope() -> None:
    both = Rule(
        spec("SK-TST-009", scope="both"), emits(()), plugin_check=plugin_rule("SK-TST-008").check
    )
    chosen = resolve_selection((), (), "domain", (*_pool(), both))
    skill_ids = {
        rule.spec.id for rule in chosen.for_scope("skill") if rule.spec.id.startswith("SK-TS")
    }
    plugin_ids = {
        rule.spec.id for rule in chosen.for_scope("plugin") if rule.spec.id.startswith("SK-TS")
    }
    assert skill_ids == {"SK-TST-001", "SK-TST-002", "SK-TST-003", "SK-TSX-001", "SK-TST-009"}
    assert plugin_ids == {"SK-TSX-002", "SK-TST-009"}


# --- the opt-in rule --------------------------------------------------------------------------


def test_the_claude_validate_rule_is_the_one_opt_in_rule() -> None:
    assert frozenset({"SK-EXT-001"}) == OPT_IN_RULES


def test_an_opt_in_rule_is_left_out_unless_claude_validate_is_asked_for(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(registry, "OPT_IN_RULES", frozenset({"SK-TST-002"}))
    left_out = resolve_selection((), (), "domain", _pool())
    assert "SK-TST-002" not in {rule.spec.id for rule in left_out.rules}
    assert "SK-TST-002" not in left_out.active
    asked = resolve_selection((), (), "domain", _pool(), claude_validate=True)
    assert "SK-TST-002" in {rule.spec.id for rule in asked.rules}
    assert "SK-TST-002" in asked.active


def test_an_opt_in_rule_named_by_a_tag_or_an_id_is_still_left_out_without_the_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(registry, "OPT_IN_RULES", frozenset({"SK-TST-002"}))
    for token in ("@ours", "SK-TST-002", "SK-TST"):
        chosen = resolve_selection((token,), (), "domain", _pool())
        assert "SK-TST-002" not in {rule.spec.id for rule in chosen.rules}


def test_selecting_the_opt_in_rule_with_the_flag_runs_it_and_deselects_the_rest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(registry, "OPT_IN_RULES", frozenset({"SK-TST-002"}))
    chosen = resolve_selection(("SK-TST-002",), (), "domain", _pool(), claude_validate=True)
    assert set(chosen.active) == {"SK-TST-002"}
    assert "SK-TST-001" in {rule.spec.id for rule in chosen.rules}


# --- --ignore ---------------------------------------------------------------------------------


def test_ignore_deselects_a_default_warn_or_info_rule_at_domain() -> None:
    assert _active(ignore=("SK-TST-002",)) == {rule.spec.id for rule in _pool()} - {"SK-TST-002"}
    assert "SK-TSX-001" not in _active(ignore=("SK-TSX-001",))


def test_ignore_wins_over_select() -> None:
    assert _active("SK-TST", ignore=("SK-TST-002",)) == {"SK-TST-001", "SK-TST-003"}


def test_ignore_of_an_error_rule_is_refused() -> None:
    with pytest.raises(UsageError, match="error"):
        resolve_selection((), ("SK-TST-001",), "domain", _pool())


@pytest.mark.parametrize("tier", ["core", "always-on"])
def test_ignore_is_refused_above_the_domain_tier(tier: Tier) -> None:
    with pytest.raises(UsageError, match="domain"):
        _active(ignore=("SK-TST-002",), tier=tier)


@pytest.mark.parametrize("token", ["SK-NOPE-001", "SK-TST", "@ours", ""])
def test_ignore_takes_an_exact_rule_id_only(token: str) -> None:
    with pytest.raises(UsageError, match="unknown"):
        resolve_selection((), (token,), "domain", _pool())


def test_ignore_does_not_fold_the_case_of_a_rule_id() -> None:
    with pytest.raises(UsageError, match="unknown"):
        resolve_selection((), ("sk-tst-002",), "domain", _pool())


def test_ignore_of_nothing_is_allowed_at_any_tier() -> None:
    for tier in ("domain", "core", "always-on"):
        assert _active(tier=tier)


def test_an_ignored_catalog_rule_needs_no_check_to_be_known() -> None:
    chosen = resolve_selection((), ("SK-DESC-006",), "domain")
    assert "SK-DESC-006" not in chosen.active


def test_ignoring_a_catalog_error_rule_is_refused_before_any_check_exists() -> None:
    with pytest.raises(UsageError, match="error"):
        resolve_selection((), ("SK-FM-001",), "domain")


# --- duplicates and the registry --------------------------------------------------------------


def test_a_rule_id_given_twice_in_one_run_is_refused() -> None:
    with pytest.raises(ValueError, match="SK-TST-002"):
        resolve_selection((), (), "domain", (*_pool(), rule("SK-TST-002")))


def test_a_run_rule_may_not_reuse_a_catalog_id() -> None:
    with pytest.raises(ValueError, match="catalog"):
        resolve_selection((), (), "domain", (rule("SK-FM-001"),))


def test_a_refused_rule_id_is_explained_in_words(clean_registry: None) -> None:
    with pytest.raises(ValueError) as twice:
        resolve_selection((), (), "domain", (*_pool(), rule("SK-TST-002")))
    assert str(twice.value) == "rule id SK-TST-002 is used twice in one run"
    with pytest.raises(ValueError) as taken:
        resolve_selection((), (), "domain", (rule("SK-FM-001"),))
    assert str(taken.value) == "rule id SK-FM-001 belongs to the catalog"
    with pytest.raises(ValueError) as registered:
        register_rule(rule("SK-WF-001"))
    assert str(registered.value) == "rule id SK-WF-001 belongs to the catalog"
    register_rule(rule("SK-TST-054"))
    with pytest.raises(ValueError) as again:
        register_rule(rule("SK-TST-054"))
    assert str(again.value) == "rule id SK-TST-054 is registered twice"


def test_the_registry_starts_with_the_built_in_rules_only(clean_registry: None) -> None:
    from yakiire.core.lint.rules import ALL_RULES

    assert rules() == ALL_RULES


def test_register_rule_adds_a_rule_without_changing_the_old_tuple(clean_registry: None) -> None:
    before = rules()
    added = rule("SK-TST-050")
    register_rule(added)
    after = rules()
    assert after == (*before, added)
    assert before == rules()[: len(before)]
    assert before is not after


def test_registered_rules_follow_the_built_in_ones_in_the_order_they_were_registered_in(
    clean_registry: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    built_in = rule("SK-TST-059")
    monkeypatch.setattr(registry, "ALL_RULES", (built_in,))
    first, second, third = rule("SK-TST-060"), rule("SK-TST-061"), rule("SK-TST-062")
    for item in (first, second, third):
        register_rule(item)
    assert rules() == (built_in, first, second, third)


def test_a_registered_rule_takes_part_in_a_run(clean_registry: None) -> None:
    register_rule(rule("SK-TST-051"))
    chosen = resolve_selection(("SK-TST-051",), (), "domain")
    assert set(chosen.active) == {"SK-TST-051"}


def test_a_duplicate_registration_is_an_error(clean_registry: None) -> None:
    register_rule(rule("SK-TST-052"))
    with pytest.raises(ValueError, match="SK-TST-052"):
        register_rule(rule("SK-TST-052"))


def test_a_registered_rule_may_not_reuse_a_catalog_id(clean_registry: None) -> None:
    with pytest.raises(ValueError, match="catalog"):
        register_rule(rule("SK-WF-001"))
    with pytest.raises(ValueError, match="catalog"):
        register_rule(plugin_rule("SK-PLG-001"))


def test_the_listed_rules_are_the_catalog_plus_the_registered_ones_in_id_order(
    clean_registry: None,
) -> None:
    assert list_rules() == CATALOG
    register_rule(rule("SK-TST-053"))
    listed = list_rules()
    assert [item.id for item in listed] == sorted(item.id for item in listed)
    assert len(listed) == len(CATALOG) + 1
    assert any(item.id == "SK-TST-053" for item in listed)
