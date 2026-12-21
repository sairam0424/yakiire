"""The ruleset of the default branch: the spec JSON, its variants and its refusals (S02 5.11).

What is pinned here:

- the default output for an organization, with no flag, equals the JSON of the spec (parsed, so
  key order does not matter; the order of the two `required_reviewers` entries does: core, then
  always-on);
- the integration id adds `integration_id` to the check entry, and without one the key is absent
  (never null), also in the text; an id of the call wins over `github.ci_integration_id`, which is
  used when the call gives none (a PROPOSAL); an id below 1 or a bool is a `ConfigError`;
- the owner type `user` leaves `required_reviewers` out and changes nothing else; an owner type that
  is neither `org` nor `user` is refused; without an argument the owner type of the configuration
  is used;
- the values follow the configuration (tier approvals, the CI context);
- the merge queue appends one rule with exactly the seven parameters of the cited fact, each value
  inside the range or enum of that fact; the two other rules are unchanged; with the owner type
  `user` it is a `ConfigError` (D-S02-26);
- every output survives `json.dumps` and `json.loads` unchanged and holds only dicts, lists, str,
  int and bool; every call builds new objects, so changing a result changes no other result.

The ranges and enums below are this module's own literal copy of the fact
gap-github-marketplace-governance-residuals-8 (seven required parameters, no defaults).

Mutants this module is written to catch: `integration_id` written as null, the two reviewers
swapped, `require_last_push_approval` dropped, `required_reviewers` kept for a user, a merge queue
with six parameters, a merge queue for a user, a shared dict between two calls.
"""

import copy
import json
from dataclasses import replace
from typing import Any, Final

import pytest

from tests.market.support import fixtures
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig
from yakiire.market.errors import ConfigError
from yakiire.market.ruleset import MERGE_QUEUE_PARAMETERS, render_ruleset

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SPEC_JSON: Final = """
{"name":"yakiire-default-branch","target":"branch","enforcement":"active","bypass_actors":[],
 "conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},
 "rules":[{"type":"pull_request","parameters":{"required_approving_review_count":1,"dismiss_stale_reviews_on_push":true,"require_code_owner_review":true,"require_last_push_approval":true,"required_review_thread_resolution":true,"allowed_merge_methods":["squash"],
   "required_reviewers":[{"file_patterns":["plugins/core/**"],"minimum_approvals":1,"reviewer":{"id":0,"type":"Team"}},
                         {"file_patterns":["plugins/always-on/**"],"minimum_approvals":2,"reviewer":{"id":0,"type":"Team"}}]}},
  {"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,"required_status_checks":[{"context":"ci"}]}}]}
"""

MERGE_QUEUE_NAMES: Final = (
    "check_response_timeout_minutes",
    "grouping_strategy",
    "max_entries_to_build",
    "max_entries_to_merge",
    "merge_method",
    "min_entries_to_merge",
    "min_entries_to_merge_wait_minutes",
)
MERGE_QUEUE_INT_RANGES: Final = {
    "check_response_timeout_minutes": (1, 360),
    "max_entries_to_build": (0, 100),
    "max_entries_to_merge": (0, 100),
    "min_entries_to_merge": (0, 100),
    "min_entries_to_merge_wait_minutes": (0, 360),
}
MERGE_QUEUE_ENUMS: Final = {
    "grouping_strategy": ("ALLGREEN", "HEADGREEN"),
    "merge_method": ("MERGE", "SQUASH", "REBASE"),
}


def spec() -> dict[str, Any]:
    parsed: dict[str, Any] = json.loads(SPEC_JSON)
    return parsed


def render(
    *,
    cfg: MarketConfig = DEFAULT_CONFIG,
    merge_queue: bool = False,
    integration_id: int | None = None,
    owner_type: str | None = "org",
) -> dict[str, Any]:
    return render_ruleset(
        cfg, merge_queue=merge_queue, integration_id=integration_id, owner_type=owner_type
    )


def rule_of(ruleset: dict[str, Any], kind: str) -> dict[str, Any]:
    found = [rule for rule in ruleset["rules"] if rule["type"] == kind]
    assert len(found) == 1
    rule: dict[str, Any] = found[0]
    return rule


def with_github(**changes: Any) -> MarketConfig:
    return replace(DEFAULT_CONFIG, github=replace(DEFAULT_CONFIG.github, **changes))


# --- the default ------------------------------------------------------------------------------


def test_the_default_organization_ruleset_equals_the_spec_json() -> None:
    assert render() == spec()


def test_without_an_owner_type_the_configuration_decides() -> None:
    assert DEFAULT_CONFIG.github.owner_type == "org"
    assert render(owner_type=None) == spec()
    assert render_ruleset(DEFAULT_CONFIG, merge_queue=False, integration_id=None) == spec()


def test_the_reviewers_come_core_first_then_always_on() -> None:
    reviewers = rule_of(render(), "pull_request")["parameters"]["required_reviewers"]
    assert [entry["file_patterns"] for entry in reviewers] == [
        ["plugins/core/**"],
        ["plugins/always-on/**"],
    ]
    assert [entry["minimum_approvals"] for entry in reviewers] == [1, 2]
    assert all(entry["reviewer"] == {"id": 0, "type": "Team"} for entry in reviewers)


def test_the_pull_request_flags_are_all_on_and_only_squash_is_allowed() -> None:
    parameters = rule_of(render(), "pull_request")["parameters"]
    for flag in (
        "dismiss_stale_reviews_on_push",
        "require_code_owner_review",
        "require_last_push_approval",
        "required_review_thread_resolution",
    ):
        assert parameters[flag] is True
    assert parameters["allowed_merge_methods"] == ["squash"]


def test_the_ruleset_has_no_bypass_actor_and_targets_the_default_branch() -> None:
    ruleset = render()
    assert ruleset["bypass_actors"] == []
    assert ruleset["conditions"] == {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}}
    assert (ruleset["target"], ruleset["enforcement"]) == ("branch", "active")


def test_the_values_follow_the_configuration() -> None:
    tiers = replace(
        DEFAULT_CONFIG.tiers,
        domain=replace(DEFAULT_CONFIG.tiers.domain, approvals=3),
        core=replace(DEFAULT_CONFIG.tiers.core, approvals=2),
        always_on=replace(DEFAULT_CONFIG.tiers.always_on, approvals=4),
    )
    cfg = replace(
        DEFAULT_CONFIG, tiers=tiers, github=replace(DEFAULT_CONFIG.github, ci_context="build")
    )
    ruleset = render(cfg=cfg)
    parameters = rule_of(ruleset, "pull_request")["parameters"]
    assert parameters["required_approving_review_count"] == 3
    assert [entry["minimum_approvals"] for entry in parameters["required_reviewers"]] == [2, 4]
    checks = rule_of(ruleset, "required_status_checks")["parameters"]
    assert checks["required_status_checks"] == [{"context": "build"}]
    assert checks["strict_required_status_checks_policy"] is True


# --- the integration id -----------------------------------------------------------------------


def test_an_integration_id_is_added_to_the_check_entry() -> None:
    checks = rule_of(render(integration_id=12345), "required_status_checks")["parameters"]
    assert checks["required_status_checks"] == [{"context": "ci", "integration_id": 12345}]


def test_without_an_integration_id_the_key_is_absent_and_never_null() -> None:
    ruleset = render()
    entry = rule_of(ruleset, "required_status_checks")["parameters"]["required_status_checks"][0]
    assert "integration_id" not in entry
    assert "null" not in json.dumps(ruleset)


def test_the_integration_id_changes_only_the_check_entry() -> None:
    expected = spec()
    expected["rules"][1]["parameters"]["required_status_checks"][0]["integration_id"] = 12345
    assert render(integration_id=12345) == expected


def test_the_configured_integration_id_is_used_when_the_call_gives_none() -> None:
    cfg = with_github(ci_integration_id=777)
    entry = rule_of(render(cfg=cfg), "required_status_checks")["parameters"][
        "required_status_checks"
    ][0]
    assert entry == {"context": "ci", "integration_id": 777}


def test_the_integration_id_of_the_call_wins_over_the_configured_one() -> None:
    cfg = with_github(ci_integration_id=777)
    entry = rule_of(render(cfg=cfg, integration_id=5), "required_status_checks")["parameters"][
        "required_status_checks"
    ][0]
    assert entry["integration_id"] == 5


@pytest.mark.parametrize("bad", [0, -1, True])
def test_an_integration_id_that_is_not_a_whole_number_of_at_least_one_is_refused(bad: int) -> None:
    with pytest.raises(ConfigError, match="integration id"):
        render(integration_id=bad)


def test_the_smallest_integration_id_is_accepted() -> None:
    checks = rule_of(render(integration_id=1), "required_status_checks")["parameters"]
    assert checks["required_status_checks"][0]["integration_id"] == 1


# --- the owner type ---------------------------------------------------------------------------


def test_a_user_repository_has_no_required_reviewers_and_nothing_else_changes() -> None:
    expected = spec()
    del expected["rules"][0]["parameters"]["required_reviewers"]
    ruleset = render(owner_type="user")
    assert ruleset == expected
    assert "required_reviewers" not in rule_of(ruleset, "pull_request")["parameters"]
    assert "required_reviewers" not in json.dumps(ruleset)


def test_the_owner_type_of_the_configuration_is_used_for_a_user() -> None:
    cfg = with_github(owner_type="user")
    ruleset = render(cfg=cfg, owner_type=None)
    assert "required_reviewers" not in rule_of(ruleset, "pull_request")["parameters"]
    assert (
        "required_reviewers"
        in rule_of(render(cfg=cfg, owner_type="org"), "pull_request")["parameters"]
    )


@pytest.mark.parametrize("bad", ["team", "", "ORG", "organization"])
def test_an_owner_type_that_is_neither_org_nor_user_is_refused(bad: str) -> None:
    with pytest.raises(ConfigError, match="owner type"):
        render(owner_type=bad)


# --- the merge queue --------------------------------------------------------------------------


def test_the_merge_queue_rule_is_appended_after_the_two_default_rules() -> None:
    ruleset = render(merge_queue=True)
    assert ruleset["rules"][:2] == spec()["rules"]
    assert [rule["type"] for rule in ruleset["rules"]] == [
        "pull_request",
        "required_status_checks",
        "merge_queue",
    ]
    assert {key: value for key, value in ruleset.items() if key != "rules"} == {
        key: value for key, value in spec().items() if key != "rules"
    }


def test_the_merge_queue_has_exactly_the_seven_parameters_of_the_fact() -> None:
    parameters = rule_of(render(merge_queue=True), "merge_queue")["parameters"]
    assert sorted(parameters) == sorted(MERGE_QUEUE_NAMES)
    assert len(parameters) == 7
    assert sorted(MERGE_QUEUE_PARAMETERS) == sorted(MERGE_QUEUE_NAMES)
    assert parameters == dict(MERGE_QUEUE_PARAMETERS)


def test_every_merge_queue_value_lies_inside_the_range_or_enum_of_the_fact() -> None:
    parameters = rule_of(render(merge_queue=True), "merge_queue")["parameters"]
    for name, (low, high) in MERGE_QUEUE_INT_RANGES.items():
        value = parameters[name]
        assert isinstance(value, int) and not isinstance(value, bool), name
        assert low <= value <= high, name
    for name, allowed in MERGE_QUEUE_ENUMS.items():
        assert parameters[name] in allowed, name
    assert set(MERGE_QUEUE_INT_RANGES) | set(MERGE_QUEUE_ENUMS) == set(MERGE_QUEUE_NAMES)


def test_the_merge_queue_may_build_no_fewer_entries_than_it_merges() -> None:
    parameters = rule_of(render(merge_queue=True), "merge_queue")["parameters"]
    assert parameters["max_entries_to_build"] >= parameters["min_entries_to_merge"]
    assert parameters["max_entries_to_merge"] >= parameters["min_entries_to_merge"]


def test_a_merge_queue_with_a_user_repository_is_refused() -> None:
    with pytest.raises(ConfigError, match="organization-owned"):
        render(owner_type="user", merge_queue=True)
    with pytest.raises(ConfigError, match="organization-owned"):
        render(cfg=with_github(owner_type="user"), owner_type=None, merge_queue=True)


def test_the_merge_queue_with_an_integration_id_keeps_both() -> None:
    ruleset = render(merge_queue=True, integration_id=9)
    assert rule_of(ruleset, "merge_queue")["parameters"] == dict(MERGE_QUEUE_PARAMETERS)
    checks = rule_of(ruleset, "required_status_checks")["parameters"]
    assert checks["required_status_checks"][0]["integration_id"] == 9


# --- shape, round trip and fresh objects ------------------------------------------------------

VARIANTS: Final[tuple[dict[str, Any], ...]] = (
    {},
    {"integration_id": 12345},
    {"owner_type": "user"},
    {"merge_queue": True},
    {"merge_queue": True, "integration_id": 3},
)


def only_json_types(value: object) -> bool:
    if isinstance(value, dict):
        return all(isinstance(key, str) and only_json_types(item) for key, item in value.items())
    if isinstance(value, list):
        return all(only_json_types(item) for item in value)
    return isinstance(value, str | int | bool)


@pytest.mark.parametrize("variant", VARIANTS, ids=lambda variant: ",".join(variant) or "default")
def test_every_variant_is_plain_json_that_round_trips(variant: dict[str, Any]) -> None:
    ruleset = render(**variant)
    assert only_json_types(ruleset)
    assert json.loads(json.dumps(ruleset)) == ruleset
    assert json.loads(json.dumps(ruleset, sort_keys=True)) == ruleset


@pytest.mark.parametrize("variant", VARIANTS, ids=lambda variant: ",".join(variant) or "default")
def test_equal_calls_give_equal_results_and_share_no_object(variant: dict[str, Any]) -> None:
    first = render(**variant)
    pristine = copy.deepcopy(first)
    first["rules"].append({"type": "tampered"})
    first["bypass_actors"].append({"actor_id": 1})
    first["conditions"]["ref_name"]["exclude"].append("x")
    for rule in first["rules"][:-1]:
        for value in rule["parameters"].values():
            if isinstance(value, list):
                value.append("tampered")
    second = render(**variant)
    assert second == pristine
    assert second is not first


def test_the_merge_queue_constant_is_read_only_and_the_result_does_not_alias_it() -> None:
    table: Any = MERGE_QUEUE_PARAMETERS
    with pytest.raises(TypeError):
        table["merge_method"] = "MERGE"
    parameters = rule_of(render(merge_queue=True), "merge_queue")["parameters"]
    parameters["merge_method"] = "MERGE"
    assert MERGE_QUEUE_PARAMETERS["merge_method"] == "SQUASH"
    assert (
        rule_of(render(merge_queue=True), "merge_queue")["parameters"]["merge_method"] == "SQUASH"
    )
