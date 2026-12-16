"""S12 step 3: the tighten-only merge of a project policy onto the user policy (D-S12-25, 6.4).

What is pinned: a project file can add to forbidden and forbidden_indicators and raise
min_provenance and fail_on, and nothing else. A project file that lowers a min_provenance tier,
loosens fail_on, adds trusted_signers, adds approved or approved_indicators, or sets tenant_domains
or feed_max_age_hours is ignored for that key, with one warning that names the key (never a value of
the file). Raising applies without a warning; a tier the project does not set is no statement at
all. Properties over any pair of policies: the merge is idempotent, never lowers any tier
requirement, never loosens fail_on, never touches what only the user may set, and a project that
says nothing changes nothing.
"""

import dataclasses
import json
from typing import Final

import pytest
from hypothesis import given, settings

from tests.supplychain.policy_support import SHA_A, SHA_C, policies, spec_document
from yakiire.supplychain.policy import (
    FAIL_ON_VALUES,
    TIERS,
    FailOnValue,
    FeedAge,
    NameIndicator,
    Policy,
    PublisherIndicator,
    SkillSha256Indicator,
    TrustedSigner,
    dump_policy,
    merge_project,
    parse_policy,
)

SIGNER: Final = TrustedSigner(id="acme", identity="i", issuer="u", max_level=2)
RAISED: Final = Policy(
    min_provenance=(("always-on", 3), ("core", 3), ("domain", 1), ("external", 0)),
)


def warned_about(warnings: tuple[str, ...], key: str) -> list[str]:
    return [text for text in warnings if key in text]


def test_a_project_that_says_nothing_changes_nothing() -> None:
    from_the_spec = parse_policy(json.dumps(spec_document()), source="user")
    for each in (Policy(), from_the_spec):
        merged, warnings = merge_project(each, Policy())
        assert merged == each
        assert warnings == ()


def test_a_project_can_add_forbidden_ids_and_indicators_after_the_user_ones() -> None:
    user = Policy(forbidden=("a@x",), forbidden_indicators=(SkillSha256Indicator(SHA_A),))
    project = Policy(
        forbidden=("b@x", "a@x", "b@x"),
        forbidden_indicators=(NameIndicator("skill", "bad"), SkillSha256Indicator(SHA_A)),
    )
    merged, warnings = merge_project(user, project)
    assert merged.forbidden == ("a@x", "b@x")
    assert merged.forbidden_indicators == (
        SkillSha256Indicator(SHA_A),
        NameIndicator("skill", "bad"),
    )
    assert warnings == ()


def test_a_project_that_lowers_a_tier_is_ignored_with_a_warning_naming_the_key() -> None:
    project = Policy(min_provenance=(("core", 1),))
    merged, warnings = merge_project(RAISED, project)
    assert merged.required_provenance("core") == 3
    assert merged == RAISED
    assert len(warned_about(warnings, "min_provenance")) == 1
    assert "core" in warnings[0]


def test_a_project_that_lowers_a_built_in_default_is_ignored_too() -> None:
    project = Policy(min_provenance=(("always-on", 0), ("core", 0), ("domain", 0)))
    merged, warnings = merge_project(Policy(), project)
    assert [merged.required_provenance(tier) for tier in TIERS] == [3, 2, 1, 0]
    assert len(warnings) == 3
    assert all("min_provenance" in text for text in warnings)


def test_raising_a_tier_applies_without_a_warning() -> None:
    project = Policy(min_provenance=(("domain", 3), ("external", 2)))
    merged, warnings = merge_project(Policy(), project)
    assert [merged.required_provenance(tier) for tier in TIERS] == [3, 2, 3, 2]
    assert merged.min_provenance == (("domain", 3), ("external", 2))
    assert warnings == ()


@pytest.mark.parametrize(
    ("user", "project", "expected"),
    [
        (
            Policy(min_provenance=(("domain", 2),)),
            Policy(min_provenance=(("core", 3),)),
            (("core", 3), ("domain", 2)),
        ),
        (
            Policy(min_provenance=(("external", 1),)),
            Policy(min_provenance=(("domain", 2), ("core", 3))),
            (("core", 3), ("domain", 2), ("external", 1)),
        ),
    ],
)
def test_a_merged_policy_keeps_min_provenance_in_tier_order_and_round_trips(
    user: Policy, project: Policy, expected: tuple[tuple[str, int], ...]
) -> None:
    merged, warnings = merge_project(user, project)
    assert merged.min_provenance == expected
    assert warnings == ()
    assert parse_policy(dump_policy(merged), source="merged policy") == merged


def test_the_same_value_and_a_tier_the_project_does_not_set_are_no_statement() -> None:
    project = Policy(min_provenance=(("core", 3), ("external", 0)))
    merged, warnings = merge_project(RAISED, project)
    assert merged == RAISED
    assert warnings == ()
    merged, warnings = merge_project(RAISED, Policy(min_provenance=(("external", 2),)))
    assert [merged.required_provenance(tier) for tier in TIERS] == [3, 3, 1, 2]
    assert warnings == ()


@pytest.mark.parametrize(
    ("key", "project"),
    [
        ("trusted_signers", Policy(trusted_signers=(SIGNER,))),
        ("approved", Policy(approved=("good@x",))),
        ("approved_indicators", Policy(approved_indicators=(SkillSha256Indicator(SHA_C),))),
        ("tenant_domains", Policy(tenant_domains=("evil.example",))),
        ("feed_max_age_hours", Policy(feed_max_age_hours=FeedAge(1000, 2000))),
    ],
)
def test_what_only_the_user_may_set_is_ignored_with_one_warning_naming_the_key(
    key: str, project: Policy
) -> None:
    user = Policy(
        approved=("mine@x",),
        trusted_signers=(dataclasses.replace(SIGNER, id="mine"),),
        tenant_domains=("mine.example",),
        feed_max_age_hours=FeedAge(12, 24),
    )
    merged, warnings = merge_project(user, project)
    assert merged == user
    assert len(warnings) == 1
    assert key in warnings[0]


def test_an_empty_list_of_what_only_the_user_may_set_is_no_statement() -> None:
    project = parse_policy('{"approved": [], "trusted_signers": []}', source="project")
    assert merge_project(Policy(), project)[1] == ()


@pytest.mark.parametrize(
    ("user_value", "project_value", "applied", "warns"),
    [
        (None, "caution", "caution", False),
        (None, "do-not-install", "do-not-install", False),
        ("do-not-install", "caution", "caution", False),
        ("caution", "caution", "caution", False),
        ("caution", "do-not-install", "caution", True),
        (None, None, "do-not-install", False),
        ("caution", None, "caution", False),
    ],
)
def test_fail_on_can_only_get_stricter(
    user_value: FailOnValue | None,
    project_value: FailOnValue | None,
    applied: str,
    warns: bool,
) -> None:
    merged, warnings = merge_project(Policy(fail_on=user_value), Policy(fail_on=project_value))
    assert merged.effective_fail_on == applied
    assert bool(warned_about(warnings, "fail_on")) is warns


def test_a_whole_project_file_applies_only_what_it_may() -> None:
    project = parse_policy(json.dumps(spec_document()), source="project")
    merged, warnings = merge_project(Policy(), project)
    assert merged.forbidden == ("bad-plugin@evil",)
    assert merged.forbidden_indicators == project.forbidden_indicators
    assert merged.approved == ()
    assert merged.approved_indicators == ()
    assert merged.trusted_signers == ()
    assert merged.tenant_domains == ()
    assert merged.feed_max_age_hours is None
    assert len(warnings) == 5
    for key in ("approved", "approved_indicators", "tenant_domains", "feed_max_age_hours"):
        assert len(warned_about(warnings, f"{key} ignored")) == 1
    assert len(warned_about(warnings, "trusted_signers")) == 1
    assert all("data-analyst" not in text and "acme" not in text for text in warnings)


def test_the_policies_that_go_in_are_not_changed() -> None:
    user = Policy(forbidden=("a@x",), min_provenance=(("core", 3),))
    project = Policy(forbidden=("b@x",), min_provenance=(("core", 1), ("domain", 3)))
    before = (dataclasses.replace(user), dataclasses.replace(project))
    merged, _ = merge_project(user, project)
    assert (user, project) == before
    assert merged is not user


@settings(max_examples=100, deadline=None)
@given(policies(), policies())
def test_the_merge_is_idempotent(user: Policy, project: Policy) -> None:
    merged, _ = merge_project(user, project)
    assert merge_project(merged, project)[0] == merged


@settings(max_examples=100, deadline=None)
@given(policies(), policies())
def test_the_merge_never_lowers_any_requirement(user: Policy, project: Policy) -> None:
    merged, _ = merge_project(user, project)
    asked = dict(project.min_provenance)
    for tier in TIERS:
        current = user.required_provenance(tier)
        expected = current if tier not in asked else max(current, asked[tier])
        assert merged.required_provenance(tier) == expected
        assert merged.required_provenance(tier) >= current
    stricter = FAIL_ON_VALUES.index(merged.effective_fail_on)
    assert stricter <= FAIL_ON_VALUES.index(user.effective_fail_on)


@settings(max_examples=100, deadline=None)
@given(policies(), policies())
def test_the_merge_keeps_what_only_the_user_may_set_and_unions_what_forbids(
    user: Policy, project: Policy
) -> None:
    merged, _ = merge_project(user, project)
    assert merged.approved == user.approved
    assert merged.approved_indicators == user.approved_indicators
    assert merged.trusted_signers == user.trusted_signers
    assert merged.tenant_domains == user.tenant_domains
    assert merged.feed_max_age_hours == user.feed_max_age_hours
    assert set(merged.forbidden) == set(user.forbidden) | set(project.forbidden)
    assert set(merged.forbidden_indicators) == set(user.forbidden_indicators) | set(
        project.forbidden_indicators
    )
    assert merged.forbidden[: len(user.forbidden)] == user.forbidden
    assert merge_project(user, Policy()) == (user, ())


def test_a_publisher_indicator_of_the_project_forbids_too() -> None:
    merged, _ = merge_project(Policy(), Policy(forbidden_indicators=(PublisherIndicator("evil"),)))
    assert merged.forbidden_indicators == (PublisherIndicator("evil"),)
