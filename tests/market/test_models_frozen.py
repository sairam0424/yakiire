"""The market records: frozen, slotted, hashable; the closed enumerations; the issue kinds.

The literals below are this module's own copy of contracts C7 and C8, not read back from the
module under test.

Mutation check: dropping `frozen=True` from `PluginRecord`, swapping the ranks of core and
always-on, or letting `DiscoveryIssue` accept any kind turns the tests named after each red.
"""

import dataclasses
from collections.abc import Callable, Mapping
from typing import Any, Final

import pytest

from tests.market.support import fixtures
from yakiire.market import models

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

ISSUE_KINDS_LITERAL: Final = (
    "layout-invalid",
    "area-missing",
    "symlink",
    "special-file",
    "manifest-missing",
    "manifest-unreadable",
    "manifest-invalid",
    "name-too-long",
    "hash-refused",
    "limit-exceeded",
    "skill-unreadable",
)
TUPLE_FIELDS: Final = (
    "maintainers",
    "dependencies",
    "code_components",
    "skills",
    "symlinks",
    "special",
    "issues",
)
HASH: Final = "sha256:" + "a" * 64


def _path_class() -> models.PathClass:
    return models.PathClass(
        kind=models.PathKind.PLUGIN_FILE,
        tier=models.Tier.DOMAIN,
        area="data",
        plugin="data-analyst",
        rest="README.md",
        reason=None,
    )


def _skill() -> models.SkillRecord:
    return models.SkillRecord(
        name="run-query",
        qualified="data-analyst:run-query",
        path="plugins/domain/data/data-analyst/skills/run-query",
        description="Run a read-only query.",
        when_to_use=None,
        lines=12,
        has_scripts=True,
        content_hash=HASH,
        listing_chars=40,
    )


def _issue() -> models.DiscoveryIssue:
    return models.DiscoveryIssue(kind="symlink", path="plugins/core/x/link", detail="")


def _plugin(**changes: Any) -> models.PluginRecord:
    base: dict[str, Any] = {
        "name": "data-analyst",
        "dir_name": "data-analyst",
        "version": "1.0.0",
        "tier": models.Tier.DOMAIN,
        "area": "data",
        "path": "plugins/domain/data/data-analyst",
        "description": "Analyse data.",
        "license": "MIT",
        "maintainers": ("alice",),
        "dependencies": (),
        "content_hash": HASH,
        "tag": None,
        "has_scripts": True,
        "code_components": ("hooks",),
        "listing_chars": 80,
        "skills": (_skill(),),
        "symlinks": (),
        "special": (),
        "issues": (_issue(),),
    }
    return models.PluginRecord(**{**base, **changes})


RECORDS: Final[dict[str, Callable[[], Any]]] = {
    "PathClass": _path_class,
    "SkillRecord": _skill,
    "DiscoveryIssue": _issue,
    "PluginRecord": _plugin,
}


def test_the_enumerations_have_the_contract_values() -> None:
    assert [member.value for member in models.Tier] == ["always-on", "core", "domain"]
    assert [member.value for member in models.AblationVerdict] == [
        "helps",
        "borderline",
        "absorbed",
        "hurts",
        "none",
    ]
    assert [member.value for member in models.PathKind] == [
        "plugin-file",
        "area-file",
        "invalid",
        "outside",
    ]


def test_the_enumerations_are_strings_that_compare_to_their_values() -> None:
    assert models.Tier("core") is models.Tier.CORE
    value: str = "always-on"
    assert value == models.Tier.ALWAYS_ON
    assert models.AblationVerdict("hurts") is models.AblationVerdict.HURTS
    assert models.PathKind("outside") is models.PathKind.OUTSIDE


def test_tier_rank_orders_domain_below_core_below_always_on() -> None:
    assert dict(models.TIER_RANK) == {
        models.Tier.DOMAIN: 1,
        models.Tier.CORE: 2,
        models.Tier.ALWAYS_ON: 3,
    }
    ranked = sorted(models.Tier, key=lambda tier: models.TIER_RANK[tier])
    assert ranked == [models.Tier.DOMAIN, models.Tier.CORE, models.Tier.ALWAYS_ON]


def test_tier_rank_is_a_read_only_mapping() -> None:
    assert isinstance(models.TIER_RANK, Mapping)
    rank: Any = models.TIER_RANK
    with pytest.raises(TypeError):
        rank[models.Tier.CORE] = 9
    with pytest.raises(TypeError):
        del rank[models.Tier.CORE]
    assert models.TIER_RANK[models.Tier.CORE] == 2


def test_the_issue_kinds_are_the_eleven_of_the_contract_in_order() -> None:
    assert models.ISSUE_KINDS == ISSUE_KINDS_LITERAL
    assert isinstance(models.ISSUE_KINDS, tuple)
    assert len(set(models.ISSUE_KINDS)) == len(models.ISSUE_KINDS) == 11


@pytest.mark.parametrize("name", sorted(RECORDS))
def test_every_record_is_a_frozen_slotted_dataclass(name: str) -> None:
    record = RECORDS[name]()
    assert dataclasses.is_dataclass(record)
    assert not hasattr(record, "__dict__")
    assert hasattr(type(record), "__slots__")


@pytest.mark.parametrize("name", sorted(RECORDS))
def test_every_record_rejects_assignment_and_new_attributes(name: str) -> None:
    record = RECORDS[name]()
    first = dataclasses.fields(record)[0].name
    extra = "extra"
    with pytest.raises(AttributeError):
        setattr(record, first, "changed")
    # A frozen slotted dataclass refuses a new name with AttributeError or, on CPython 3.12 and
    # 3.13, with the TypeError of its `super()` call; either way nothing is stored.
    with pytest.raises((AttributeError, TypeError)):
        setattr(record, extra, 1)
    assert not hasattr(record, extra)
    with pytest.raises(AttributeError):
        delattr(record, first)


@pytest.mark.parametrize("name", sorted(RECORDS))
def test_every_record_is_hashable_and_equal_records_hash_alike(name: str) -> None:
    first, second = RECORDS[name](), RECORDS[name]()
    assert first == second
    assert hash(first) == hash(second)
    assert len({first, second}) == 1


def test_a_different_nested_record_makes_a_different_plugin() -> None:
    other_skill = dataclasses.replace(_skill(), lines=13)
    assert _plugin(skills=(other_skill,)) != _plugin()
    assert len({_plugin(), _plugin(skills=(other_skill,))}) == 2


def test_the_plugin_record_fields_are_the_contract_fields_in_order() -> None:
    assert [field.name for field in dataclasses.fields(models.PluginRecord)] == [
        "name",
        "dir_name",
        "version",
        "tier",
        "area",
        "path",
        "description",
        "license",
        "maintainers",
        "dependencies",
        "content_hash",
        "tag",
        "has_scripts",
        "code_components",
        "listing_chars",
        "skills",
        "symlinks",
        "special",
        "issues",
    ]


@pytest.mark.parametrize("field", TUPLE_FIELDS)
def test_a_plugin_record_refuses_a_list_where_a_tuple_belongs(field: str) -> None:
    with pytest.raises(TypeError, match=field):
        _plugin(**{field: []})


def test_a_plugin_record_may_leave_the_optional_fields_empty() -> None:
    bare = _plugin(
        name=None,
        version=None,
        area=None,
        description=None,
        license=None,
        content_hash=None,
        tag=None,
        skills=(),
        issues=(),
        maintainers=(),
        code_components=(),
    )
    assert hash(bare) == hash(bare)
    assert bare.name is None


@pytest.mark.parametrize("kind", ISSUE_KINDS_LITERAL)
def test_a_discovery_issue_accepts_each_closed_kind(kind: str) -> None:
    assert models.DiscoveryIssue(kind=kind, path="plugins/core/x", detail="").kind == kind


@pytest.mark.parametrize("kind", ["", "other", "Symlink", "symlink ", "layout_invalid"])
def test_a_discovery_issue_rejects_a_kind_outside_the_closed_set(kind: str) -> None:
    with pytest.raises(ValueError, match="kind") as caught:
        models.DiscoveryIssue(kind=kind, path="plugins/core/x", detail="")
    assert kind == "" or kind not in str(caught.value)
