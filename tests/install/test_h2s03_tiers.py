"""D-4 core: the tier order, `effective_tier` and `cap_catalog` (pure, no file is read).

A marketplace declares `metadata.tier` as free text, so a catalog could always call itself
`always-on` and the installer would trust it. The effective tier is the LOWER of the declared tier
and the cap the user set locally for that marketplace, and a marketplace that was never configured
has no cap at all, which means `external`. A declared value outside the four known tiers (or
missing) is not turned into anything here: the gate already refuses those, so it is handed on
unchanged and never raised.
"""

import ast
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.install import catalog_model, tiers
from yakiire.install.catalog_model import Catalog, CatalogPlugin, CatalogSkill
from yakiire.install.gate import candidate_of
from yakiire.install.tiers import EXTERNAL_TIER, TIER_ORDER, cap_catalog, effective_tier

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

UNKNOWN_SPELLINGS: Final = (
    "",
    "gold",
    "Core",
    "CORE",
    " core",
    "core ",
    "Core ",
    "always_on",
    "Always-On",
    "external\n",
)
TABLE: Final = (
    ("always-on", None, "external"),
    ("always-on", "core", "core"),
    ("core", "always-on", "core"),
    ("domain", "core", "domain"),
    ("external", "always-on", "external"),
    ("always-on", "gold", "external"),
    (None, "core", None),
    ("gold", "core", "gold"),
    ("Core ", "core", "Core "),
)
RELEASE_ID: Final = "abc123def456"


def rank(tier: str) -> int:
    return TIER_ORDER.index(tier)


def plugin_of(name: str, tier: str | None, *skill_names: str) -> CatalogPlugin:
    rel_path = f"plugins/{name}"
    return CatalogPlugin(
        name=name,
        source=f"./{rel_path}",
        rel_path=rel_path,
        path=Path(rel_path),
        version="1.2.0",
        tier=tier,
        area="platform",
        owners=("team-a",),
        skills=tuple(
            CatalogSkill(
                name=skill,
                plugin=name,
                rel_path=f"{rel_path}/skills/{skill}",
                path=Path(rel_path) / "skills" / skill,
            )
            for skill in skill_names
        ),
    )


def catalog_of(*plugins: CatalogPlugin) -> Catalog:
    return Catalog(
        name="acme",
        owner="acme-owner",
        root=Path("release"),
        release_id=RELEASE_ID,
        plugins=tuple(plugins),
    )


def mixed_catalog() -> Catalog:
    return catalog_of(
        plugin_of("core-pr", "always-on", "pr-skill"),
        plugin_of("core-chat", "always-on", "chat-skill"),
        plugin_of("domain-x", "domain", "domain-skill"),
        plugin_of("ext-y", "external"),
        plugin_of("undeclared", None),
        plugin_of("odd", "gold"),
    )


def tier_by_name(catalog: Catalog) -> dict[str, str | None]:
    return {plugin.name: plugin.tier for plugin in catalog.plugins}


class CountingHasher:
    def __init__(self) -> None:
        self.calls: list[Path] = []

    def __call__(self, path: Path) -> str:
        self.calls.append(path)
        return f"hash:{path}"


def test_the_order_is_lowest_trust_first_and_ends_at_the_catalog_always_on_value() -> None:
    assert TIER_ORDER == ("external", "domain", "core", "always-on")
    assert TIER_ORDER[-1] == catalog_model.ALWAYS_ON_TIER
    assert EXTERNAL_TIER == "external"
    assert TIER_ORDER[0] == EXTERNAL_TIER
    assert len(set(TIER_ORDER)) == len(TIER_ORDER)


def test_the_tiers_module_has_no_module_level_import_of_the_package() -> None:
    # layer_schema imports TIER_ORDER, and catalog_model reaches layer_schema through persona:
    # one module-level import of the package here would close that circle.
    source = Path(tiers.__file__ or "").read_text(encoding="utf-8")
    imported: list[str] = []
    for node in ast.parse(source).body:
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.append(node.module or "")
    assert imported
    assert [name for name in imported if name.startswith("yakiire")] == []


@pytest.mark.parametrize(("declared", "cap", "expected"), TABLE)
def test_the_table_of_declared_and_cap_pairs(
    declared: str | None, cap: str | None, expected: str | None
) -> None:
    assert effective_tier(declared, cap) == expected


@pytest.mark.parametrize("declared", TIER_ORDER)
@pytest.mark.parametrize("cap", TIER_ORDER)
def test_two_known_tiers_give_the_lower_one_and_never_a_higher_one(declared: str, cap: str) -> None:
    result = effective_tier(declared, cap)
    assert result in (declared, cap)
    assert result is not None
    assert rank(result) == min(rank(declared), rank(cap))
    assert rank(result) <= rank(declared)
    assert rank(result) <= rank(cap)


@pytest.mark.parametrize("declared", TIER_ORDER)
@pytest.mark.parametrize("cap", TIER_ORDER)
def test_the_lower_of_two_is_symmetric_and_idempotent(declared: str, cap: str) -> None:
    result = effective_tier(declared, cap)
    assert result == effective_tier(cap, declared)
    assert result is not None
    assert effective_tier(result, cap) == result
    assert effective_tier(result, declared) == result


@pytest.mark.parametrize("declared", TIER_ORDER)
@pytest.mark.parametrize("cap", (None, *UNKNOWN_SPELLINGS))
def test_no_cap_or_an_unknown_cap_spelling_means_external(declared: str, cap: str | None) -> None:
    assert effective_tier(declared, cap) == EXTERNAL_TIER


@pytest.mark.parametrize("declared", (None, *UNKNOWN_SPELLINGS))
@pytest.mark.parametrize("cap", (None, *TIER_ORDER, *UNKNOWN_SPELLINGS))
def test_a_missing_or_unknown_declared_tier_is_handed_on_unchanged(
    declared: str | None, cap: str | None
) -> None:
    assert effective_tier(declared, cap) == declared


def test_an_unconfigured_marketplace_demotes_every_known_tier_to_external() -> None:
    capped = cap_catalog(mixed_catalog(), None)
    assert tier_by_name(capped) == {
        "core-pr": "external",
        "core-chat": "external",
        "domain-x": "external",
        "ext-y": "external",
        "undeclared": None,
        "odd": "gold",
    }
    assert capped.always_on() == ()


def test_an_always_on_plugin_of_an_unconfigured_marketplace_is_external_everywhere() -> None:
    catalog = mixed_catalog()
    capped = cap_catalog(catalog, None)
    declared = catalog.plugin("core-pr")
    assert declared is not None
    assert declared.is_always_on
    plugin = capped.plugin("core-pr")
    assert plugin is not None
    assert not plugin.is_always_on
    assert capped.plugin_item(plugin).tier == "external"
    assert capped.skill_item(plugin.skills[0]).tier == "external"
    assert capped.always_on() == ()


def test_a_core_cap_lowers_always_on_to_core_and_leaves_a_domain_plugin_at_domain() -> None:
    capped = cap_catalog(mixed_catalog(), "core")
    assert tier_by_name(capped) == {
        "core-pr": "core",
        "core-chat": "core",
        "domain-x": "domain",
        "ext-y": "external",
        "undeclared": None,
        "odd": "gold",
    }
    assert capped.always_on() == ()
    domain = capped.plugin("domain-x")
    assert domain is not None
    assert capped.skill_item(domain.skills[0]).tier == "domain"


def test_a_cap_at_always_on_changes_no_tier_and_keeps_the_always_on_plugins() -> None:
    catalog = mixed_catalog()
    capped = cap_catalog(catalog, "always-on")
    assert tier_by_name(capped) == tier_by_name(catalog)
    assert capped.plugins == catalog.plugins
    assert tuple(plugin.name for plugin in capped.always_on()) == ("core-pr", "core-chat")


@pytest.mark.parametrize("cap", UNKNOWN_SPELLINGS)
def test_an_unknown_cap_spelling_caps_like_an_unconfigured_marketplace(cap: str) -> None:
    catalog = mixed_catalog()
    assert tier_by_name(cap_catalog(catalog, cap)) == tier_by_name(cap_catalog(catalog, None))


def test_a_skill_whose_parent_is_missing_keeps_the_none_tier() -> None:
    orphan = CatalogSkill(
        name="lost", plugin="ghost", rel_path="plugins/ghost/skills/lost", path=Path("lost")
    )
    capped = cap_catalog(mixed_catalog(), None)
    assert capped.plugin("ghost") is None
    assert capped.skill_item(orphan).tier is None


def test_the_input_catalog_and_its_plugins_are_not_touched() -> None:
    catalog = mixed_catalog()
    plugins_before = catalog.plugins
    objects_before = tuple(catalog.plugins)
    tiers_before = tuple(plugin.tier for plugin in catalog.plugins)
    capped = cap_catalog(catalog, None)
    assert capped is not catalog
    assert capped.plugins is not catalog.plugins
    assert catalog.plugins is plugins_before
    assert all(now is before for now, before in zip(catalog.plugins, objects_before, strict=True))
    assert tuple(plugin.tier for plugin in catalog.plugins) == tiers_before
    assert tuple(plugin.name for plugin in catalog.always_on()) == ("core-pr", "core-chat")


def test_only_the_tier_changes_and_the_order_of_the_plugins_is_kept() -> None:
    catalog = mixed_catalog()
    capped = cap_catalog(catalog, "domain")
    assert (capped.name, capped.owner, capped.root, capped.release_id) == (
        catalog.name,
        catalog.owner,
        catalog.root,
        catalog.release_id,
    )
    assert [plugin.name for plugin in capped.plugins] == [plugin.name for plugin in catalog.plugins]
    for after, before in zip(capped.plugins, catalog.plugins, strict=True):
        assert after.version == before.version
        assert after.skills == before.skills
        assert after.owners == before.owners
        assert after.area == before.area
        assert after.path == before.path
        assert after.dependencies == before.dependencies


def test_the_hash_memo_and_the_hasher_are_shared_with_the_input_catalog() -> None:
    hasher = CountingHasher()
    plugin = plugin_of("core-pr", "always-on", "pr-skill")
    catalog = Catalog(
        name="acme",
        owner="acme-owner",
        root=Path("release"),
        release_id=RELEASE_ID,
        plugins=(plugin,),
        hasher=hasher,
    )
    capped = cap_catalog(catalog, "core")
    assert capped.hash_memo is catalog.hash_memo
    assert capped.hasher is catalog.hasher
    skill = plugin.skills[0]
    first = capped.source_sha256(skill)
    assert (RELEASE_ID, skill.rel_path) in catalog.hash_memo
    assert catalog.source_sha256(skill) == first
    assert len(hasher.calls) == 1


def test_an_empty_catalog_caps_to_an_empty_catalog() -> None:
    capped = cap_catalog(catalog_of(), None)
    assert capped.plugins == ()
    assert capped.always_on() == ()


def test_the_gate_candidate_of_a_capped_always_on_plugin_is_external() -> None:
    catalog = mixed_catalog()
    declared = catalog.plugin("core-pr")
    assert declared is not None
    assert candidate_of(catalog.plugin_item(declared)).tier == "always-on"
    capped = cap_catalog(catalog, None)
    plugin = capped.plugin("core-pr")
    assert plugin is not None
    assert candidate_of(capped.plugin_item(plugin)).tier == "external"
    assert candidate_of(capped.skill_item(plugin.skills[0])).tier == "external"


def test_the_gate_candidate_of_every_capped_plugin_carries_its_effective_tier() -> None:
    capped = cap_catalog(mixed_catalog(), "core")
    for plugin in capped.plugins:
        assert candidate_of(capped.plugin_item(plugin)).tier == plugin.tier
