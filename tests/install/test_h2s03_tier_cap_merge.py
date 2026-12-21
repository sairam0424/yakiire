"""D-4 entry point: `merge_layers_capped` folds the layers on a catalog capped by the LOCAL cap.

A marketplace names its own tier in `metadata.tier`, so a catalog can call every plugin
`always-on`. The cap that bounds that word is the `marketplace.max_tier` of the LOCAL layers (the
schema refuses the key everywhere else), and it binds only when the local layers name this very
catalog; a marketplace that was never configured is `external`. The entry point returns the folded
configuration AND the capped catalog, because the caller has to hand that catalog, not the input,
to the planner and to `candidate_of`. `merge_layers` itself is left as it was.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.install.catalog_model import Catalog, CatalogPlugin, CatalogSkill
from yakiire.install.gate import candidate_of
from yakiire.install.layer_schema import FileLayerKind, LayerDoc, LayerKind, parse_layer_text
from yakiire.install.layers import ALWAYS_ON_REF, merge_layers, merge_layers_capped

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

RELEASE_ID: Final = "abc123def456"
CATALOG_NAME: Final = "acme"
LOCAL_REF: Final = "local:.yakiire.local.yaml"
NEAR_LOCAL_REF: Final = "local:near/.yakiire.local.yaml"
COMPANY_REF: Final = "company:config/company.yaml"

# every layer kind that is not the local one; the parser refuses `max_tier` in each of them, so
# these documents are built by hand to prove the fold does not lean on that refusal alone
NON_LOCAL_KINDS: Final[tuple[LayerKind, ...]] = (
    "company",
    "persona",
    "group",
    "repo",
    "dir",
    "user",
    "env",
)

# (cap, tier of the plugin declared always-on, of the one declared domain, of the one declared core)
CAP_TABLE: Final = (
    ("external", "external", "external", "external"),
    ("domain", "domain", "domain", "domain"),
    ("core", "core", "domain", "core"),
    ("always-on", "always-on", "domain", "core"),
)


def plugin_of(name: str, tier: str | None) -> CatalogPlugin:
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
        skills=(
            CatalogSkill(
                name=f"{name}-skill",
                plugin=name,
                rel_path=f"{rel_path}/skills/{name}-skill",
                path=Path(rel_path) / "skills" / f"{name}-skill",
            ),
        ),
    )


def catalog_of(*plugins: CatalogPlugin, name: str = CATALOG_NAME) -> Catalog:
    return Catalog(
        name=name,
        owner="acme-owner",
        root=Path("release"),
        release_id=RELEASE_ID,
        plugins=tuple(plugins),
    )


def declared_catalog(name: str = CATALOG_NAME) -> Catalog:
    return catalog_of(
        plugin_of("alpha", "always-on"),
        plugin_of("beta", "domain"),
        plugin_of("gamma", "core"),
        name=name,
    )


def layer(kind: FileLayerKind, ref: str, marketplace: str) -> LayerDoc:
    return parse_layer_text(f"version: 1\nmarketplace: {{{marketplace}}}\n", kind, ref)


def local(marketplace: str, ref: str = LOCAL_REF) -> LayerDoc:
    return layer("local", ref, marketplace)


def company(marketplace: str) -> LayerDoc:
    return layer("company", COMPANY_REF, marketplace)


def hand_built(kind: LayerKind, **marketplace: object) -> LayerDoc:
    """A layer of `kind` that carries a marketplace block the parser would have refused."""
    return LayerDoc(kind=kind, ref=f"{kind}:hand-built", marketplace=marketplace)


def item_tiers(catalog: Catalog) -> dict[str, str | None]:
    """The tier each plugin item and each skill item of `catalog` carries, by item name."""
    tiers: dict[str, str | None] = {}
    for plugin in catalog.plugins:
        tiers[plugin.name] = catalog.plugin_item(plugin).tier
        for skill in plugin.skills:
            tiers[skill.name] = catalog.skill_item(skill).tier
    return tiers


def joined(docs: list[LayerDoc], catalog: Catalog) -> tuple[str, ...]:
    """The plugin names that the capped fold joined as always-on."""
    config, _ = merge_layers_capped(docs, catalog)
    return tuple(item.name for item in config.plugins if ALWAYS_ON_REF in item.declared_by)


def test_an_unconfigured_marketplace_is_external_whatever_it_declares() -> None:
    catalog = declared_catalog()

    config, capped = merge_layers_capped([], catalog)

    assert config.plugins == ()
    assert item_tiers(capped) == {
        "alpha": "external",
        "alpha-skill": "external",
        "beta": "external",
        "beta-skill": "external",
        "gamma": "external",
        "gamma-skill": "external",
    }
    assert capped.always_on() == ()


def test_the_uncapped_fold_would_have_trusted_the_declared_always_on() -> None:
    # the baseline that makes the test above mean something: `merge_layers` on the input catalog
    # joins the declared always-on plugin, so only the cap stands between the word and the gate
    catalog = declared_catalog()

    uncapped = merge_layers([], catalog)

    assert [item.name for item in uncapped.plugins] == ["alpha"]
    assert item_tiers(catalog)["alpha"] == "always-on"


def test_the_gate_candidates_of_an_unconfigured_marketplace_are_external() -> None:
    _, capped = merge_layers_capped([], declared_catalog())

    plugin_candidates = [candidate_of(capped.plugin_item(p)) for p in capped.plugins]
    skill_candidates = [
        candidate_of(capped.skill_item(skill)) for p in capped.plugins for skill in p.skills
    ]

    assert [c.tier for c in plugin_candidates] == ["external"] * 3
    assert [c.tier for c in skill_candidates] == ["external"] * 3


@pytest.mark.parametrize(("cap", "alpha", "beta", "gamma"), CAP_TABLE)
def test_a_local_cap_for_this_marketplace_lowers_each_declared_tier_to_at_most_the_cap(
    cap: str, alpha: str, beta: str, gamma: str
) -> None:
    docs = [local(f"name: {CATALOG_NAME}, max_tier: {cap}")]

    config, capped = merge_layers_capped(docs, declared_catalog())

    tiers = item_tiers(capped)
    assert (tiers["alpha"], tiers["beta"], tiers["gamma"]) == (alpha, beta, gamma)
    assert (tiers["alpha-skill"], tiers["beta-skill"], tiers["gamma-skill"]) == (alpha, beta, gamma)
    assert config.marketplace.name == CATALOG_NAME
    assert config.marketplace.max_tier == cap


def test_a_core_cap_does_not_let_the_always_on_plugin_join() -> None:
    docs = [local(f"name: {CATALOG_NAME}, max_tier: core")]

    assert joined(docs, declared_catalog()) == ()
    _, capped = merge_layers_capped(docs, declared_catalog())
    assert capped.always_on() == ()


def test_an_always_on_cap_still_lets_the_always_on_plugin_join_first() -> None:
    docs = [local(f"name: {CATALOG_NAME}, max_tier: always-on")]

    config, capped = merge_layers_capped(docs, declared_catalog())

    assert [item.name for item in capped.always_on()] == ["alpha"]
    assert [item.name for item in config.plugins] == ["alpha"]
    assert config.plugins[0].declared_by == (ALWAYS_ON_REF,)


def test_a_cap_set_for_another_marketplace_name_is_not_this_marketplaces_cap() -> None:
    docs = [local(f"name: {CATALOG_NAME}, max_tier: always-on")]

    config, capped = merge_layers_capped(docs, declared_catalog(name="other"))

    assert set(item_tiers(capped).values()) == {"external"}
    assert config.plugins == ()


@pytest.mark.parametrize(
    "docs",
    [
        pytest.param([local("max_tier: always-on")], id="cap-without-any-name"),
        pytest.param(
            [company(f"name: {CATALOG_NAME}"), local("max_tier: always-on")],
            id="name-only-in-the-company-layer",
        ),
        pytest.param([company(f"name: {CATALOG_NAME}")], id="name-without-a-cap"),
        pytest.param([local(f"name: {CATALOG_NAME}")], id="local-name-without-a-cap"),
    ],
)
def test_the_cap_identity_is_the_local_name_and_a_company_name_never_stands_in(
    docs: list[LayerDoc],
) -> None:
    config, capped = merge_layers_capped(docs, declared_catalog())

    assert set(item_tiers(capped).values()) == {"external"}
    assert config.plugins == ()


def test_a_company_layer_naming_another_marketplace_does_not_move_the_local_cap() -> None:
    docs = [local(f"name: {CATALOG_NAME}, max_tier: core"), company("name: other")]

    _, capped = merge_layers_capped(docs, declared_catalog())

    assert item_tiers(capped)["alpha"] == "core"


@pytest.mark.parametrize(
    ("second", "alpha"),
    [
        pytest.param("max_tier: core", "core", id="a-nearer-local-layer-lowers-the-cap"),
        pytest.param("max_tier: null", "external", id="a-null-clears-the-cap"),
        pytest.param("name: other", "external", id="a-nearer-local-name-takes-the-cap-away"),
        pytest.param("url: https://example.test/acme.git", "always-on", id="other-fields-leave-it"),
    ],
)
def test_the_last_local_layer_wins_field_by_field(second: str, alpha: str) -> None:
    docs = [
        local(f"name: {CATALOG_NAME}, max_tier: always-on"),
        local(second, ref=NEAR_LOCAL_REF),
    ]

    _, capped = merge_layers_capped(docs, declared_catalog())

    assert item_tiers(capped)["alpha"] == alpha


def test_a_plugin_that_declares_nothing_or_an_unknown_tier_is_handed_on_unchanged() -> None:
    catalog = catalog_of(plugin_of("undeclared", None), plugin_of("odd", "gold"))
    docs = [local(f"name: {CATALOG_NAME}, max_tier: always-on")]

    config, capped = merge_layers_capped(docs, catalog)

    tiers = item_tiers(capped)
    assert (tiers["undeclared"], tiers["odd"]) == (None, "gold")
    assert config.plugins == ()


def test_the_returned_config_is_the_plain_fold_over_the_returned_catalog() -> None:
    docs = [
        company(f"name: {CATALOG_NAME}"),
        local(f"name: {CATALOG_NAME}, max_tier: always-on"),
    ]
    catalog = declared_catalog()

    config, capped = merge_layers_capped(docs, catalog)

    assert config == merge_layers(docs, capped)


def test_the_input_catalog_and_the_layers_are_left_untouched() -> None:
    catalog = declared_catalog()
    before = item_tiers(catalog)
    docs = [local(f"name: {CATALOG_NAME}, max_tier: domain")]
    docs_before = list(docs)

    _, capped = merge_layers_capped(docs, catalog)

    assert capped is not catalog
    assert item_tiers(catalog) == before
    assert catalog.always_on() != ()
    assert docs == docs_before
    assert [(p.name, p.version, p.skills) for p in capped.plugins] == [
        (p.name, p.version, p.skills) for p in catalog.plugins
    ]
    assert (capped.name, capped.owner, capped.root, capped.release_id) == (
        catalog.name,
        catalog.owner,
        catalog.root,
        catalog.release_id,
    )
    assert capped.hash_memo is catalog.hash_memo


@pytest.mark.parametrize("kind", NON_LOCAL_KINDS)
def test_a_cap_and_a_name_in_a_non_local_layer_bind_nothing(kind: LayerKind) -> None:
    docs = [hand_built(kind, name=CATALOG_NAME, max_tier="always-on")]

    config, capped = merge_layers_capped(docs, declared_catalog())

    assert set(item_tiers(capped).values()) == {"external"}
    assert config.plugins == ()


@pytest.mark.parametrize("kind", NON_LOCAL_KINDS)
def test_a_cap_in_a_non_local_layer_does_not_raise_the_local_name_to_a_cap(
    kind: LayerKind,
) -> None:
    docs = [local(f"name: {CATALOG_NAME}"), hand_built(kind, max_tier="always-on")]

    config, capped = merge_layers_capped(docs, declared_catalog())

    assert set(item_tiers(capped).values()) == {"external"}
    assert config.plugins == ()


@pytest.mark.parametrize("kind", NON_LOCAL_KINDS)
def test_a_later_non_local_layer_cannot_raise_or_rename_the_local_cap(kind: LayerKind) -> None:
    docs = [
        local(f"name: {CATALOG_NAME}, max_tier: core"),
        hand_built(kind, name="other", max_tier="always-on"),
    ]

    config, capped = merge_layers_capped(docs, declared_catalog())

    tiers = item_tiers(capped)
    assert (tiers["alpha"], tiers["beta"], tiers["gamma"]) == ("core", "domain", "core")
    assert config.plugins == ()
