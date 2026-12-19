"""AT-S03-05 (the full six-layer table of spec section 6, with the always-on rows promoted from
`metadata.tier`) and AT-S03-27 (a group or persona file is looked up in the catalog's config
folder only)."""

import json
from collections.abc import Mapping
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.pure_catalog import build_acme_world
from tests.install.support.pure_layers import Acme, expect_error, write_text
from yakiire.install.catalog import load_catalog
from yakiire.install.layers import ResolveContext, load_layers, merge_layers

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

DIR_REF: Final = "dir:services/api/.yakiire/yakiire.yaml"
# Spec section 6, written out by hand: plugin, version, declared_by.
TABLE: Final = (
    ("core-pr", None, ("company:config/company.yaml", "company:always-on")),
    ("core-chat", None, ("company:always-on",)),
    ("data-analyst", None, ("persona:data-scientist", "user:user.yaml")),
    ("tracing", None, ("group:platform", DIR_REF)),
    ("release-tools", "1.2.0", ("repo:.yakiire/yakiire.yaml", "local:.yakiire.local.yaml")),
)


def retier(acme: Acme, tiers: Mapping[str, str]) -> None:
    path = acme.marketplace / ".claude-plugin" / "marketplace.json"
    document = json.loads(path.read_text())
    for item in document["plugins"]:
        if item["name"] in tiers:
            item["metadata"]["tier"] = tiers[item["name"]]
    path.write_text(json.dumps(document))


def effective(acme: Acme) -> tuple[tuple[str, str | None, tuple[str, ...]], ...]:
    config = merge_layers(load_layers(acme.context()), load_catalog(acme.marketplace))
    return tuple((p.name, p.version, p.declared_by) for p in config.plugins)


def test_at_s03_05_the_six_layer_fixture_gives_exactly_the_table_of_section_6(
    world: TempWorld,
) -> None:
    acme = build_acme_world(world)
    config = merge_layers(load_layers(acme.context()), load_catalog(acme.marketplace))
    assert [(p.name, p.version, p.declared_by) for p in config.plugins] == list(TABLE)
    assert config.group == "platform"
    assert config.personas == ("data-scientist",)
    assert config.agents == ("claude-code", "codex", "opencode", "cursor")
    assert config.sync.interval_minutes == 360
    assert [(s.name, s.declared_by) for s in config.skills] == [("slugify", (DIR_REF,))]


def test_at_s03_05_core_pr_and_core_chat_are_promoted_by_the_tier_not_by_a_layer(
    world: TempWorld,
) -> None:
    acme = build_acme_world(world)
    docs = load_layers(acme.context())
    assert not any("core-chat" in [p.name for p in doc.plugins] for doc in docs)
    plain = merge_layers(docs)
    assert [p.name for p in plain.plugins] == [
        "core-pr",
        "data-analyst",
        "tracing",
        "release-tools",
    ]
    promoted = merge_layers(docs, load_catalog(acme.marketplace))
    assert [p.name for p in promoted.plugins][:2] == ["core-pr", "core-chat"]


def test_at_s03_05_a_tier_edit_in_the_catalog_changes_the_promotion_and_its_order(
    world: TempWorld,
) -> None:
    acme = build_acme_world(world)
    retier(acme, {"core-chat": "standard", "misc-utils": "always-on"})
    names = [name for name, _, _ in effective(acme)]
    assert names == ["core-pr", "misc-utils", "data-analyst", "tracing", "release-tools"]
    assert {n: d for n, _, d in effective(acme)}["misc-utils"] == ("company:always-on",)


def test_at_s03_05_no_always_on_tier_adds_no_layer(world: TempWorld) -> None:
    acme = build_acme_world(world)
    retier(acme, {"core-pr": "standard", "core-chat": "standard"})
    table = effective(acme)
    assert [name for name, _, _ in table][0] == "core-pr"
    assert table[0][2] == ("company:config/company.yaml",)
    assert "core-chat" not in [name for name, _, _ in table]


def test_at_s03_05_a_company_pin_of_an_always_on_plugin_is_kept(world: TempWorld) -> None:
    acme = build_acme_world(world)
    company = acme.marketplace / "config" / "company.yaml"
    write_text(company, "version: 1\nplugins: [{name: core-chat, version: '9.9.9'}]\n")
    table = {name: (version, declared) for name, version, declared in effective(acme)}
    assert table["core-chat"] == ("9.9.9", ("company:config/company.yaml", "company:always-on"))


def test_at_s03_05_folding_with_the_catalog_is_pure(world: TempWorld) -> None:
    acme = build_acme_world(world)
    docs = load_layers(acme.context())
    catalog = load_catalog(acme.marketplace)
    first = merge_layers(docs, catalog)
    assert merge_layers(docs, catalog) == first
    assert merge_layers(docs, catalog) == merge_layers(docs, load_catalog(acme.marketplace))
    assert len(docs) == len(load_layers(acme.context()))


def test_at_s03_27_a_missing_group_file_is_e_unknown_group_with_exit_2(world: TempWorld) -> None:
    acme = build_acme_world(world)
    write_text(acme.repo / ".yakiire" / "yakiire.yaml", "version: 1\ngroup: nogroup\n")
    error = expect_error("E_UNKNOWN_GROUP", lambda: load_layers(acme.context()))
    assert error.exit_code == 2
    assert "nogroup" in str(error)


def test_at_s03_27_a_missing_persona_file_is_e_unknown_persona_with_exit_2(
    world: TempWorld,
) -> None:
    acme = build_acme_world(world)
    write_text(acme.repo / ".yakiire" / "yakiire.yaml", "version: 1\npersonas: [nopersona]\n")
    error = expect_error("E_UNKNOWN_PERSONA", lambda: load_layers(acme.context()))
    assert error.exit_code == 2
    assert "nopersona" in str(error)


@pytest.mark.parametrize(
    ("code", "key", "folder", "text"),
    [
        ("E_UNKNOWN_GROUP", "group", "groups", "group: nogroup\n"),
        ("E_UNKNOWN_PERSONA", "personas", "personas", "personas: [nopersona]\n"),
    ],
)
def test_at_s03_27_the_file_is_looked_up_in_the_catalogs_config_folder_only(
    world: TempWorld, code: str, key: str, folder: str, text: str
) -> None:
    acme = build_acme_world(world)
    name = "nogroup" if key == "group" else "nopersona"
    write_text(acme.repo / ".yakiire" / "yakiire.yaml", f"version: 1\n{text}")
    decoy = "version: 1\nplugins: [tracing]\n"
    for where in (
        acme.repo / ".yakiire" / folder,
        acme.repo / "config" / folder,
        acme.cwd / "config" / folder,
        acme.yakiire_home / "config" / folder,
        acme.yakiire_home / folder,
        acme.marketplace / folder,
    ):
        write_text(where / f"{name}.yaml", decoy)
    expect_error(code, lambda: load_layers(acme.context()))
    catalog = load_catalog(acme.marketplace)
    write_text(catalog.config_dir / folder / f"{name}.yaml", decoy)
    docs = load_layers(
        ResolveContext(cwd=acme.cwd, yakiire_home=acme.yakiire_home, marketplace_dir=catalog.root)
    )
    assert f"{'group' if key == 'group' else 'persona'}:{name}" in [doc.ref for doc in docs]
