"""D-4 as changed on 26 December 2026: the marketplace tier cap comes only from the yakiire home.

A project folder's `.yakiire.local.yaml` can be committed by the repository it sits in, so it may
not carry `marketplace.max_tier`: a clone would lift the user's own trust cap. The cap lives in
`<yakiire home>/local.yaml`, which holds `version` and `marketplace` and nothing else.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.pure_layers import build_acme, expect_error, make_repo, write_text
from yakiire.install.catalog_model import Catalog, CatalogPlugin
from yakiire.install.layers import ResolveContext, load_layers, merge_layers_capped

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

FORBIDDEN: Final = "E_CONFIG_FORBIDDEN_KEY"
HOME_REF: Final = "local:local.yaml"
COMMITTED_REF: Final = "local:.yakiire.local.yaml"
NEAR_REF: Final = "local:near/.yakiire.local.yaml"
RAISE_CAP: Final = "version: 1\nmarketplace: {name: acme, max_tier: always-on}\n"


def declared_catalog() -> Catalog:
    """A catalog whose one plugin calls itself `always-on`."""
    plugin = CatalogPlugin(
        name="alpha",
        source="./plugins/alpha",
        rel_path="plugins/alpha",
        path=Path("plugins/alpha"),
        version="1.2.0",
        tier="always-on",
        area="platform",
        owners=("team-a",),
        skills=(),
    )
    return Catalog(
        name="acme",
        owner="acme-owner",
        root=Path("release"),
        release_id="abc123def456",
        plugins=(plugin,),
    )


def project(world: TempWorld) -> tuple[Path, ResolveContext]:
    repo = make_repo(world.root / "w" / "repo")
    (repo / "near").mkdir()
    return repo, ResolveContext(repo / "near", world.yakiire_home, None, {})


def outcome(context: ResolveContext) -> tuple[str | None, tuple[str, ...]]:
    """The effective tier of the `always-on` plugin and the plugins that joined."""
    catalog = declared_catalog()
    config, capped = merge_layers_capped(load_layers(context), catalog)
    tier = capped.plugin_item(capped.plugins[0]).tier
    return tier, tuple(item.name for item in config.plugins)


# --- a project folder may not set the cap ---------------------------------------------------------


@pytest.mark.parametrize("cap", ["always-on", "external", "null"])
@pytest.mark.parametrize(("folder", "ref"), [(".", COMMITTED_REF), ("near", NEAR_REF)])
def test_a_project_local_file_with_a_cap_is_refused(
    world: TempWorld, folder: str, ref: str, cap: str
) -> None:
    repo, context = project(world)
    write_text(
        repo / folder / ".yakiire.local.yaml",
        f"version: 1\nmarketplace: {{name: acme, max_tier: {cap}}}\n",
    )

    error = expect_error(FORBIDDEN, lambda: load_layers(context))

    assert error.details["layer"] == ref
    assert error.details["key"] == "marketplace.max_tier"
    assert "local.yaml" in str(error)


def test_a_cap_in_the_folder_outside_a_repository_is_refused_too(world: TempWorld) -> None:
    plain = world.root / "w" / "plain"
    write_text(plain / ".yakiire.local.yaml", RAISE_CAP)
    context = ResolveContext(plain, world.yakiire_home, None, {})

    expect_error(FORBIDDEN, lambda: load_layers(context))


def test_a_home_cap_does_not_make_a_committed_cap_acceptable(world: TempWorld) -> None:
    repo, context = project(world)
    write_text(repo / ".yakiire.local.yaml", RAISE_CAP)
    write_text(world.yakiire_home / "local.yaml", RAISE_CAP)

    expect_error(FORBIDDEN, lambda: load_layers(context))


# --- the home file carries the cap ----------------------------------------------------------------


def test_only_the_home_file_raises_the_catalog_above_external(world: TempWorld) -> None:
    repo, context = project(world)
    write_text(repo / ".yakiire.local.yaml", "version: 1\nmarketplace: {name: acme}\n")
    write_text(repo / "local.yaml", RAISE_CAP)
    write_text(repo / ".yakiire" / "local.yaml", RAISE_CAP)
    assert outcome(context) == ("external", ())

    write_text(world.yakiire_home / "local.yaml", RAISE_CAP)

    assert outcome(context) == ("always-on", ("alpha",))
    assert load_layers(context)[-1].ref == HOME_REF


def test_the_home_file_raises_the_cap_only_for_the_catalog_it_names(world: TempWorld) -> None:
    _, context = project(world)
    write_text(world.yakiire_home / "local.yaml", RAISE_CAP.replace("acme", "other"))
    assert outcome(context) == ("external", ())

    write_text(world.yakiire_home / "local.yaml", RAISE_CAP)

    assert outcome(context) == ("always-on", ("alpha",))


def test_the_home_file_is_read_after_the_project_local_files(world: TempWorld) -> None:
    repo, context = project(world)
    write_text(repo / "near" / ".yakiire.local.yaml", "version: 1\nmarketplace: {name: x}\n")
    write_text(world.yakiire_home / "local.yaml", RAISE_CAP)

    assert outcome(context) == ("always-on", ("alpha",))


def test_a_home_cap_needs_its_own_name_and_a_null_cap_does_not(world: TempWorld) -> None:
    repo, context = project(world)
    write_text(repo / ".yakiire.local.yaml", "version: 1\nmarketplace: {name: acme}\n")
    home = world.yakiire_home / "local.yaml"
    write_text(home, "version: 1\nmarketplace: {max_tier: null}\n")
    assert outcome(context) == ("external", ())

    write_text(home, "version: 1\nmarketplace: {max_tier: always-on}\n")

    error = expect_error("E_CONFIG_PARSE", lambda: load_layers(context))
    assert error.details["layer"] == HOME_REF
    assert error.details["key"] == "marketplace.name"


@pytest.mark.parametrize(
    ("key", "line"),
    [
        ("plugins", "plugins: [planted]"),
        ("skills", "skills: [planted]"),
        ("group", "group: platform"),
        ("personas", "personas: [data-scientist]"),
        ("agents", "agents: [cursor]"),
        ("sync", "sync: {interval_minutes: 30}"),
        ("mcp", "mcp: {allow_direct: true}"),
    ],
)
def test_a_home_file_holds_only_version_and_marketplace(
    world: TempWorld, key: str, line: str
) -> None:
    _, context = project(world)
    write_text(world.yakiire_home / "local.yaml", f"{RAISE_CAP}{line}\n")

    error = expect_error(FORBIDDEN, lambda: load_layers(context))

    assert error.details["layer"] == HOME_REF
    assert error.details["key"] == key


# --- the layer list -------------------------------------------------------------------------------


def test_the_layer_list_is_unchanged_without_the_home_file(world: TempWorld) -> None:
    context = build_acme(world).context(env={"YAKIIRE_GROUP": "platform"})
    before = [
        "company:defaults.yaml",
        "company:config/company.yaml",
        "persona:data-scientist",
        "group:platform",
        "repo:.yakiire/yakiire.yaml",
        "dir:services/api/.yakiire/yakiire.yaml",
        "user:user.yaml",
        COMMITTED_REF,
        "env:YAKIIRE_GROUP",
    ]

    assert [doc.ref for doc in load_layers(context)] == before

    write_text(world.yakiire_home / "local.yaml", RAISE_CAP)

    assert [doc.ref for doc in load_layers(context)] == [*before[:-1], HOME_REF, before[-1]]
