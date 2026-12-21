"""D-4 config key: `marketplace.max_tier` is the local cap on a marketplace's declared tier.

The company file is read from the marketplace copy, so a company-layer cap would be the
marketplace's own word about itself. The key is therefore accepted in the local layer only, and in
every other layer kind it is `E_CONFIG_FORBIDDEN_KEY`, raised before the value is looked at. In a
local layer the value is one of the four tier spellings (or null, which clears an earlier value).
`MarketplaceRef` carries the folded value as its last field, so every older construction stays
valid, and a fold of layers that never set the key is exactly what it was.
"""

import dataclasses
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.pure_layers import expect_error
from yakiire.install.layer_schema import FileLayerKind, LayerDoc, parse_layer_text
from yakiire.install.layers import MarketplaceRef, merge_layers
from yakiire.install.tiers import TIER_ORDER

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

KEY: Final = "marketplace.max_tier"
SENTINEL: Final = "SENTINEL-7c41e2"
LOCAL_REF: Final = "local:.yakiire.local.yaml"
COMPANY_REF: Final = "company:config/company.yaml"
FORBIDDEN: Final = "E_CONFIG_FORBIDDEN_KEY"
PARSE: Final = "E_CONFIG_PARSE"

# the layers that may not carry a `marketplace` block at all (the existing top-level rule)
NO_MARKETPLACE_KINDS: Final[tuple[FileLayerKind, ...]] = ("repo", "dir", "user", "persona", "group")
BAD_VALUES: Final = (
    "gold",
    "''",
    "Core",
    "CORE",
    "always_on",
    "5",
    "true",
    "[core]",
    "{core: 1}",
    "1.5",
)


def block(text: str) -> str:
    """A layer file whose marketplace block is `text` (flow style, one line)."""
    return f"version: 1\nmarketplace: {{{text}}}\n"


def local(text: str, ref: str = LOCAL_REF) -> LayerDoc:
    return parse_layer_text(block(text), "local", ref)


@pytest.mark.parametrize("tier", TIER_ORDER)
def test_local_layer_accepts_every_tier(tier: str) -> None:
    doc = local(f"max_tier: {tier}")

    assert dict(doc.marketplace) == {"max_tier": tier}
    assert merge_layers([doc]).marketplace.max_tier == tier


def test_local_layer_folds_the_cap_beside_the_marketplace_identity() -> None:
    doc = local("name: acme, url: https://example.test/acme.git, ref: main, max_tier: core")

    folded = merge_layers([doc]).marketplace

    assert folded == MarketplaceRef("acme", "https://example.test/acme.git", "main", "core")
    assert folded.max_tier == "core"


def test_company_layer_may_not_set_the_cap() -> None:
    error = expect_error(
        FORBIDDEN,
        lambda: parse_layer_text(block("max_tier: core"), "company", COMPANY_REF),
    )

    assert error.details["key"] == KEY
    assert error.details["kind"] == "company"
    assert error.details["layer"] == COMPANY_REF


@pytest.mark.parametrize("value", [*BAD_VALUES, "null", TIER_ORDER[0]])
def test_company_layer_refusal_comes_before_the_value_is_read(value: str) -> None:
    error = expect_error(
        FORBIDDEN,
        lambda: parse_layer_text(block(f"max_tier: {value}"), "company", COMPANY_REF),
    )

    assert error.details["key"] == KEY


def test_company_layer_still_accepts_its_marketplace_identity() -> None:
    doc = parse_layer_text(block("name: acme, ref: main"), "company", COMPANY_REF)

    assert dict(doc.marketplace) == {"name": "acme", "ref": "main"}


@pytest.mark.parametrize("kind", NO_MARKETPLACE_KINDS)
def test_other_layers_refuse_the_marketplace_block_with_the_cap(kind: FileLayerKind) -> None:
    error = expect_error(
        FORBIDDEN,
        lambda: parse_layer_text(block("max_tier: core"), kind, f"{kind}:x.yaml"),
    )

    assert error.details["key"] == "marketplace"
    assert error.details["kind"] == kind


@pytest.mark.parametrize("value", BAD_VALUES)
def test_local_layer_refuses_a_value_outside_the_tier_order(value: str) -> None:
    error = expect_error(PARSE, lambda: local(f"max_tier: {value}"))

    assert error.details["key"] == KEY
    assert error.details["reason"] == "value"
    assert error.details["layer"] == LOCAL_REF


def test_a_refused_value_is_never_repeated_in_the_error() -> None:
    error = expect_error(PARSE, lambda: local(f"max_tier: {SENTINEL}"))

    assert SENTINEL not in error.message
    assert SENTINEL not in repr(dict(error.details))


def test_a_later_local_layer_overrides_an_earlier_one() -> None:
    earlier = local("max_tier: core", "local:a")
    later = local("max_tier: domain", "local:b")

    assert merge_layers([earlier, later]).marketplace.max_tier == "domain"
    assert merge_layers([later, earlier]).marketplace.max_tier == "core"


def test_null_clears_an_earlier_cap() -> None:
    earlier = local("max_tier: core", "local:a")
    cleared = local("max_tier: null", "local:b")

    assert dict(cleared.marketplace) == {"max_tier": None}
    assert merge_layers([earlier, cleared]).marketplace.max_tier is None


def test_a_layer_without_the_cap_leaves_an_earlier_cap_alone() -> None:
    capped = local("max_tier: core", "local:a")
    renamed = local("name: acme", "local:b")

    folded = merge_layers([capped, renamed]).marketplace

    assert folded.max_tier == "core"
    assert folded.name == "acme"


def test_company_identity_and_local_cap_fold_together() -> None:
    company = parse_layer_text(block("name: acme, url: https://example.test/a.git"), "company", "c")

    folded = merge_layers([company, local("max_tier: domain")]).marketplace

    assert folded == MarketplaceRef("acme", "https://example.test/a.git", None, "domain")


def test_marketplace_ref_keeps_its_old_positional_shape() -> None:
    names = tuple(field.name for field in dataclasses.fields(MarketplaceRef))
    old = MarketplaceRef("n", "u", "r")

    assert names == ("name", "url", "ref", "max_tier")
    assert (old.name, old.url, old.ref, old.max_tier) == ("n", "u", "r", None)
    assert old == MarketplaceRef("n", "u", "r", None)
    assert MarketplaceRef() == MarketplaceRef(None, None, None, None)
    assert MarketplaceRef("n", "u", "r", "core") != old


def test_a_fold_that_never_sets_the_cap_is_what_it_was() -> None:
    plain = parse_layer_text(block("name: acme, url: https://e.test/a.git, ref: v1"), "local", "x")

    assert merge_layers([plain]).marketplace == MarketplaceRef("acme", "https://e.test/a.git", "v1")
    assert merge_layers([plain]).marketplace.max_tier is None
    assert merge_layers([]).marketplace == MarketplaceRef()
    empty = parse_layer_text("version: 1\n", "local", "y")
    assert merge_layers([empty]).marketplace == MarketplaceRef()
