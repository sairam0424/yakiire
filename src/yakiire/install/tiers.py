"""The tier order and the cap on a marketplace's declared tier (decision D-4, finding R-6).

A marketplace names its own tier in `metadata.tier`, free text read as it stands, so a catalog
could call every plugin `always-on` and the installer would join all of them and trust them. The
effective tier is therefore the LOWER of that declared tier and the cap the user set on this
machine for the marketplace; a marketplace that was never configured has no cap, and is capped at
`external`, the lowest tier. `cap_catalog` applies that once to a whole catalog, so `plugin_item`,
`skill_item` and `always_on()` of the result all speak of effective tiers.

A declared tier that is missing or outside the four known spellings is returned unchanged, never
raised and never turned into `external`: the install gate already refuses those, and turning them
into a known tier would hide that refusal.

This module is a pure leaf: it reads no file, home, working folder or environment, and it imports
nothing of the package at module level (the catalog types are named for the type checker only),
because `layer_schema` needs `TIER_ORDER` and `catalog_model` reaches `layer_schema` through
`persona`; a module-level import of `catalog_model` here would close that circle.
"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from yakiire.install.catalog_model import Catalog

# lowest trust first; the same four levels, in the same order, as `supplychain.policy` (0 to 3)
TIER_ORDER: Final = ("external", "domain", "core", "always-on")
EXTERNAL_TIER: Final = TIER_ORDER[0]


def effective_tier(declared: str | None, cap: str | None) -> str | None:
    """The lower of the declared tier and the cap; no cap, or an unknown cap, is `external`.

    A declared tier that is `None` or outside `TIER_ORDER` comes back as it is, whatever the cap.
    """
    if declared is None or declared not in TIER_ORDER:
        return declared
    if cap is None or cap not in TIER_ORDER:
        return EXTERNAL_TIER
    return min(declared, cap, key=TIER_ORDER.index)


def cap_catalog(catalog: Catalog, cap: str | None) -> Catalog:
    """A copy of `catalog` whose plugins carry their effective tiers; the input is untouched.

    `CatalogSkill` has no tier of its own and `skill_item` takes its plugin's, so replacing the
    plugins is enough. The hash memo and the hasher are shared with the input on purpose: a hash
    computed through either catalog is a hash of the same release.
    """
    plugins = tuple(
        replace(plugin, tier=effective_tier(plugin.tier, cap)) for plugin in catalog.plugins
    )
    return replace(catalog, plugins=plugins)
