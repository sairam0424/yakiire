"""The test world of milestone M3: index values, an id source and a clock, built directly.

Nothing here goes through `parse_index` or `build_index`, so a test of either can use these values
as an independent input. A test module that uses this support binds the network guard itself (a
`conftest.py` is a judge file the guards refuse) and imports no guard module.

- `make_index(...)` builds a `MarketIndex` from `IndexPlugin` values: plugins sorted by name, the
  three tier counters computed from them, the evidence sorted by (plugin, path). Without `plugins`
  it holds the fixture pair of S02 section 6, `pr_tools()` (always-on) and `data_analyst()`
  (domain), with the full digests of `tests/market/goldens/index.json`.
- `make_plugin(...)` and `make_skill(...)` build one plugin or skill; the hashes default to a
  digest of the name and version, so two plugins never share one by accident.
- `FakeIds` is the injected `new_id` source: 26 characters of the Crockford alphabet that sort in
  call order (`01TEST` plus 20 digits), with an optional call number that raises, to test a
  rollback.
- `FIXED_NOW` is the injected clock as ISO text, `FIXED_NOW_DATETIME` the same instant as a
  datetime.
"""

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Final

from yakiire.market.index import (
    INDEX_SCHEMA,
    TIER_NAMES,
    EvidenceRef,
    IndexPlugin,
    IndexSkill,
    MarketIndex,
    TierStats,
)

__all__ = [
    "DEFAULT_GENERATED_AT",
    "DEFAULT_SOURCE_COMMIT",
    "FIXED_NOW",
    "FIXED_NOW_DATETIME",
    "ID_LENGTH",
    "MARKETPLACE_NAME",
    "FakeIds",
    "PlannedIdFailure",
    "data_analyst",
    "make_index",
    "make_plugin",
    "make_skill",
    "pr_tools",
]

MARKETPLACE_NAME: Final = "acme-skills"
DEFAULT_SOURCE_COMMIT: Final = "0123456789abcdef0123456789abcdef01234567"
DEFAULT_GENERATED_AT: Final = "2026-12-20T00:00:00Z"
FIXED_NOW: Final = "2026-12-21T09:00:00Z"
FIXED_NOW_DATETIME: Final = datetime(2026, 12, 21, 9, 0, 0, tzinfo=UTC)

ID_PREFIX: Final = "01TEST"
ID_LENGTH: Final = 26
_COUNTER_DIGITS: Final = ID_LENGTH - len(ID_PREFIX)

_PR_TOOLS_HASH: Final = "sha256:0fac42fc7a4791f7296bda1c9ae09223876daf07a2046bf26790b7b010638192"
_PR_TOOLS_SKILL_HASH: Final = (
    "sha256:5da33f0b934f7d8f79bcd3a5eeab92fc670d2a70df74153f131732b907cbb4a0"
)
_DATA_ANALYST_HASH: Final = (
    "sha256:ee2726737249153f9e98b3fbb7126b93b9362ef3ad416d748e260115fa5c8672"
)
_DATA_ANALYST_SKILL_HASH: Final = (
    "sha256:215632db4810ddc3ae00da206769cb52cf105bbfa1730f1143e6d54e2b58f768"
)


class PlannedIdFailure(RuntimeError):
    """`FakeIds` was told to fail on this call."""


class FakeIds:
    """A `new_id` source whose ids sort in call order; `fail_on_call=N` raises on the Nth call."""

    def __init__(self, *, fail_on_call: int | None = None) -> None:
        if fail_on_call is not None and fail_on_call < 1:
            raise ValueError("fail_on_call counts from 1")
        self._fail_on_call = fail_on_call
        self._calls = 0

    @property
    def calls(self) -> int:
        """How many times the source was called, including a call that raised."""
        return self._calls

    def __call__(self) -> str:
        self._calls += 1
        if self._calls == self._fail_on_call:
            raise PlannedIdFailure(f"planned failure on id call {self._calls}")
        return f"{ID_PREFIX}{self._calls:0{_COUNTER_DIGITS}d}"


def _digest(*parts: str) -> str:
    return "sha256:" + hashlib.sha256("\0".join(parts).encode()).hexdigest()


def make_skill(
    plugin: str,
    name: str,
    *,
    path: str | None = None,
    description: str = "A skill. Use when asked.",
    when_to_use: str | None = None,
    lines: int = 5,
    has_scripts: bool = False,
    content_hash: str | None = None,
    listing_chars: int = 40,
) -> IndexSkill:
    """One skill of `plugin`; the hash defaults to a digest of the qualified name."""
    qualified = f"{plugin}:{name}"
    return IndexSkill(
        name=name,
        qualified=qualified,
        path=path if path is not None else f"plugins/core/{plugin}/skills/{name}",
        description=description,
        when_to_use=when_to_use,
        lines=lines,
        has_scripts=has_scripts,
        content_hash=content_hash if content_hash is not None else _digest("skill", qualified),
        listing_chars=listing_chars,
    )


def _plugin_path(name: str, tier: str, area: str | None) -> str:
    if tier == "domain" and area is not None:
        return f"plugins/domain/{area}/{name}"
    return f"plugins/{tier}/{name}"


def make_plugin(
    name: str,
    *,
    version: str = "1.0.0",
    tier: str = "core",
    area: str | None = None,
    skills: Sequence[IndexSkill] | None = None,
    content_hash: str | None = None,
    maintainers: tuple[str, ...] = ("@acme/platform",),
    owners: tuple[str, ...] = ("@acme/platform",),
    has_scripts: bool = False,
    listing_chars: int | None = None,
    description: str | None = None,
) -> IndexPlugin:
    """One plugin; by default one skill, a hash of (name, version) and the tag `name--vversion`."""
    held = (make_skill(name, "demo"),) if skills is None else tuple(skills)
    return IndexPlugin(
        name=name,
        version=version,
        tier=tier,
        area=area,
        path=_plugin_path(name, tier, area),
        description=description if description is not None else f"{name} plugin",
        license="Apache-2.0",
        maintainers=maintainers,
        content_hash=content_hash if content_hash is not None else _digest("plugin", name, version),
        tag=f"{name}--v{version}",
        has_scripts=has_scripts,
        code_components=(),
        dependencies=(),
        listing_chars=(
            listing_chars if listing_chars is not None else sum(s.listing_chars for s in held)
        ),
        skills=held,
        owners=owners,
    )


def pr_tools() -> IndexPlugin:
    """The always-on fixture plugin of S02 section 6 (hashes of the golden index)."""
    return make_plugin(
        "pr-tools",
        version="1.0.0",
        tier="always-on",
        description="Pull request helpers",
        content_hash=_PR_TOOLS_HASH,
        skills=(
            make_skill(
                "pr-tools",
                "review-pr",
                path="plugins/always-on/pr-tools/skills/review-pr",
                description="Reviews a pull request. Use when the user asks for a review.",
                content_hash=_PR_TOOLS_SKILL_HASH,
                listing_chars=80,
            ),
        ),
    )


def data_analyst() -> IndexPlugin:
    """The domain fixture plugin of S02 section 6 (area `data`, hashes of the golden index)."""
    return make_plugin(
        "data-analyst",
        version="0.3.0",
        tier="domain",
        area="data",
        description="Warehouse query helpers",
        content_hash=_DATA_ANALYST_HASH,
        maintainers=("@acme/data-team", "@alice"),
        owners=("@acme/data-team",),
        has_scripts=True,
        skills=(
            make_skill(
                "data-analyst",
                "run-query",
                path="plugins/domain/data/data-analyst/skills/run-query",
                description="Runs a read-only warehouse query. Use when the user asks for data.",
                has_scripts=True,
                content_hash=_DATA_ANALYST_SKILL_HASH,
                listing_chars=90,
            ),
        ),
    )


def _tier_stats(plugins: Sequence[IndexPlugin], tier: str) -> TierStats:
    of_tier = [plugin for plugin in plugins if plugin.tier == tier]
    return TierStats(
        plugins=len(of_tier),
        skills=sum(len(plugin.skills) for plugin in of_tier),
        listing_chars=sum(plugin.listing_chars for plugin in of_tier),
    )


def make_index(
    *,
    plugins: Sequence[IndexPlugin] | None = None,
    source_commit: str = DEFAULT_SOURCE_COMMIT,
    generated_at: str = DEFAULT_GENERATED_AT,
    evidence: Sequence[EvidenceRef] = (),
    marketplace: str = MARKETPLACE_NAME,
) -> MarketIndex:
    """A `MarketIndex` of `plugins` (default: the fixture pair), counters and order computed."""
    held = (pr_tools(), data_analyst()) if plugins is None else tuple(plugins)
    ordered = tuple(sorted(held, key=lambda plugin: plugin.name))
    return MarketIndex(
        schema=INDEX_SCHEMA,
        marketplace=marketplace,
        generated_at=generated_at,
        source_commit=source_commit,
        tiers={tier: _tier_stats(ordered, tier) for tier in TIER_NAMES},
        plugins=ordered,
        evidence=tuple(sorted(evidence, key=lambda ref: (ref.plugin, ref.path))),
    )
