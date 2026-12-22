"""Tier transitions of a release: what moved since the stored prior release (S02 4.4).

`derive_transitions` is a pure function of two values: `prior`, the (tier, area) every plugin had
in the newest stored release of the marketplace, and the new `MarketIndex`. It returns one
`Transition` per plugin that is new or that moved, sorted by plugin name, so the sync can write
each row into `mk_tier_transitions` under its `UNIQUE (plugin, release_id)` key.

- A plugin the prior release does not know (or any plugin when there is no prior release) is
  `initial`: `from_tier` is `None` and there is no evidence.
- The same tier and another area is `lateral`: `from_tier == to_tier`, no evidence.
- The same tier and the same area gives no row.
- Another tier is `graduation` when `TIER_RANK` goes up (domain 1, core 2, always-on 3) and
  `demotion` when it goes down. An area that changes on a tier change does not make a lateral
  move: the tier decides. The row carries the digest of the evidence file of the move, if the
  index lists one (`evidence_for`). A move without a listed file carries `None` and is no error:
  MK-019 judged the move when it was merged, and this function only records it.
- A plugin the new index no longer lists (retired) gives no row: the table has no retire kind.

`evidence_for` looks at the refs of the plugin whose path ends `-<from>-to-<to>.json` (the file
name `graduations/<plugin>/<date>-<from>-to-<to>.json` of S02 section 3) and takes the greatest
path, which is the latest date, so a plugin that graduated, was demoted and graduated again points
at its newest evidence. The digest is returned BARE (64 lowercase hex) like every database hash
(C4); `content_hash` is bare as well.

"Newest stored release" is the ingest order of `sync_rows.newest_release_id`, never `published_at`
(the committer time of the source commit, which can run backwards). `prior_entries` is the only
function here that touches the database; it reads and never writes, and never commits.

An index that lists one plugin twice, or a tier that is not one of the three, is an
`IndexReadError` (exit code 2) whose text names the problem and no value. `TIER_RANK` is local to
this module on purpose: it is the one place that says which direction a move goes.

The module is pure: standard library and `yakiire.market` only.
"""

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

from yakiire.market.index import IndexPlugin, MarketIndex
from yakiire.market.index_read import IndexReadError, bare_hash
from yakiire.market.sync_rows import newest_release_id

__all__ = [
    "TIER_RANK",
    "PriorEntry",
    "Transition",
    "TransitionKind",
    "derive_transitions",
    "evidence_for",
    "prior_entries",
]

TransitionKind = Literal["initial", "graduation", "demotion", "lateral"]

TIER_RANK: Final[Mapping[str, int]] = MappingProxyType({"always-on": 3, "core": 2, "domain": 1})

_PRIOR_ENTRIES: Final = (
    "SELECT plugin, tier, area FROM mk_release_entries WHERE release_id = ? ORDER BY plugin"
)


@dataclass(frozen=True, slots=True)
class PriorEntry:
    """Where one plugin stood in the newest stored release: its tier and its area (or `None`)."""

    tier: str
    area: str | None


@dataclass(frozen=True, slots=True)
class Transition:
    """One `mk_tier_transitions` row to write; hashes are bare hex, `from_tier` may be `None`."""

    plugin: str
    from_tier: str | None
    to_tier: str
    kind: TransitionKind
    content_hash: str
    evidence_sha256: str | None


def _rank(tier: str) -> int:
    rank = TIER_RANK.get(tier)
    if rank is None:
        raise IndexReadError("a tier is not always-on, core or domain")
    return rank


def prior_entries(conn: sqlite3.Connection, marketplace: str) -> dict[str, PriorEntry]:
    """Plugin -> (tier, area) of the newest stored release of `marketplace`; `{}` if none yet."""
    release_id = newest_release_id(conn, marketplace)
    if release_id is None:
        return {}
    return {
        str(row[0]): PriorEntry(tier=str(row[1]), area=None if row[2] is None else str(row[2]))
        for row in conn.execute(_PRIOR_ENTRIES, (release_id,))
    }


def evidence_for(index: MarketIndex, plugin: str, from_tier: str, to_tier: str) -> str | None:
    """The bare digest of the latest evidence file of `plugin` for the move `from` to `to`.

    Among the refs of `plugin` whose path ends `-<from_tier>-to-<to_tier>.json` the greatest path
    (the latest date) wins; `None` when the index lists no such file.
    """
    suffix = f"-{from_tier}-to-{to_tier}.json"
    matching = [ref for ref in index.evidence if ref.plugin == plugin and ref.path.endswith(suffix)]
    if not matching:
        return None
    latest = max(matching, key=lambda ref: (ref.path, ref.evidence_sha256))
    return bare_hash(latest.evidence_sha256)


def _transition(
    plugin: IndexPlugin, before: PriorEntry | None, index: MarketIndex
) -> Transition | None:
    to_tier = plugin.tier
    to_rank = _rank(to_tier)
    content_hash = bare_hash(plugin.content_hash)
    if before is None:
        return Transition(plugin.name, None, to_tier, "initial", content_hash, None)
    from_rank = _rank(before.tier)
    if before.tier == to_tier:
        if before.area == plugin.area:
            return None
        return Transition(plugin.name, to_tier, to_tier, "lateral", content_hash, None)
    kind: TransitionKind = "graduation" if to_rank > from_rank else "demotion"
    evidence = evidence_for(index, plugin.name, before.tier, to_tier)
    return Transition(plugin.name, before.tier, to_tier, kind, content_hash, evidence)


def derive_transitions(
    prior: Mapping[str, PriorEntry], index: MarketIndex
) -> tuple[Transition, ...]:
    """The transitions of `index` against `prior`: one per new or moved plugin, by plugin name."""
    plugins = sorted(index.plugins, key=lambda plugin: plugin.name)
    if len({plugin.name for plugin in plugins}) != len(plugins):
        raise IndexReadError("the index lists a plugin more than once")
    rows = (_transition(plugin, prior.get(plugin.name), index) for plugin in plugins)
    return tuple(row for row in rows if row is not None)
