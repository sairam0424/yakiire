"""`score` and `gates --all` with the module's own timeline laid over a signal source (S02 5.7).

Both walk the plugins of the newest stored release (`store_timeline.current_plugins`), ask the
signal source for the evidence of each (plugin, version), anchor it to the store, apply the
timeline the tables own (`store_timeline.apply_timeline`) and then compute.

- `score_week` computes the quality score of every current plugin and records it with
  `store.record_quality_score` for the Monday of `week_start`; a rerun of the same week updates
  the stored rows in place and consumes no id. It never commits: the caller owns the transaction.
- `gates_scan` is the read-only scan of `gates --all`: for each plugin a graduation result toward
  the tier above (`domain` toward `core`, `core` toward `always-on`) and a demotion result when
  a tier lies below. It records nothing.
- Results come in the order of the plugins (by name); for one plugin the graduation precedes the
  demotion. A `GateResult` carries no plugin name, so a caller pairs results to plugins by this
  order (PROPOSAL; the spec signature returns bare results).
- With `signals.NullSignalSource` both raise `SignalsUnavailable` (exit 2) naming the adapters
  S05, S08, S09 and S12 (OD-W2-32 A). The evidence of every plugin is gathered and every score is
  computed before the first row is written, so a refused run writes nothing and consumes no id;
  `-q` is not implemented.
- A failure after the first write (an id source that raises, say) leaves the rows written so far
  in the open transaction; the caller rolls back.

PROPOSALS where the spec is silent: the source is asked only for evidence of a (plugin, version);
the evidence has to name the content hash the store holds for it (`require_same_content`, else
`SignalsUnavailable`), and its tier is the one of the newest release; evidence for another plugin
or version raises `StoreError`. The always-on budget of gate A4 is the skills and listing
characters of the always-on plugins of the newest release plus the candidate's.
"""

import sqlite3
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, date, datetime
from typing import Final

from yakiire.market.config_model import MarketConfig
from yakiire.market.demotion import evaluate_demotion
from yakiire.market.errors import SignalsUnavailable
from yakiire.market.gate_models import AlwaysOnBudget, GateEvidence, GateResult, QualityScore
from yakiire.market.gates import evaluate_gates
from yakiire.market.index import TIMESTAMP_FORMAT
from yakiire.market.models import Tier
from yakiire.market.quality import compute_quality
from yakiire.market.signals import SignalSource
from yakiire.market.store import StoreError, monday_of, record_quality_score
from yakiire.market.store_timeline import (
    CurrentPlugin,
    apply_timeline,
    current_plugins,
    read_timeline,
)

__all__ = ["gates_scan", "require_same_content", "score_week"]

_HASH_PREFIX: Final = "sha256:"
_OTHER_CONTENT: Final = (
    "the signals file (it is about other content than {judged}; measure that content and write "
    "sha256: followed by the 64 hex characters that yakiire scan hash prints first for {folder}; "
    "copy only those, not the file and byte counts)"
)
# what the file has to match, and the folder to hash for it
_CHECKED_OUT: Final = ("the plugin folder holds", "the plugin folder")
_RELEASED: Final = (
    "the newest stored release of the plugin holds",
    "the plugin folder as that release holds it",
)
_TIER_ABOVE: Final = {Tier.DOMAIN: Tier.CORE, Tier.CORE: Tier.ALWAYS_ON}
_LISTING: Final = (
    "SELECT skill_count, listing_chars FROM mk_plugin_versions WHERE plugin = ? AND version = ?"
)


def _aware(now: datetime) -> datetime:
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise StoreError("now is not a timezone-aware datetime")
    return now.astimezone(UTC)


def require_same_content(ev: GateEvidence, content_hash: str, *, released: bool) -> None:
    """Refuse evidence that names other content than `content_hash` (bare or `sha256:` form).

    `released` says that `content_hash` is the one of the newest stored release, not of the
    plugin folder, and the message names the one that applies. It never shows the hash found
    in the evidence.
    """
    if ev.content_hash != _HASH_PREFIX + content_hash.removeprefix(_HASH_PREFIX):
        judged, folder = _RELEASED if released else _CHECKED_OUT
        raise SignalsUnavailable((_OTHER_CONTENT.format(judged=judged, folder=folder),))


def _evidence(
    conn: sqlite3.Connection, source: SignalSource, current: CurrentPlugin, now: datetime
) -> GateEvidence:
    ev = source.gate_evidence(current.plugin, current.version, now=now)
    if ev.plugin != current.plugin or ev.version != current.version:
        raise StoreError(
            f"the signal source gave evidence for another version than {current.plugin}"
        )
    require_same_content(ev, current.content_hash, released=True)
    anchored = replace(ev, current_tier=Tier(current.tier))
    return apply_timeline(anchored, read_timeline(conn, current.plugin, current.content_hash))


def _gather(
    conn: sqlite3.Connection, cfg: MarketConfig, source: SignalSource, now: datetime
) -> tuple[tuple[CurrentPlugin, GateEvidence], ...]:
    plugins = current_plugins(conn, cfg.marketplace.name)
    return tuple((current, _evidence(conn, source, current, now)) for current in plugins)


def score_week(
    conn: sqlite3.Connection,
    cfg: MarketConfig,
    source: SignalSource,
    *,
    week_start: date,
    now: datetime,
    new_id: Callable[[], str],
) -> tuple[QualityScore, ...]:
    """Score every plugin of the newest release for the week of `week_start`; never commits.

    `week_start` is normalised to its Monday (a UTC date). Returns the scores in plugin order.
    """
    moment = _aware(now)
    week = monday_of(week_start)
    scored = tuple(
        (current, compute_quality(ev, cfg, now=moment))
        for current, ev in _gather(conn, cfg, source, moment)
    )
    stamp = moment.strftime(TIMESTAMP_FORMAT)
    for current, score in scored:
        record_quality_score(
            conn,
            plugin=current.plugin,
            version=current.version,
            content_hash=current.content_hash,
            week_start=week,
            score=score,
            computed_at=stamp,
            new_id=new_id,
        )
    return tuple(score for _, score in scored)


def _always_on_budget(
    conn: sqlite3.Connection, plugins: tuple[CurrentPlugin, ...], candidate: CurrentPlugin
) -> AlwaysOnBudget:
    def listing(current: CurrentPlugin) -> tuple[int, int]:
        row = conn.execute(_LISTING, (current.plugin, current.version)).fetchone()
        return (0, 0) if row is None else (int(row[0]), int(row[1]))

    existing = [listing(one) for one in plugins if one.tier == Tier.ALWAYS_ON.value]
    skills, chars = listing(candidate)
    return AlwaysOnBudget(
        existing_skills=sum(count for count, _ in existing),
        existing_listing_chars=sum(size for _, size in existing),
        candidate_skills=skills,
        candidate_listing_chars=chars,
    )


def gates_scan(
    conn: sqlite3.Connection, cfg: MarketConfig, source: SignalSource, *, now: datetime
) -> tuple[GateResult, ...]:
    """The `gates --all` scan: graduation and demotion results of every plugin; records nothing."""
    moment = _aware(now)
    gathered = _gather(conn, cfg, source, moment)
    plugins = tuple(current for current, _ in gathered)
    results: list[GateResult] = []
    for current, ev in gathered:
        tier = Tier(current.tier)
        target = _TIER_ABOVE.get(tier)
        if target is not None:
            budget = _always_on_budget(conn, plugins, current) if target is Tier.ALWAYS_ON else None
            results.append(evaluate_gates(target, ev, cfg, now=moment, budget=budget))
        if tier is not Tier.DOMAIN:
            results.append(evaluate_demotion(ev, cfg, now=moment))
    return tuple(results)
