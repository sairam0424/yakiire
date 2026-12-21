"""Project one release into the `mk_*` tables in one transaction (S02 4.4, D11).

`sync_projection` is the only writer that owns its transaction: every other function of the sync
(`sync_rows`, `sync_transitions`, `events.emit`) writes inside the caller's transaction and never
commits (contract C6). The sync therefore refuses a connection that is already in a transaction
(`SyncError`) and starts its own with `BEGIN IMMEDIATE`, which takes the write lock before the
first read and works under the default (legacy) isolation level of `core.db.open_db`.

A caller that wrote through `record_*` or `events.emit` on the same connection must call
`conn.commit()` (or `conn.rollback()`) first: under the legacy isolation level an INSERT opens a
transaction implicitly, so the sync would otherwise see an open transaction and refuse.

The steps, all in the one transaction:

1. a release for (marketplace, source_commit) that is stored already is a no-op: `skipped` is true,
   nothing is written, no id is consumed and no event is emitted;
2. `find_hash_conflicts` runs before anything is written (a published (plugin, version) is
   immutable); `prior_entries` and `derive_transitions` run BEFORE `insert_release`, because after
   it the new release is the newest one and every plugin would look already seen;
3. rows: the release, the plugin versions that are new, the entries, the skills, the areas (only
   when the caller passes `areas`), the tier transitions (`decided_at` is the `generated_at` of the
   index, so a re-read of the same release gives the same time);
4. events, in this order: `market.release.published`, `market.plugin.version_published` per new
   version sorted by (plugin, version), `market.tier.changed` per transition sorted by plugin
   (initial transitions included), `market.area.changed` per `AreaChange`;
5. COMMIT. Any exception rolls back everything, the events too: an event is never visible without
   the rows it describes.

Ids are consumed in the order of contract C6: the release id, the version ids sorted by (plugin,
version), the area ids sorted by name, the transition ids sorted by plugin, then the event ids in
emission order. A hash that conflicts is the one failure the outbox must keep: the transaction is
rolled back (no other `mk_*` table changes), then a SEPARATE short transaction commits one
`market.integrity.violation` per conflict, sorted by (plugin, version), and `VersionContentConflict`
is raised (exit code 2). If that second transaction fails, the conflict is still raised, chained to
the cause, and its text says the events were not recorded.

Every hash that reaches a column or a payload is BARE (64 lowercase hex, contract C4); the release
digest is `index.index_sha256(index)`. `release_commit` is stored as given (`None` until the
release step has made the commit).

PROPOSALS where the spec is silent: a skipped sync reports `release_id=None` (the stored release is
not looked up); `areas=None` emits no area event; the event payloads carry the same bare hashes as
the columns.

The module is pure: standard library and `yakiire.market` only; the connection is open and the id
source and the clock are injected (contract C2).
"""

import sqlite3
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Final, NoReturn

from yakiire.market.area import AreaSpec
from yakiire.market.errors import MarketError, VersionContentConflict
from yakiire.market.events import (
    EVENT_AREA_CHANGED,
    EVENT_INTEGRITY,
    EVENT_RELEASE_PUBLISHED,
    EVENT_TIER_CHANGED,
    EVENT_VERSION_PUBLISHED,
    emit,
)
from yakiire.market.index import IndexPlugin, MarketIndex, index_sha256
from yakiire.market.index_read import bare_hash
from yakiire.market.sync_rows import (
    AreaChange,
    HashConflict,
    find_hash_conflicts,
    insert_release,
    insert_release_entries,
    release_exists,
    upsert_areas,
    upsert_plugin_versions,
    upsert_skill_versions,
)
from yakiire.market.sync_transitions import Transition, derive_transitions, prior_entries

__all__ = ["SyncError", "SyncResult", "sync_projection"]

_BEGIN: Final = "BEGIN IMMEDIATE"
_INSERT_TRANSITION: Final = (
    "INSERT INTO mk_tier_transitions (transition_id, plugin, from_tier, to_tier, kind,"
    " content_hash, release_id, decided_at, evidence_sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
)

_Payload = dict[str, str | int | None]


class SyncError(MarketError):
    """The sync cannot run on this connection."""


@dataclass(frozen=True, slots=True)
class SyncResult:
    """What one sync did: the new release id (`None` when skipped) and the counts it wrote."""

    release_id: str | None
    skipped: bool
    versions_added: int
    transitions: int
    events: int


_SKIPPED: Final = SyncResult(
    release_id=None, skipped=True, versions_added=0, transitions=0, events=0
)


def _insert_transitions(
    conn: sqlite3.Connection,
    transitions: Sequence[Transition],
    *,
    release_id: str,
    decided_at: str,
    new_id: Callable[[], str],
) -> None:
    for transition in transitions:
        conn.execute(
            _INSERT_TRANSITION,
            (
                new_id(),
                transition.plugin,
                transition.from_tier,
                transition.to_tier,
                transition.kind,
                transition.content_hash,
                release_id,
                decided_at,
                transition.evidence_sha256,
            ),
        )


def _version_payload(plugin: IndexPlugin) -> _Payload:
    return {
        "plugin": plugin.name,
        "version": plugin.version,
        "content_hash": bare_hash(plugin.content_hash),
        "tier": plugin.tier,
        "tag": plugin.tag,
    }


def _release_events(
    index: MarketIndex,
    *,
    release_id: str,
    digest: str,
    added: Sequence[tuple[str, str]],
    transitions: Sequence[Transition],
    changes: Sequence[AreaChange],
) -> list[tuple[str, _Payload]]:
    """The events of one release in emission order; nothing is written and no id is consumed."""
    by_key = {(plugin.name, plugin.version): plugin for plugin in index.plugins}
    events: list[tuple[str, _Payload]] = [
        (
            EVENT_RELEASE_PUBLISHED,
            {
                "release_id": release_id,
                "source_commit": index.source_commit,
                "index_sha256": digest,
                "plugin_count": len(index.plugins),
            },
        )
    ]
    events.extend((EVENT_VERSION_PUBLISHED, _version_payload(by_key[key])) for key in added)
    events.extend(
        (
            EVENT_TIER_CHANGED,
            {
                "plugin": row.plugin,
                "from_tier": row.from_tier,
                "to_tier": row.to_tier,
                "kind": row.kind,
                "evidence_sha256": row.evidence_sha256,
            },
        )
        for row in transitions
    )
    events.extend(
        (EVENT_AREA_CHANGED, {"area": change.area, "reviewers_count": change.reviewers_count})
        for change in changes
    )
    return events


def _write_release(
    conn: sqlite3.Connection,
    index: MarketIndex,
    *,
    now: str,
    new_id: Callable[[], str],
    release_commit: str | None,
    areas: Sequence[AreaSpec] | None,
) -> SyncResult:
    """Every row and every event of one new release, in the caller's open transaction."""
    prior = prior_entries(conn, index.marketplace)
    transitions = derive_transitions(prior, index)
    release_id = new_id()
    digest = index_sha256(index)
    insert_release(
        conn,
        index,
        release_id=release_id,
        release_commit=release_commit,
        index_sha256=digest,
        now=now,
    )
    added = upsert_plugin_versions(conn, index, release_id=release_id, new_id=new_id)
    insert_release_entries(conn, index, release_id=release_id)
    upsert_skill_versions(conn, index)
    changes = (
        ()
        if areas is None
        else upsert_areas(conn, areas, source_commit=index.source_commit, now=now, new_id=new_id)
    )
    _insert_transitions(
        conn, transitions, release_id=release_id, decided_at=index.generated_at, new_id=new_id
    )
    events = _release_events(
        index,
        release_id=release_id,
        digest=digest,
        added=added,
        transitions=transitions,
        changes=changes,
    )
    for name, payload in events:
        emit(conn, name, payload, new_id=new_id, now=now)
    return SyncResult(
        release_id=release_id,
        skipped=False,
        versions_added=len(added),
        transitions=len(transitions),
        events=len(events),
    )


def _refuse(
    conn: sqlite3.Connection,
    conflicts: Sequence[HashConflict],
    *,
    now: str,
    new_id: Callable[[], str],
) -> NoReturn:
    """Record one integrity event per conflict in a transaction of its own, then raise."""
    message = f"{len(conflicts)} published plugin version(s) carry another content hash"
    try:
        conn.execute(_BEGIN)
        for conflict in conflicts:
            payload: _Payload = {
                "plugin": conflict.plugin,
                "version": conflict.version,
                "expected_hash": conflict.expected_hash,
                "observed_hash": conflict.observed_hash,
            }
            emit(conn, EVENT_INTEGRITY, payload, new_id=new_id, now=now)
        conn.commit()
    except Exception as exc:
        conn.rollback()
        raise VersionContentConflict(f"{message}; the integrity events were not recorded") from exc
    except BaseException:
        conn.rollback()
        raise
    raise VersionContentConflict(message)


def sync_projection(
    conn: sqlite3.Connection,
    index: MarketIndex,
    *,
    now: str,
    new_id: Callable[[], str],
    release_commit: str | None = None,
    areas: Sequence[AreaSpec] | None = None,
) -> SyncResult:
    """Project `index` into the `mk_*` tables of `conn` in one transaction; idempotent.

    Refuses a connection that is in a transaction (`SyncError`; commit the pending writes first).
    A stored (marketplace, source_commit) is skipped. A (plugin, version) stored with another hash
    raises `VersionContentConflict` after recording one integrity event per conflict; any other
    exception rolls back every row and every event. `areas=None` leaves `mk_areas` alone.
    """
    if conn.in_transaction:
        raise SyncError("the sync owns its transaction: commit or roll back the connection first")
    try:
        conn.execute(_BEGIN)
        if release_exists(conn, index.marketplace, index.source_commit):
            conn.rollback()
            return _SKIPPED
        conflicts = find_hash_conflicts(conn, index)
        if not conflicts:
            result = _write_release(
                conn,
                index,
                now=now,
                new_id=new_id,
                release_commit=release_commit,
                areas=areas,
            )
            conn.commit()
            return result
        conn.rollback()
    except BaseException:
        conn.rollback()
        raise
    _refuse(conn, conflicts, now=now, new_id=new_id)
