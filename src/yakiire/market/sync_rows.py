"""Row writers of the sync projection: releases, versions, entries, skills and areas (S02 4.4, D11).

Plain SQL over an open `sqlite3.Connection`, one function per table. The DDL (`store_schema.sql`)
owns the tier CHECK, the foreign keys and the UNIQUE keys, so none of them is re-implemented here:
a violation surfaces as the `sqlite3.IntegrityError` of the statement, and the caller's rollback
removes everything the call wrote. Nothing in this module commits (contract C6) and nothing writes
an event; the sync owns the transaction and the events, and calls these writers in this order:
`find_hash_conflicts`, `insert_release`, `upsert_plugin_versions`, `insert_release_entries`,
`upsert_skill_versions`, `upsert_areas`.

- Hashes are stored BARE (64 lowercase hex): every hash of the index and the release digest goes
  through `index_read.bare_hash`, which also accepts the `sha256:` form the files carry (C4).
- `published_at` of a release is `index.generated_at` (the committer time of the source commit,
  D11), never the clock; `ingested_at` is the injected `now`. `first_released_at` of a version is
  the `generated_at` of the release that first carried it. `plugin_count` and `skill_count` count
  the plugins and skills of the index, which are exactly the rows `insert_release_entries` and
  `upsert_skill_versions` write for it.
- A published (plugin, version) row is immutable. `find_hash_conflicts` lists every stored version
  whose hash differs from the index, sorted by (plugin, version); `upsert_plugin_versions` refuses
  such an index before it writes a row, inserts only the missing versions, and leaves a row with
  an equal hash untouched, so `first_release_id` never moves. `upsert_skill_versions` is INSERT OR
  IGNORE on (plugin, version, skill) for the same reason.
- `new_id` is consumed only for a row that is written: plugin version ids in (plugin, version)
  order, then area ids in name order (the release id is the caller's, taken first).

PROPOSALS where the spec is silent: (a) `index.json` carries no area title or reviewers, so the
caller passes `AreaSpec` values read from the `AREA.yaml` files of the release commit;
(b) a changed area title with the same reviewers updates the row and reports nothing, because
`AreaChange` is for a new area or a changed reviewer list; the reviewer list is the canonical JSON
text of the reviewers in file order, so a reorder counts as a change; (c) an unchanged area row is
not touched, `updated_at` and `source_commit` included; (d) times (`now`, `generated_at`) are
written as given: the caller validates its clock, and `parse_index` has validated `generated_at`.

The module is pure: standard library and `yakiire.market` only, the id source is injected.
"""

import sqlite3
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Final

from yakiire.core.canonical_json import canonical_json
from yakiire.market.area import AreaSpec
from yakiire.market.errors import VersionContentConflict
from yakiire.market.index import IndexPlugin, MarketIndex
from yakiire.market.index_read import bare_hash

__all__ = [
    "AreaChange",
    "HashConflict",
    "find_hash_conflicts",
    "insert_release",
    "insert_release_entries",
    "newest_release_id",
    "release_exists",
    "upsert_areas",
    "upsert_plugin_versions",
    "upsert_skill_versions",
]

_RELEASE_EXISTS: Final = "SELECT 1 FROM mk_releases WHERE marketplace = ? AND source_commit = ?"
_NEWEST_RELEASE: Final = (
    "SELECT release_id FROM mk_releases WHERE marketplace = ? ORDER BY release_id DESC LIMIT 1"
)
_STORED_HASH: Final = "SELECT content_hash FROM mk_plugin_versions WHERE plugin = ? AND version = ?"
_INSERT_RELEASE: Final = (
    "INSERT INTO mk_releases (release_id, marketplace, source_commit, release_commit,"
    " index_sha256, published_at, ingested_at, plugin_count, skill_count)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_INSERT_VERSION: Final = (
    "INSERT INTO mk_plugin_versions (plugin_version_id, plugin, version, content_hash, tag,"
    " first_release_id, first_released_at, skill_count, has_scripts, listing_chars)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_INSERT_ENTRY: Final = (
    "INSERT INTO mk_release_entries (release_id, plugin, version, tier, area, path)"
    " VALUES (?, ?, ?, ?, ?, ?)"
)
_INSERT_SKILL: Final = (
    "INSERT OR IGNORE INTO mk_skill_versions (plugin, version, skill, qualified, content_hash,"
    " description_chars, listing_chars, lines, has_scripts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_STORED_AREA: Final = "SELECT area_id, title, reviewers_json FROM mk_areas WHERE name = ?"
_INSERT_AREA: Final = (
    "INSERT INTO mk_areas (area_id, name, title, reviewers_json, source_commit, updated_at)"
    " VALUES (?, ?, ?, ?, ?, ?)"
)
_UPDATE_AREA: Final = (
    "UPDATE mk_areas SET title = ?, reviewers_json = ?, source_commit = ?, updated_at = ?"
    " WHERE area_id = ?"
)


@dataclass(frozen=True, slots=True)
class HashConflict:
    """A published version whose stored hash differs from the one the index carries (bare hex)."""

    plugin: str
    version: str
    expected_hash: str
    observed_hash: str


@dataclass(frozen=True, slots=True)
class AreaChange:
    """An area that is new, or whose reviewer list changed; `reviewers_count` is the new count."""

    area: str
    reviewers_count: int
    is_new: bool


def _by_version(index: MarketIndex) -> tuple[IndexPlugin, ...]:
    return tuple(sorted(index.plugins, key=lambda plugin: (plugin.name, plugin.version)))


def release_exists(conn: sqlite3.Connection, marketplace: str, source_commit: str) -> bool:
    """True when a release of `marketplace` for `source_commit` is already stored."""
    return conn.execute(_RELEASE_EXISTS, (marketplace, source_commit)).fetchone() is not None


def newest_release_id(conn: sqlite3.Connection, marketplace: str) -> str | None:
    """The `release_id` of the release of `marketplace` that was ingested last; `None` if none.

    "Newest" is INGEST order, the order of `release_id` (releases are ingested oldest first and
    their ids never sort backwards, `core.ids.UlidGenerator`), never `published_at`: that is the
    committer time of the source commit and can run backwards (cherry-picks, clock skew, equal
    seconds). Every reader of "the last stored release" (the prior entries of the transitions,
    the `since` commit of the sync, the current plugins, the build status) uses this one rule.
    """
    row = conn.execute(_NEWEST_RELEASE, (marketplace,)).fetchone()
    return None if row is None else str(row[0])


def find_hash_conflicts(conn: sqlite3.Connection, index: MarketIndex) -> tuple[HashConflict, ...]:
    """Every (plugin, version) of `index` already stored with another hash, sorted; `()` if none.

    `expected_hash` is the stored (published) hash and `observed_hash` the one the index carries.
    Only the same (plugin, version) is compared: a new version of a stored plugin is no conflict.
    """
    conflicts: list[HashConflict] = []
    for plugin in _by_version(index):
        row = conn.execute(_STORED_HASH, (plugin.name, plugin.version)).fetchone()
        if row is None:
            continue
        stored, observed = str(row[0]), bare_hash(plugin.content_hash)
        if stored != observed:
            conflicts.append(HashConflict(plugin.name, plugin.version, stored, observed))
    return tuple(conflicts)


def insert_release(
    conn: sqlite3.Connection,
    index: MarketIndex,
    *,
    release_id: str,
    release_commit: str | None,
    index_sha256: str,
    now: str,
) -> None:
    """Write the `mk_releases` row of `index`; `index_sha256` is stored bare."""
    skills = sum(len(plugin.skills) for plugin in index.plugins)
    conn.execute(
        _INSERT_RELEASE,
        (
            release_id,
            index.marketplace,
            index.source_commit,
            release_commit,
            bare_hash(index_sha256),
            index.generated_at,
            now,
            len(index.plugins),
            skills,
        ),
    )


def upsert_plugin_versions(
    conn: sqlite3.Connection,
    index: MarketIndex,
    *,
    release_id: str,
    new_id: Callable[[], str],
) -> tuple[tuple[str, str], ...]:
    """Insert the (plugin, version) rows that are missing; the pairs inserted, sorted.

    A stored row is never touched: with an equal hash it keeps its `first_release_id`, and an
    index that carries another hash for a stored version is refused with a
    `VersionContentConflict` before any row is written (`find_hash_conflicts` names them).
    """
    if find_hash_conflicts(conn, index):
        raise VersionContentConflict("a published plugin version has a different content hash")
    inserted: list[tuple[str, str]] = []
    for plugin in _by_version(index):
        if conn.execute(_STORED_HASH, (plugin.name, plugin.version)).fetchone() is not None:
            continue
        conn.execute(
            _INSERT_VERSION,
            (
                new_id(),
                plugin.name,
                plugin.version,
                bare_hash(plugin.content_hash),
                plugin.tag,
                release_id,
                index.generated_at,
                len(plugin.skills),
                int(plugin.has_scripts),
                plugin.listing_chars,
            ),
        )
        inserted.append((plugin.name, plugin.version))
    return tuple(inserted)


def insert_release_entries(
    conn: sqlite3.Connection, index: MarketIndex, *, release_id: str
) -> None:
    """Write one `mk_release_entries` row per plugin of `index`, in (plugin, version) order."""
    conn.executemany(
        _INSERT_ENTRY,
        [
            (release_id, plugin.name, plugin.version, plugin.tier, plugin.area, plugin.path)
            for plugin in _by_version(index)
        ],
    )


def upsert_skill_versions(conn: sqlite3.Connection, index: MarketIndex) -> None:
    """Write the `mk_skill_versions` rows of `index`; a stored (plugin, version, skill) is kept."""
    conn.executemany(
        _INSERT_SKILL,
        [
            (
                plugin.name,
                plugin.version,
                skill.name,
                skill.qualified,
                bare_hash(skill.content_hash),
                len(skill.description),
                skill.listing_chars,
                skill.lines,
                int(skill.has_scripts),
            )
            for plugin in _by_version(index)
            for skill in plugin.skills
        ],
    )


def upsert_areas(
    conn: sqlite3.Connection,
    areas: Sequence[AreaSpec],
    *,
    source_commit: str,
    now: str,
    new_id: Callable[[], str],
) -> tuple[AreaChange, ...]:
    """Write `mk_areas` from `areas`; report a new area or a changed reviewer list, by name.

    A new area takes an id from `new_id`. A stored area whose title and reviewers are both the
    same is left alone. Otherwise the row is updated in place (same `area_id`), and it is reported
    only when the reviewer list text changed.
    """
    changes: list[AreaChange] = []
    for spec in sorted(areas, key=lambda area: area.name):
        reviewers_json = canonical_json(list(spec.reviewers)).decode("utf-8")
        row = conn.execute(_STORED_AREA, (spec.name,)).fetchone()
        if row is None:
            conn.execute(
                _INSERT_AREA,
                (new_id(), spec.name, spec.title, reviewers_json, source_commit, now),
            )
            changes.append(AreaChange(spec.name, len(spec.reviewers), is_new=True))
            continue
        area_id, title, stored_reviewers = str(row[0]), str(row[1]), str(row[2])
        if title == spec.title and stored_reviewers == reviewers_json:
            continue
        conn.execute(_UPDATE_AREA, (spec.title, reviewers_json, source_commit, now, area_id))
        if stored_reviewers != reviewers_json:
            changes.append(AreaChange(spec.name, len(spec.reviewers), is_new=False))
    return tuple(changes)
