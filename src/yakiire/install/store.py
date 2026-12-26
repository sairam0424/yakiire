"""The `ins_*` repositories and the install recorder (S03 step 9, spec 4.3 and 5.5 step 6).

`InstallStore` is the repository of `ins_install`, `ins_marketplace` and `ins_sync_run`. Writes
that belong together run in one `transaction()` (BEGIN IMMEDIATE, no nesting). `InstallRecorder`
is the one place that turns an applied op into state: rows and events commit together, and only
after that commit are the state files regenerated, so a crash between the two is healed by the
next run (a `noop` run refreshes them too). An event is written only for a real state change: not
for a noop, a dry run, a failed op, a rolled-back transaction, a link row (an alias of the
canonical directory) or a drift the row already shows.
"""

import json
import re
import sqlite3
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final, cast, get_args

from yakiire.core.clock import Clock, SystemClock, format_utc_ms
from yakiire.core.ids import UlidGenerator
from yakiire.install.errors import InstallError
from yakiire.install.events import EventWriter
from yakiire.install.roots import Scope
from yakiire.install.seam import (
    AgentId,
    InstalledRow,
    InstallMode,
    ItemKind,
    OpResult,
    PlannedOp,
    RowStatus,
)
from yakiire.install.state_file import StateFiles, SyncStatusInput

_COLUMNS: Final = (
    "id, scope, scope_root, agent, kind, marketplace, plugin, skill, version, source_sha256,"
    " installed_sha256, mode, target_path, declared_by, status, installed_at, updated_at"
)
_SHA256: Final = re.compile(r"[0-9a-f]{64}")
_STATUSES: Final = get_args(RowStatus)
_WRITE_OPS: Final = frozenset({"install", "update", "repair"})
NativeSkills = Callable[[InstalledRow], Mapping[str, str]]


def row_from_record(record: Sequence[object]) -> InstalledRow:
    """An `InstalledRow` from a row of `_COLUMNS` (a tuple or a `sqlite3.Row`)."""
    (rid, scope, root, agent, kind, market, plugin, skill, version, source, installed, mode,
     target, declared, status, installed_at, updated_at) = tuple(record)  # fmt: skip
    return InstalledRow(
        id=str(rid),
        scope=cast(Scope, scope),
        scope_root=Path(str(root)),
        agent=cast(AgentId, agent),
        kind=cast(ItemKind, kind),
        marketplace=str(market),
        version=str(version),
        source_sha256=str(source),
        installed_sha256=str(installed),
        mode=cast(InstallMode, mode),
        target_path=Path(str(target)),
        status=cast(RowStatus, status),
        declared_by=tuple(json.loads(str(declared))),
        plugin=None if plugin is None else str(plugin),
        skill=None if skill is None else str(skill),
        installed_at=str(installed_at),
        updated_at=str(updated_at),
    )


def read_install_rows(conn: sqlite3.Connection) -> tuple[InstalledRow, ...]:
    """Every `ins_install` row in a stable order (works on a read-only connection)."""
    cursor = conn.execute(
        f"SELECT {_COLUMNS} FROM ins_install ORDER BY scope_root, agent, target_path, id"
    )
    return tuple(row_from_record(record) for record in cursor.fetchall())


@dataclass(frozen=True, slots=True)
class MarketplaceRecord:
    id: str
    name: str
    url: str
    ref: str
    current_sha: str | None
    last_attempt_at: str | None
    last_ok_at: str | None
    created_at: str


@dataclass(frozen=True, slots=True)
class SyncRunRecord:
    id: str
    marketplace_id: str
    trigger: str
    started_at: str
    finished_at: str | None
    status: str
    from_sha: str | None
    to_sha: str | None
    items_updated: int
    error_code: str | None


class InstallStore:
    """Repository over the installer tables of one `yakiire.db` connection."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        clock: Clock | None = None,
        ulids: UlidGenerator | None = None,
    ) -> None:
        self._conn = conn
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._ulids = ulids if ulids is not None else UlidGenerator(self._clock)

    def _now(self) -> str:
        return format_utc_ms(self._clock.now_ms())

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """BEGIN IMMEDIATE ... COMMIT; any exception rolls everything back and is re-raised."""
        if self._conn.in_transaction:
            raise RuntimeError("transactions do not nest")
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._conn.rollback()
            raise
        self._conn.commit()

    # --- ins_install ---------------------------------------------------------------------------

    def find_install(self, item: InstalledRow) -> InstalledRow | None:
        """The stored row with the same unique key as `item` (the columns of `ins_install_key`)."""
        found = self._conn.execute(
            f"SELECT {_COLUMNS} FROM ins_install WHERE scope=? AND scope_root=? AND agent=?"
            " AND kind=? AND marketplace=? AND COALESCE(plugin,'')=? AND COALESCE(skill,'')=?",
            item.key[:2] + (item.agent,) + item.key[3:],
        ).fetchone()
        return None if found is None else row_from_record(found)

    def get_install(self, row_id: str) -> InstalledRow | None:
        found = self._conn.execute(
            f"SELECT {_COLUMNS} FROM ins_install WHERE id = ?", (row_id,)
        ).fetchone()
        return None if found is None else row_from_record(found)

    def installs(self, *, include_removed: bool = True) -> tuple[InstalledRow, ...]:
        rows = read_install_rows(self._conn)
        return rows if include_removed else tuple(r for r in rows if r.status != "removed")

    def rows_for_target(self, target_path: Path) -> tuple[InstalledRow, ...]:
        return tuple(r for r in read_install_rows(self._conn) if r.target_path == target_path)

    def upsert_install(self, item: InstalledRow) -> InstalledRow:
        """Insert the row or update the one with the same key; `id` and `installed_at` are kept
        (a reinstall after a removal starts a new `installed_at`)."""
        now = self._now()
        declared = json.dumps(list(item.declared_by), separators=(",", ":"))
        existing = self.find_install(item)
        if existing is None:
            row_id = self._ulids.new()
            self._conn.execute(
                f"INSERT INTO ins_install ({_COLUMNS}) VALUES ({','.join('?' * 17)})",
                (
                    row_id,
                    item.scope,
                    str(item.scope_root),
                    item.agent,
                    item.kind,
                    item.marketplace,
                    item.plugin,
                    item.skill,
                    item.version,
                    item.source_sha256,
                    item.installed_sha256,
                    item.mode,
                    str(item.target_path),
                    declared,
                    item.status,
                    now,
                    now,
                ),  # fmt: skip
            )
        else:
            row_id = existing.id
            began = now if existing.status == "removed" else existing.installed_at
            self._conn.execute(
                "UPDATE ins_install SET version=?, source_sha256=?, installed_sha256=?, mode=?,"
                " target_path=?, declared_by=?, status=?, installed_at=?, updated_at=? WHERE id=?",
                (
                    item.version,
                    item.source_sha256,
                    item.installed_sha256,
                    item.mode,
                    str(item.target_path),
                    declared,
                    item.status,
                    began,
                    now,
                    row_id,
                ),  # fmt: skip
            )
        saved = self.get_install(row_id)
        if saved is None:  # pragma: no cover - the row was just written
            raise RuntimeError("the row vanished after its upsert")
        return saved

    def set_status(self, row_id: str, status: str) -> bool:
        """Set the status; True only when it changed (the base of `item_drifted` once per step)."""
        if status not in _STATUSES:
            raise ValueError(f"status {status!r} is not one of {_STATUSES}")
        cursor = self._conn.execute(
            "UPDATE ins_install SET status = ?, updated_at = ? WHERE id = ? AND status != ?",
            (status, self._now(), row_id, status),
        )
        return cursor.rowcount > 0

    def swap_installed_sha(self, target_path: Path, installed_sha256: str) -> int:
        """Rewrite `installed_sha256` on every live row with this `target_path`, as ONE statement
        in ONE transaction (a swap changes the shared canonical directory for all of them). The
        rows keep their `updated_at`: only the hash of the shared copy changed."""
        if not _SHA256.fullmatch(installed_sha256):
            raise ValueError("installed_sha256 must be 64 lowercase hex characters")
        if self._conn.in_transaction:
            return self._swap(target_path, installed_sha256)
        with self.transaction():
            return self._swap(target_path, installed_sha256)

    def _swap(self, target_path: Path, installed_sha256: str) -> int:
        cursor = self._conn.execute(
            "UPDATE ins_install SET installed_sha256 = ? WHERE target_path = ?"
            " AND status != 'removed'",
            (installed_sha256, str(target_path)),
        )
        return cursor.rowcount

    # --- ins_marketplace and ins_sync_run ------------------------------------------------------

    def upsert_marketplace(
        self, name: str, url: str, ref: str = "release", current_sha: str | None = None
    ) -> MarketplaceRecord:
        now = self._now()
        found = self._marketplace(name)
        if found is None:
            self._conn.execute(
                "INSERT INTO ins_marketplace (id, name, url, ref, current_sha, created_at)"
                " VALUES (?,?,?,?,?,?)",
                (self._ulids.new(), name, url, ref, current_sha, now),
            )
        else:
            self._conn.execute(
                "UPDATE ins_marketplace SET url=?, ref=?, current_sha=COALESCE(?, current_sha)"
                " WHERE id=?",
                (url, ref, current_sha, found.id),
            )
        saved = self._marketplace(name)
        if saved is None:  # pragma: no cover - the row was just written
            raise RuntimeError("the marketplace vanished after its upsert")
        return saved

    def _marketplace(self, name: str) -> MarketplaceRecord | None:
        found = self._conn.execute(
            "SELECT id, name, url, ref, current_sha, last_attempt_at, last_ok_at, created_at"
            " FROM ins_marketplace WHERE name = ?",
            (name,),
        ).fetchone()
        return None if found is None else MarketplaceRecord(*tuple(found))

    def marketplaces(self) -> tuple[MarketplaceRecord, ...]:
        cursor = self._conn.execute(
            "SELECT id, name, url, ref, current_sha, last_attempt_at, last_ok_at, created_at"
            " FROM ins_marketplace ORDER BY name"
        )
        return tuple(MarketplaceRecord(*tuple(r)) for r in cursor.fetchall())

    def add_sync_run(
        self,
        marketplace: str,
        *,
        trigger: str,
        status: str,
        from_sha: str | None = None,
        to_sha: str | None = None,
        items_updated: int = 0,
        error_code: str | None = None,
    ) -> SyncRunRecord:
        found = self._marketplace(marketplace)
        if found is None:
            raise ValueError(f"unknown marketplace {marketplace!r}")
        now = self._now()
        run_id = self._ulids.new()
        finished = None if status == "running" else now
        self._conn.execute(
            "INSERT INTO ins_sync_run (id, marketplace_id, trigger, started_at, finished_at,"
            " status,"
            " from_sha, to_sha, items_updated, error_code) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                run_id,
                found.id,
                trigger,
                now,
                finished,
                status,
                from_sha,
                to_sha,
                items_updated,
                error_code,
            ),
        )
        self._conn.execute(
            "UPDATE ins_marketplace SET last_attempt_at = ?, last_ok_at = CASE WHEN ? = 'ok' THEN ?"
            " ELSE last_ok_at END WHERE id = ?",
            (now, status, now, found.id),
        )
        return SyncRunRecord(
            run_id,
            found.id,
            trigger,
            now,
            finished,
            status,
            from_sha,
            to_sha,
            items_updated,
            error_code,
        )

    def latest_sync_status(self) -> Mapping[str, str]:
        """marketplace name -> status of its newest sync run."""
        cursor = self._conn.execute(
            "SELECT m.name, r.status FROM ins_sync_run r"
            " JOIN ins_marketplace m ON m.id = r.marketplace_id"
            " ORDER BY r.started_at, r.id"
        )
        return {name: status for name, status in cursor.fetchall()}


@dataclass(frozen=True, slots=True)
class RecordOutcome:
    """What `record` did: whether state changed, the events written, whether the files followed."""

    changed: bool
    event_ids: tuple[str, ...] = ()
    state_refreshed: bool | None = None  # None: not attempted (dry run or failed op)
    rows: tuple[InstalledRow, ...] = ()


class InstallRecorder:
    """Applies the result of one op to the database, the outbox and the state files."""

    def __init__(
        self,
        store: InstallStore,
        events: EventWriter,
        state: StateFiles,
        *,
        native_skills: NativeSkills | None = None,
        intervals: Mapping[str, int | None] | None = None,
    ) -> None:
        self._store = store
        self._events = events
        self._state = state
        self._native = native_skills
        self._intervals = dict(intervals or {})

    def record(
        self,
        op: PlannedOp,
        result: OpResult,
        rows: Sequence[InstalledRow],
        *,
        actor: str,
        dry_run: bool = False,
        native_skills: Mapping[str, str] | None = None,
    ) -> RecordOutcome:
        if dry_run or not result.ok:
            return RecordOutcome(False)
        if op.op in ("noop", "skip"):
            return RecordOutcome(False, state_refreshed=self.refresh_state())
        if op.op not in _WRITE_OPS and op.op != "remove":
            raise ValueError(f"op {op.op!r} cannot be recorded")
        with self._store.transaction():
            saved, event_ids = (
                self._remove(rows, actor, native_skills)
                if op.op == "remove"
                else (self._write(op.op, rows, actor, native_skills))
            )
        refreshed = self.refresh_state() if saved else None
        return RecordOutcome(bool(saved), event_ids, refreshed, saved)

    def record_drift(self, row_id: str, *, actor: str, observed: str = "drifted") -> RecordOutcome:
        """Mark a row `drifted` or `missing`; one `item_drifted` per transition."""
        if observed not in ("drifted", "missing"):
            raise ValueError(f"observed {observed!r} is not drifted or missing")
        with self._store.transaction():
            current = self._store.get_install(row_id)
            if current is None or current.status in (observed, "removed"):
                return RecordOutcome(False)
            self._store.set_status(row_id, observed)
            changed = replace(current, status=cast(RowStatus, observed))
            ids = (self._events.item_drifted(changed, actor=actor, attrs={"observed": observed}),)
        return RecordOutcome(True, ids, self.refresh_state(), (changed,))

    def refresh_state(self) -> bool:
        """Regenerate the state files from the committed rows; False when that fails."""
        found = [
            SyncStatusInput(
                m.name, m.last_ok_at, latest.get(m.name), m.current_sha, self._intervals.get(m.name)
            )
            for latest in (self._store.latest_sync_status(),)
            for m in self._store.marketplaces()
        ]
        try:
            self._state.write(self._store.installs(), found, self._native)
        except (OSError, InstallError):
            return False
        return True

    def _write(
        self, op: str, rows: Sequence[InstalledRow], actor: str, native: Mapping[str, str] | None
    ) -> tuple[tuple[InstalledRow, ...], tuple[str, ...]]:
        saved: list[InstalledRow] = []
        ids: list[str] = []
        for item in rows:
            previous = self._store.find_install(item)
            made = self._store.upsert_install(item)
            saved.append(made)
            # A link row's target_path is the link, not the shared dir. The native rows of a
            # plugin share the published folder: one scope's install must not rewrite the hash
            # another scope recorded.
            if made.mode not in ("symlink", "native"):
                self._store.swap_installed_sha(made.target_path, made.installed_sha256)
            attrs: dict[str, object] = {"op": op}
            if op == "update" and previous is not None and previous.version != made.version:
                attrs["from_version"] = previous.version
            ids.append(self._events.item_installed(made, actor=actor, attrs=attrs))
            skills = self._skills_of(made, native)
            if skills:
                ids += self._events.native_skills_installed(made, skills, actor=actor)
        return tuple(saved), tuple(ids)

    def _remove(
        self, rows: Sequence[InstalledRow], actor: str, native: Mapping[str, str] | None
    ) -> tuple[tuple[InstalledRow, ...], tuple[str, ...]]:
        saved: list[InstalledRow] = []
        ids: list[str] = []
        for item in rows:
            previous = self._store.find_install(item)
            if previous is None or previous.status == "removed":
                continue
            made = self._store.upsert_install(replace(previous, status="removed"))
            saved.append(made)
            ids.append(self._events.item_removed(made, actor=actor, attrs={"op": "remove"}))
            skills = self._skills_of(made, native)
            if skills:
                ids += self._events.native_skills_removed(made, skills, actor=actor)
        return tuple(saved), tuple(ids)

    def _skills_of(self, item: InstalledRow, given: Mapping[str, str] | None) -> Mapping[str, str]:
        if item.mode != "native" or item.kind != "plugin":
            return {}
        if given is not None:
            return given
        return self._native(item) if self._native is not None else {}
