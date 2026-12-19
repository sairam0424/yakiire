"""The `ins_event` writer (S03 step 9): an outbox filled inside the caller's transaction.

Rows are written with plain INSERTs and never committed here, so a rollback of the operation takes
its events with it (an event only ever records a state change that really happened). Telemetry
drains the rows and stamps `delivered_at` itself: this module has no way to set it. Every attribute
goes through a per-kind allowlist of scalar values: arguments, results, tokens and a raw `user_ref`
have no key to travel under, and `mcp_call` and `sync_completed` have no free-form parameter at all.
"""

import re
import sqlite3
from collections.abc import Mapping, Sequence
from typing import Final, Literal, get_args

from yakiire.core.canonical_json import canonical_json
from yakiire.core.clock import Clock, SystemClock, format_utc_ms, parse_utc
from yakiire.core.ids import UlidGenerator
from yakiire.install.roots import scope_key
from yakiire.install.seam import AGENT_IDS, InstalledRow

EventKind = Literal["item_installed", "item_removed", "item_drifted", "sync_completed", "mcp_call"]
Actor = Literal["user", "sync", "layer", "agent_run"]
EVENT_KINDS: Final = get_args(EventKind)
ACTORS: Final = get_args(Actor)
SYNC_STATUSES: Final = ("ok", "failed", "skipped_locked", "skipped_fresh")

_SHA256: Final = re.compile(r"[0-9a-f]{64}")
_GIT_SHA: Final = re.compile(r"[0-9a-f]{40}")
_ITEM_ATTRS: Final[Mapping[str, frozenset[str]]] = {
    "item_installed": frozenset({"via", "op", "mode", "from_version"}),
    "item_removed": frozenset({"via", "op", "mode"}),
    "item_drifted": frozenset({"via", "mode", "observed"}),
}
_FORBIDDEN_KEYS: Final = frozenset(
    {
        "arguments",
        "args",
        "result",
        "results",
        "token",
        "secret",
        "authorization",
        "user_ref",
        "password",
    }
)
_MAX_TEXT: Final = 200
_MAX_DEPTH: Final = 3


def _clean_scalar(key: str, value: object) -> object:
    if value is None or isinstance(value, bool | int):
        return value
    if isinstance(value, str) and len(value) <= _MAX_TEXT:
        return value
    raise ValueError(f"attr value of {key!r} is not a short string, a number, a boolean or null")


def _clean_nested(key: str, value: object, depth: int = 0) -> object:
    if depth > _MAX_DEPTH:
        raise ValueError(f"attr {key!r} is nested too deeply")
    if isinstance(value, Mapping):
        found: dict[str, object] = {}
        for name, inner in value.items():
            if not isinstance(name, str) or name.lower() in _FORBIDDEN_KEYS:
                raise ValueError(f"attr key {name!r} inside {key!r} is not allowed")
            found[name] = _clean_nested(key, inner, depth + 1)
        return found
    if isinstance(value, list | tuple):
        return [_clean_nested(key, inner, depth + 1) for inner in value]
    return _clean_scalar(key, value)


def _item_attrs(kind: str, attrs: Mapping[str, object] | None) -> dict[str, object]:
    allowed = _ITEM_ATTRS[kind]
    found: dict[str, object] = {}
    for key, value in (attrs or {}).items():
        if key not in allowed:
            raise ValueError(f"attr {key!r} is not allowed on {kind}")
        found[key] = _clean_scalar(key, value)
    return found


def _require_sha256(value: str | None, label: str) -> str | None:
    if value is not None and not _SHA256.fullmatch(value):
        raise ValueError(f"{label} must be 64 lowercase hex characters with no sha256: prefix")
    return value


def _require_git_sha(value: str | None, label: str) -> str | None:
    if value is not None and not _GIT_SHA.fullmatch(value):
        raise ValueError(f"{label} sha must be 40 lowercase hex characters")
    return value


def _require_count(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    return value


def _require_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > _MAX_TEXT:
        raise ValueError(f"attr {label} must be a short non-empty string")
    return value


def _safe_ms(stamp: object) -> int:
    if not isinstance(stamp, str):
        return 0
    try:
        return parse_utc(stamp)
    except ValueError:
        return 0


class EventWriter:
    """Writes `ins_event` rows on the given connection; the caller owns commit and rollback."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        clock: Clock | None = None,
        ulids: UlidGenerator | None = None,
    ) -> None:
        self._conn = conn
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._ulids = ulids if ulids is not None else UlidGenerator(self._clock)

    def item_installed(
        self, row: InstalledRow, *, actor: str, attrs: Mapping[str, object] | None = None
    ) -> str:
        return self._for_row("item_installed", row, actor, attrs)

    def item_removed(
        self, row: InstalledRow, *, actor: str, attrs: Mapping[str, object] | None = None
    ) -> str:
        return self._for_row("item_removed", row, actor, attrs)

    def item_drifted(
        self, row: InstalledRow, *, actor: str, attrs: Mapping[str, object] | None = None
    ) -> str:
        return self._for_row("item_drifted", row, actor, attrs)

    def native_skills_installed(
        self, row: InstalledRow, skills: Mapping[str, str], *, actor: str
    ) -> tuple[str, ...]:
        """One `item_installed` per skill a Claude native plugin ships (OD-S03-3 option A)."""
        return self._native("item_installed", row, skills, actor)

    def native_skills_removed(
        self, row: InstalledRow, skills: Mapping[str, str], *, actor: str
    ) -> tuple[str, ...]:
        """One `item_removed` per skill of a removed native plugin, so `hash_at` sees it."""
        return self._native("item_removed", row, skills, actor)

    def sync_completed(
        self,
        *,
        marketplace: str,
        from_sha: str | None,
        to_sha: str | None,
        items_updated: int,
        status: str,
        actor: str,
        arms: Sequence[Mapping[str, object]] = (),
        notes: Sequence[str] = (),
    ) -> str:
        if status not in SYNC_STATUSES:
            raise ValueError(f"sync status {status!r} is not one of {SYNC_STATUSES}")
        attrs: dict[str, object] = {
            "from_sha": _require_git_sha(from_sha, "from_sha"),
            "to_sha": _require_git_sha(to_sha, "to_sha"),
            "items_updated": _require_count(items_updated, "items_updated"),
            "status": status,
            "arms": [_clean_nested("arms", arm) for arm in arms],
            "notes": [_require_text(note, "notes") for note in notes],
        }
        return self._insert("sync_completed", actor, marketplace=marketplace, attrs=attrs)

    def mcp_call(
        self, *, server: str, tool: str, ok: bool, size_bytes: int, duration_ms: int, actor: str
    ) -> str:
        if not isinstance(ok, bool):
            raise ValueError("attr ok must be a boolean")
        attrs: dict[str, object] = {
            "server": _require_text(server, "server"),
            "tool": _require_text(tool, "tool"),
            "ok": ok,
            "bytes": _require_count(size_bytes, "size_bytes"),
            "duration_ms": _require_count(duration_ms, "duration_ms"),
        }
        return self._insert("mcp_call", actor, attrs=attrs)

    def _for_row(
        self, kind: str, row: InstalledRow, actor: str, attrs: Mapping[str, object] | None
    ) -> str:
        return self._insert(
            kind,
            actor,
            row=row,
            sha=_require_sha256(row.source_sha256, "source_sha256"),
            attrs=_item_attrs(kind, attrs),
        )

    def _native(
        self, kind: str, row: InstalledRow, skills: Mapping[str, str], actor: str
    ) -> tuple[str, ...]:
        if row.kind != "plugin" or row.mode != "native" or row.plugin is None:
            raise ValueError("native skill events need a native plugin row")
        checked = {
            name: _require_sha256(sha, "source_sha256") for name, sha in sorted(skills.items())
        }
        return tuple(
            self._insert(
                kind,
                actor,
                row=row,
                skill=name,
                sha=sha,
                attrs=_item_attrs(kind, {"via": "plugin-native"}),
            )
            for name, sha in checked.items()
        )

    def _insert(
        self,
        kind: str,
        actor: str,
        *,
        row: InstalledRow | None = None,
        marketplace: str | None = None,
        skill: str | None = None,
        sha: str | None = None,
        attrs: Mapping[str, object] | None = None,
    ) -> str:
        if actor not in ACTORS:
            raise ValueError(f"actor {actor!r} is not one of {ACTORS}")
        if row is not None and row.agent not in AGENT_IDS:
            raise ValueError(f"agent {row.agent!r} is not one of {AGENT_IDS}")
        event_id = self._ulids.new()
        self._conn.execute(
            "INSERT INTO ins_event (id, ts, kind, agent, scope_key, marketplace, plugin, skill,"
            " version, source_sha256, actor, attrs_json, delivered_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,NULL)",
            (
                event_id,
                self._next_ts(),
                kind,
                None if row is None else row.agent,
                None if row is None else scope_key(row.scope_root),
                marketplace if row is None else row.marketplace,
                None if row is None else row.plugin,
                skill if skill is not None or row is None else row.skill,
                None if row is None else row.version,
                sha,
                actor,
                canonical_json(dict(attrs or {})).decode("utf-8"),
            ),
        )
        return event_id

    def _next_ts(self) -> str:
        """The clock, but never earlier than the newest stored `ts` (read per insert)."""
        stored = self._conn.execute("SELECT MAX(ts) FROM ins_event").fetchone()[0]
        return format_utc_ms(max(self._clock.now_ms(), _safe_ms(stored)))
