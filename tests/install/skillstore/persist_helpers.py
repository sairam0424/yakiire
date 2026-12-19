"""Shared builders of the persistence tests (S03 step 9): rows, clocks, a database, writers."""

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from yakiire.core.clock import FixedClock, parse_utc
from yakiire.core.db import open_db
from yakiire.core.ids import UlidGenerator
from yakiire.install.events import EventWriter
from yakiire.install.seam import InstalledRow
from yakiire.install.store import InstallStore

STAMP: Final = "2026-11-10T00:00:00.000Z"
NOW_MS: Final = parse_utc(STAMP)
A64: Final = "a" * 64
B64: Final = "b" * 64
C64: Final = "c" * 64
D64: Final = "d" * 64
E64: Final = "e" * 64
F64: Final = "f" * 64
N64: Final = "9" * 64
G64: Final = "7" * 64
H64: Final = "8" * 64
SCOPE: Final = Path("/golden/scope")
SECRETS: Final = ("S3CR3T-TOKEN-VALUE", "ur-0123456789abcdef0123456789abcdef", "Bearer-xyz-canary")

_BASE: Final = InstalledRow(
    id="ID1",
    scope="user",
    scope_root=SCOPE,
    agent="codex",
    kind="skill",
    marketplace="acme",
    version="1.2.0",
    source_sha256=A64,
    installed_sha256=D64,
    mode="skills-dir",
    target_path=SCOPE / ".agents" / "skills" / "slugify",
    status="installed",
    declared_by=("manual",),
    plugin=None,
    skill="slugify",
    installed_at=STAMP,
    updated_at=STAMP,
)


def row(**changes: Any) -> InstalledRow:
    """The default bare-skill row of `codex` with `changes` applied."""
    return replace(_BASE, **changes)


BASIC_ROWS: Final = (
    row(id="ID1"),
    row(
        id="ID2",
        agent="claude-code",
        mode="symlink",
        target_path=SCOPE / ".claude" / "skills" / "slugify",
    ),
    row(
        id="ID3",
        agent="opencode",
        skill="lint-md",
        version="0.9.0",
        source_sha256=G64,
        installed_sha256=H64,
        target_path=SCOPE / ".agents" / "skills" / "lint-md",
    ),
    row(
        id="ID4",
        kind="plugin",
        plugin="acme-tools",
        skill="review",
        version="2.0.0",
        source_sha256=B64,
        installed_sha256=C64,
        target_path=SCOPE / ".agents" / "skills" / "review",
    ),
    row(
        id="ID5",
        agent="claude-code",
        kind="plugin",
        plugin="core-pr",
        skill=None,
        version="1.4.0",
        source_sha256=E64,
        installed_sha256=F64,
        mode="native",
        target_path=SCOPE / ".claude" / "plugins" / "cache" / "acme" / "core-pr" / "1.4.0",
    ),
    row(id="ID6", skill="gone-skill", status="removed", target_path=SCOPE / ".agents/skills/gone"),
)
NATIVE_SKILLS: Final[Mapping[str, str]] = {"pr-review": N64}


def native_skills(item: InstalledRow) -> Mapping[str, str]:
    """The provider the tests inject: the skills a native plugin row ships, with source hashes."""
    return NATIVE_SKILLS if item.plugin == "core-pr" else {}


class TickClock:
    """A clock a test moves by hand (a mutable test double, like the write audit)."""

    def __init__(self, ms: int = NOW_MS) -> None:
        self.ms = ms

    def now_ms(self) -> int:
        return self.ms


@dataclass(frozen=True, slots=True)
class Db:
    conn: sqlite3.Connection
    store: InstallStore
    events: EventWriter
    clock: TickClock


def make_db(path: Path | str = ":memory:", clock: TickClock | None = None) -> Db:
    """A database with the real schema, a store and an event writer sharing one clock."""
    tick = clock if clock is not None else TickClock()
    conn = open_db(path)
    ulids = UlidGenerator(tick)
    return Db(conn, InstallStore(conn, tick, ulids), EventWriter(conn, tick, ulids), tick)


def fixed_ulids() -> UlidGenerator:
    return UlidGenerator(FixedClock(NOW_MS), randbits=lambda bits: 1)


def event_rows(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    cursor = conn.execute("SELECT * FROM ins_event ORDER BY ts, id")
    return [dict(zip([c[0] for c in cursor.description], r, strict=True)) for r in cursor]
