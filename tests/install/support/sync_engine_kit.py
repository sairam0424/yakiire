"""Builders of the engine tests: the real store, event writer and recorder over the temp world.

The remote is a `FakeRemote` over hand tars (no process, no network). ONE `TickClock` is shared by
the store, the event writer and the engine, so the stored ISO stamps and the engine's `now` agree;
a test moves it by hand with `tick`. `build_rig` is the arena of one test, `sync` runs one sync.
"""

import json
import os
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, cast

from tests.install.skillstore.persist_helpers import Db, TickClock, event_rows, make_db
from tests.install.support.env import TempWorld
from tests.install.support.sync_fakes import FakeRemote
from tests.install.support.sync_gate_double import FixedGate
from tests.install.support.sync_release_kit import make_sha, release_tar
from yakiire.install.catalog_model import Catalog
from yakiire.install.seam import AgentId, ReloadHint
from yakiire.install.state_file import StateFiles
from yakiire.install.store import InstallRecorder
from yakiire.install.sync.bridge import ApplyOutcome
from yakiire.install.sync.engine import SyncDeps, SyncOutcome, SyncRequest, run_sync
from yakiire.install.sync.feed import EXPERIMENTS_REF
from yakiire.install.sync.release import SyncLayout

NAME: Final = "acme"
URL: Final = "https://example.invalid/acme.git"
TOKEN: Final = "s3cr3t-9f2a7c1d"
FEED_NUMBER: Final = 0xE1
MS_PER_MINUTE: Final = 60_000


@dataclass(frozen=True, slots=True)
class Rig:
    """The arena of one test: the database, the layout, the world and the engine dependencies."""

    db: Db
    layout: SyncLayout
    deps: SyncDeps
    world: TempWorld

    def with_deps(self, **changes: Any) -> "Rig":
        return Rig(self.db, self.layout, replace(self.deps, **changes), self.world)


@dataclass(slots=True)
class RecordingUpdater:
    """An `UpdateBridge` double that records each call and answers (or raises) as built."""

    answer: ApplyOutcome | Exception
    calls: list[tuple[str, Path, tuple[str, ...]]] = field(default_factory=list)

    def apply_updates(
        self, name: str, catalog: Catalog, release_dir: Path, decisions: Any
    ) -> ApplyOutcome:
        self.calls.append((name, release_dir, tuple(decisions)))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


class FailingRemote:
    """A transport whose `remote_sha` raises `error`; no other verb may be reached."""

    def __init__(self, error: BaseException) -> None:
        self.error = error
        self.calls: list[str] = []

    def ensure_repo(self, git_dir: Path) -> None:
        self.calls.append("ensure_repo")

    def remote_sha(self, git_dir: Path, url: str, ref: str) -> str | None:
        self.calls.append("remote_sha")
        raise self.error

    def fetch(self, git_dir: Path, url: str, ref: str) -> str:
        raise AssertionError("fetch must not be reached")

    def archive(self, git_dir: Path, sha: str, *, max_bytes: int) -> bytes:
        raise AssertionError("archive must not be reached")


def remote(*numbers: int, feed: bytes | None = None, ref: str = "release") -> FakeRemote:
    """A remote with the releases `numbers` (the `release` ref is the last one) and, when `feed`
    is given, an `experiments` ref whose archive is `feed`."""
    archives = {make_sha(number): release_tar(str(number)) for number in numbers}
    refs = {ref: make_sha(numbers[-1])} if numbers else {}
    if feed is not None:
        refs[EXPERIMENTS_REF] = make_sha(FEED_NUMBER)
        archives[make_sha(FEED_NUMBER)] = feed
    return FakeRemote(refs, archives)


def build_rig(world: TempWorld, transport: FakeRemote | None = None, **changes: Any) -> Rig:
    db = make_db(world.root / "yakiire.db", TickClock())
    layout = SyncLayout(world.yakiire_home)
    recorder = InstallRecorder(db.store, db.events, StateFiles(world.yakiire_home))
    deps = SyncDeps(
        transport=transport if transport is not None else remote(1),
        layout=layout,
        store=db.store,
        events=db.events,
        refresh_state=recorder.refresh_state,
        gate=FixedGate(),
        clock=db.clock,
    )
    return Rig(db, layout, replace(deps, **changes), world)


def sync(rig: Rig, **changes: Any) -> SyncOutcome:
    return run_sync(SyncRequest(**{"name": NAME, "url": URL, **changes}), rig.deps)


def tick(rig: Rig, minutes: int) -> None:
    rig.db.clock.ms += minutes * MS_PER_MINUTE


def runs(rig: Rig) -> list[tuple[str, str | None]]:
    cursor = rig.db.conn.execute(
        "SELECT status, error_code FROM ins_sync_run ORDER BY started_at, id"
    )
    return [(str(status), None if code is None else str(code)) for status, code in cursor]


def events(rig: Rig) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for row in event_rows(rig.db.conn):
        raw = next(value for key, value in row.items() if "attr" in key)
        attrs = json.loads(raw) if isinstance(raw, str) else dict(raw)
        found.append({"kind": row.get("kind"), "actor": row.get("actor"), "attrs": attrs})
    return found


def stored_text(rig: Rig) -> str:
    """Every byte the engine could have stored: the database dump, the db files, the state files."""
    parts = ["\n".join(rig.db.conn.iterdump())]
    for path in sorted(rig.world.root.glob("yakiire.db*")):
        parts.append(path.read_bytes().decode("latin-1"))
    state = rig.world.yakiire_home / "state"
    for path in sorted(state.glob("*")) if state.is_dir() else []:
        parts.append(path.read_bytes().decode("latin-1"))
    return "\n".join(parts)


def current_target(rig: Rig) -> str | None:
    try:
        return os.readlink(rig.layout.current(NAME))
    except OSError:
        return None


def release_folders(rig: Rig) -> list[str]:
    path = rig.layout.releases(NAME)
    return sorted(os.listdir(path)) if path.is_dir() else []


def stage_folders(rig: Rig) -> list[str]:
    stage = rig.layout.root / ".yakiire" / "tmp"
    return sorted(os.listdir(stage)) if stage.is_dir() else []


def hint() -> ReloadHint:
    return ReloadHint(cast(AgentId, "claude"), "restart", "restart claude")
