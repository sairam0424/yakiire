"""The sync engine of one marketplace (S03 5.8, W10-U8): one `run_sync`, every step a decision.

Order, as the spec has it: (1) the interval is at least 15 minutes; (2) the URL grammar is judged on
EVERY run, before any git call, row or lock; (3) the marketplace row is written (a rejected URL
never reaches it: an existing row stays, a first row gets a placeholder); (4) the lock of the sync
jail is taken, a held one is a `skipped_locked` row; (5) freshness; (6) repo (what a killed fetch
left in it is removed, so it cannot block this run's fetches), remote sha, and when it differs
fetch, archive, install (validated, and bound to the registered name, while it is still a stage),
flip `current`, prune;
(7) the experiment feed (a fault is a note, the status stays `ok`); (8) the updater, only when
allowed; (9) rows, then the event, then the state files, in that order; (10) the lock is released
in a `finally`, on every path.

Nothing here reads the environment or starts a process: the allow-local switch arrives as a bool
and git runs behind the `GitTransport` port. What is stored (rows, event notes) holds fixed slugs
and E_ codes only; free text exists in the in-memory `SyncOutcome.error_detail`, scrubbed.

PROPOSALS where the spec is silent (listed in the PR notes):
- the 30-minute failure backoff (an opportunistic run after a failed run) returns BEFORE step 9: no
  row, no event, no state refresh, so the failed row stays the latest one; after the window the
  run proceeds even when `last_ok_at` is still inside the interval (a retry beats a hidden fault);
- `partial` is true when the updater reported errors or failed candidates (exit status 4);
- a prune failure after the flip is the note `prune_failed`, not a failed sync (`current` moved);
- a killed fetch's leftovers that cannot be removed are the note `fetch_leftovers_not_cleared`, not
  a failed sync (a run that fails later reports that failure only);
- the skills the feed may touch are those of this marketplace's rows (`feed_scope`): skills-dir
  and symlink rows are wanted, a skill reached only through a native row gets the native note;
- the catalog the feed gates against is `deps.cap_catalog(load_catalog(current))`; `cap_by_tier`
  is the plain tier cap, the layer-driven cap of a scope is the CLI factory's job (U10).
"""

import os
import re
import stat
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final, Literal, Protocol

from yakiire.core.clock import Clock, parse_utc
from yakiire.core.folderhash import folder_hash
from yakiire.core.ids import new_ulid
from yakiire.install import gate as gate_mod
from yakiire.install.catalog import load_catalog, validate_release
from yakiire.install.catalog_model import Catalog, SkillHasher
from yakiire.install.errors import InstallError
from yakiire.install.events import EventWriter
from yakiire.install.fsjail import FsJail
from yakiire.install.seam import ReloadHint
from yakiire.install.skillstore import locks
from yakiire.install.store import InstallStore, MarketplaceRecord
from yakiire.install.sync.bridge import UpdateBridge, require_marketplace
from yakiire.install.sync.feed import ArmReport, FeedOutcome, read_user_ref, run_feed
from yakiire.install.sync.gitrun import GitRunError, GitTransport
from yakiire.install.sync.release import (
    SyncLayout,
    current_sha12,
    flip_current,
    install_archive,
    prune,
    release_name,
    sync_jail,
)
from yakiire.install.sync.tarsafe import TarCaps, TarRefused, archive_output_limit
from yakiire.install.sync.urls import (
    MarketplaceUrl,
    check_marketplace_url,
    check_name,
    check_ref,
    check_sha,
    scrub_detail,
)
from yakiire.install.tiers import cap_catalog

__all__ = [
    "FAILURE_BACKOFF_MINUTES",
    "MIN_INTERVAL_MINUTES",
    "SyncDeps",
    "SyncOutcome",
    "SyncRequest",
    "SyncStatus",
    "SyncTrigger",
    "cap_by_tier",
    "feed_scope",
    "run_sync",
]

type SyncStatus = Literal["ok", "failed", "skipped_fresh", "skipped_locked"]
type SyncTrigger = Literal["manual", "opportunistic", "schedule"]

MIN_INTERVAL_MINUTES: Final = 15
FAILURE_BACKOFF_MINUTES: Final = 30
MS_PER_MINUTE: Final = 60_000
DEFAULT_ACTOR: Final = "sync"
IDENTITY_PARTS: Final = ("telemetry", "identity.json")
REJECTED_URL_PLACEHOLDER: Final = "rejected:url"
SYNC_CODE_PATTERN: Final[re.Pattern[str]] = re.compile(r"E_[A-Z0-9_]{1,40}")
UNKNOWN_CODE: Final = "E_UNKNOWN"
NATIVE_MODE: Final = "native"
SHALLOW_LOCK: Final = "shallow.lock"
PACK_FOLDER: Final = "objects/pack"
TEMP_PACK_PREFIX: Final = "tmp_pack_"
LEFTOVERS_NOTE: Final = "fetch_leftovers_not_cleared"


@dataclass(frozen=True, slots=True)
class SyncRequest:
    """One sync of one marketplace; `allow_local` is the CLI's reading of the local-url switch."""

    name: str
    url: str
    ref: str = "release"
    trigger: SyncTrigger = "manual"
    no_apply: bool = False
    force: bool = False
    interval_minutes: int = 360
    auto_update: bool = True
    allow_local: bool = False


@dataclass(frozen=True, slots=True)
class SyncOutcome:
    """What a sync did. `error_detail` is scrubbed text and lives in memory only."""

    run_id: str | None
    status: SyncStatus
    from_sha: str | None
    to_sha: str | None
    items_updated: int
    arms: tuple[ArmReport, ...]
    notes: tuple[str, ...]
    hints: tuple[ReloadHint, ...]
    error_code: str | None
    error_detail: str | None
    partial: bool = False


def _uncapped(catalog: Catalog) -> Catalog:
    return catalog


def cap_by_tier(cap: str | None) -> Callable[[Catalog], Catalog]:
    """A `cap_catalog` dependency that lowers every plugin tier to `cap` (None: no cap)."""

    def capped(catalog: Catalog) -> Catalog:
        return cap_catalog(catalog, cap)

    return capped


@dataclass(frozen=True, slots=True)
class SyncDeps:
    """Everything the engine touches, injected: no environment, no clock, no process of its own."""

    transport: GitTransport
    layout: SyncLayout
    store: InstallStore
    events: EventWriter
    refresh_state: Callable[[], bool]
    gate: gate_mod.InstallGate
    clock: Clock
    caps: TarCaps = field(default_factory=TarCaps)
    cap_catalog: Callable[[Catalog], Catalog] = _uncapped
    load_catalog: Callable[[Path], Catalog] = load_catalog
    new_id: Callable[[], str] = new_ulid
    actor: str = DEFAULT_ACTOR
    revoked: gate_mod.Revoked | None = None
    updater: UpdateBridge | None = None
    hasher: SkillHasher = folder_hash


@dataclass(frozen=True, slots=True)
class _Done:
    """The result of the work of one run, before it is written down."""

    status: SyncStatus
    from_sha: str | None
    to_sha: str | None
    items_updated: int = 0
    arms: tuple[ArmReport, ...] = ()
    notes: tuple[str, ...] = ()
    hints: tuple[ReloadHint, ...] = ()
    error_code: str | None = None
    error_detail: str | None = None
    partial: bool = False


@dataclass(frozen=True, slots=True)
class _Release:
    from_sha: str | None
    to_sha: str
    notes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Tail:
    """The feed and updater half of a run: arms, notes, hints, items and the partial flag."""

    arms: tuple[ArmReport, ...] = ()
    notes: tuple[str, ...] = ()
    hints: tuple[ReloadHint, ...] = ()
    items_updated: int = 0
    partial: bool = False


class _RowLike(Protocol):
    @property
    def marketplace(self) -> str: ...
    @property
    def mode(self) -> str: ...
    @property
    def plugin(self) -> str | None: ...
    @property
    def skill(self) -> str | None: ...


def run_sync(request: SyncRequest, deps: SyncDeps) -> SyncOutcome:
    """Sync one marketplace; see the module text for the order and the failure semantics."""
    name = check_name(request.name)
    ref = check_ref(request.ref)
    record = _record_of(deps.store, name)
    from_sha = None if record is None else record.current_sha
    try:
        url = check_marketplace_url(request.url, allow_local=request.allow_local)
    except InstallError as refusal:
        return _finish(request, deps, name, ref, None, _failed(refusal, from_sha))
    try:
        jail = sync_jail(deps.layout, name)
        lock = locks.try_lock(jail)
    except (InstallError, OSError) as error:
        return _finish(request, deps, name, ref, url.text, _failed(error, from_sha))
    if lock is None:
        return _finish(request, deps, name, ref, url.text, _Done("skipped_locked", from_sha, None))
    try:
        verdict = _freshness(request, deps, record)
        if verdict == "silent":
            return _silent(from_sha)
        if verdict == "fresh":
            return _finish(
                request, deps, name, ref, url.text, _Done("skipped_fresh", from_sha, None)
            )
        done = _work(request, deps, name, ref, url, jail, record)
        return _finish(request, deps, name, ref, url.text, done)
    finally:
        lock.release()


# --- freshness --------------------------------------------------------------------------------


def _freshness(
    request: SyncRequest, deps: SyncDeps, record: MarketplaceRecord | None
) -> Literal["run", "fresh", "silent"]:
    if request.force or request.trigger == "manual" or record is None:
        return "run"
    now = deps.clock.now_ms()
    if (
        request.trigger == "opportunistic"
        and deps.store.latest_sync_status().get(record.name) == "failed"
    ):
        recent = _within(now, record.last_attempt_at, FAILURE_BACKOFF_MINUTES)
        return "silent" if recent else "run"
    interval = max(request.interval_minutes, MIN_INTERVAL_MINUTES)
    return "fresh" if _within(now, record.last_ok_at, interval) else "run"


def _within(now_ms: int, stamp: str | None, minutes: int) -> bool:
    if stamp is None:
        return False
    try:
        return now_ms - parse_utc(stamp) < minutes * MS_PER_MINUTE
    except ValueError:
        return False


def _silent(from_sha: str | None) -> SyncOutcome:
    """The backoff case: nothing is written, so the failed row stays the latest one."""
    return SyncOutcome(
        None, "skipped_fresh", from_sha, None, 0, (), ("failure_backoff",), (), None, None
    )


# --- the work ---------------------------------------------------------------------------------


def _work(
    request: SyncRequest,
    deps: SyncDeps,
    name: str,
    ref: str,
    url: MarketplaceUrl,
    jail: FsJail,
    record: MarketplaceRecord | None,
) -> _Done:
    from_sha = None if record is None else record.current_sha
    try:
        release = _release_step(deps, name, ref, url, jail, record)
    except (GitRunError, InstallError, TarRefused, OSError) as error:
        return _failed(error, from_sha)
    try:
        tail = _feed_and_update(request, deps, name, url, release.to_sha)
    except InstallError as error:  # the release of `current` is not this marketplace
        return _failed(error, from_sha)
    return _Done(
        "ok",
        release.from_sha,
        release.to_sha,
        tail.items_updated,
        tail.arms,
        (*release.notes, *tail.notes),
        tail.hints,
        partial=tail.partial,
    )


def _release_step(
    deps: SyncDeps,
    name: str,
    ref: str,
    url: MarketplaceUrl,
    jail: FsJail,
    record: MarketplaceRecord | None,
) -> _Release:
    """Steps 6: ask the remote, and only when its commit is new fetch, install, flip and prune."""
    repo = deps.layout.repo_git(name)
    from_sha = None if record is None else record.current_sha
    jail.mkdirs(name)
    # before `git init`, and before the unchanged-release return below, which still fetches the feed
    notes = _clear_dead_fetch(deps.layout, name)
    deps.transport.ensure_repo(repo)
    remote = deps.transport.remote_sha(repo, url.text, ref)
    if remote is None:
        raise GitRunError("ref_missing", "ls-remote", -1, "")
    remote = check_sha(remote)
    if from_sha == remote and current_sha12(deps.layout, name) == release_name(remote):
        return _Release(from_sha, remote, notes)
    sha = check_sha(deps.transport.fetch(repo, url.text, ref))
    data = deps.transport.archive(repo, sha, max_bytes=archive_output_limit(deps.caps))
    install_archive(deps.layout, jail, name, sha, data, deps.caps, validate=_bound_to(name))
    flip_current(deps.layout, jail, name, release_name(sha), new_id=deps.new_id)
    return _Release(from_sha, sha, (*notes, *_pruned(deps, jail, name)))


def _clear_dead_fetch(layout: SyncLayout, name: str) -> tuple[str, ...]:
    """Remove what a killed `git fetch` leaves in `repo.git`: `shallow.lock`, which makes every
    later fetch exit 128, and half-written `tmp_pack_*` files. The caller holds the sync lock, so
    the repository has one writer. Only a regular file is removed: a link or a folder of such a
    name is left alone.

    `objects/pack` is made here, before `git init`: the jail creates it 0755, while git under umask
    002 would create folders the jail refuses to use. Best effort: a repository the jail still
    refuses (writable by a group or by others, or with a linked folder) is a note, not a failure."""
    repo = layout.repo_git(name).relative_to(layout.root).as_posix()
    pack = f"{repo}/{PACK_FOLDER}"
    jail = FsJail(layout.root, (repo, pack))
    try:
        with jail.directory(pack, create=True) as folder:
            names = os.listdir(folder)
        temp_packs = (f"{pack}/{entry}" for entry in names if entry.startswith(TEMP_PACK_PREFIX))
        for leftover in (f"{repo}/{SHALLOW_LOCK}", *temp_packs):
            info = jail.lstat(leftover)
            if info is not None and stat.S_ISREG(info.st_mode):
                jail.unlink(leftover)
    except (InstallError, OSError):
        return (LEFTOVERS_NOTE,)
    return ()


def _bound_to(name: str) -> Callable[[Path], Catalog]:
    """The judge of a release stage: `validate_release`, then the identity of the marketplace.

    A repository can serve the name of ANOTHER marketplace; the stage is refused here, before
    the move and the flip, so `current` never points to a release that is not `name`."""

    def validate(release_dir: Path) -> Catalog:
        catalog = validate_release(release_dir)
        require_marketplace(name, catalog)
        return catalog

    return validate


def _pruned(deps: SyncDeps, jail: FsJail, name: str) -> tuple[str, ...]:
    """Prune after the flip: `current` has moved already, so a failure here is a note only."""
    try:
        prune(deps.layout, jail, name)
    except (InstallError, OSError):
        return ("prune_failed",)
    return ()


# --- the feed and the updater -----------------------------------------------------------------


def feed_scope(
    rows: Iterable[_RowLike], name: str, catalog: Catalog
) -> tuple[frozenset[str], frozenset[str]]:
    """(wanted, native-only) skill keys of marketplace `name`: skills-dir and symlink rows make a
    skill wanted, a skill that only a native plugin row reaches is native-only."""
    wanted: set[str] = set()
    reached: set[str] = set()
    for row in rows:
        if row.marketplace != name:
            continue
        (reached if row.mode == NATIVE_MODE else wanted).update(_keys_of(row, catalog))
    return frozenset(wanted), frozenset(reached - wanted)


def _keys_of(row: _RowLike, catalog: Catalog) -> set[str]:
    if row.skill is not None:
        return {row.skill} | ({f"{row.plugin}:{row.skill}"} if row.plugin else set())
    plugin = None if row.plugin is None else catalog.plugin(row.plugin)
    if plugin is None:
        return set()
    return {key for skill in plugin.skills for key in (skill.name, f"{plugin.name}:{skill.name}")}


def _feed_and_update(
    request: SyncRequest, deps: SyncDeps, name: str, url: MarketplaceUrl, commit: str
) -> _Tail:
    """Steps 7 and 8. A fault of the feed is a note and the status stays `ok`; a catalog that
    is not of the marketplace `name` is NOT a fault of the feed: it raises, and the run fails.
    The same-commit path installs no archive, so the identity is checked here as well."""
    release_dir = deps.layout.current(name)
    try:
        catalog = deps.cap_catalog(deps.load_catalog(release_dir))
    except (InstallError, OSError) as error:
        return _Tail(notes=(f"feed_failed:{_slug(error)}",))
    require_marketplace(name, catalog)
    try:
        wanted, native = feed_scope(deps.store.installs(include_removed=False), name, catalog)
        feed = run_feed(
            transport=deps.transport,
            layout=deps.layout,
            jail=sync_jail(deps.layout, name),
            name=name,
            url=url.text,
            capped_catalog=catalog,
            release_dir=release_dir,
            gate=deps.gate,
            revoked=deps.revoked,
            hasher=deps.hasher,
            user_ref=read_user_ref(deps.layout.home.joinpath(*IDENTITY_PARTS)),
            wanted_skills=wanted,
            native_only_skills=native,
            caps=deps.caps,
        )
    except (GitRunError, InstallError, OSError) as error:
        return _Tail(notes=(f"feed_failed:{_slug(error)}",))
    tail = _Tail(arms=feed.reports, notes=feed.notes)
    if deps.updater is None or request.no_apply or not request.auto_update:
        return tail
    return _updated(deps.updater, name, catalog, release_dir, feed, tail)


def _updated(
    updater: UpdateBridge,
    name: str,
    catalog: Catalog,
    release_dir: Path,
    feed: FeedOutcome,
    tail: _Tail,
) -> _Tail:
    try:
        applied = updater.apply_updates(name, catalog, release_dir, feed.decisions)
    except InstallError as error:
        return replace(
            tail, notes=(*tail.notes, f"update_failed:{_code(error.code)}"), partial=True
        )
    failed = tuple(f"{exp_id}:{_code(code)}" for exp_id, code in sorted(applied.failures.items()))
    errors = tuple(f"update_failed:{_code(code)}" for code in applied.errors)
    return _Tail(
        tail.arms,
        (*tail.notes, *failed, *errors),
        applied.hints,
        applied.items_updated,
        bool(failed or errors),
    )


# --- rows, event, state -----------------------------------------------------------------------


def _finish(
    request: SyncRequest,
    deps: SyncDeps,
    name: str,
    ref: str,
    url_text: str | None,
    done: _Done,
) -> SyncOutcome:
    """Step 9, always, in this order: the rows, the event, then the state files."""
    with deps.store.transaction():
        _write_marketplace(deps.store, name, ref, url_text, done)
        run = deps.store.add_sync_run(
            name,
            trigger=request.trigger,
            status=done.status,
            from_sha=done.from_sha,
            to_sha=done.to_sha,
            items_updated=done.items_updated,
            error_code=done.error_code,
        )
        deps.events.sync_completed(
            marketplace=name,
            from_sha=done.from_sha,
            to_sha=done.to_sha,
            items_updated=done.items_updated,
            status=done.status,
            actor=deps.actor,
            arms=[arm.as_mapping() for arm in done.arms],
            notes=done.notes,
        )
    notes = done.notes if _refreshed(deps) else (*done.notes, "state_refresh_failed")
    return SyncOutcome(
        run.id,
        done.status,
        done.from_sha,
        done.to_sha,
        done.items_updated,
        done.arms,
        notes,
        done.hints,
        done.error_code,
        done.error_detail,
        done.partial,
    )


def _write_marketplace(
    store: InstallStore, name: str, ref: str, url_text: str | None, done: _Done
) -> None:
    """The marketplace row. A rejected URL (None) never reaches it: an existing row stays as it
    is and a first row gets a placeholder; `current_sha` follows only a run that flipped."""
    if url_text is not None:
        sha = done.to_sha if done.status == "ok" else None
        store.upsert_marketplace(name, url_text, ref, current_sha=sha)
    elif _record_of(store, name) is None:
        store.upsert_marketplace(name, REJECTED_URL_PLACEHOLDER, ref)


def _refreshed(deps: SyncDeps) -> bool:
    try:
        return deps.refresh_state()
    except (InstallError, OSError):
        return False


def _record_of(store: InstallStore, name: str) -> MarketplaceRecord | None:
    return next((record for record in store.marketplaces() if record.name == name), None)


# --- failures ---------------------------------------------------------------------------------


def _failed(error: Exception, from_sha: str | None) -> _Done:
    """A typed failure: the previous `current` is intact, the stored note is a fixed slug and only
    the in-memory detail carries text, scrubbed of any URL login and secret."""
    code = error.code if isinstance(error, InstallError) else None
    shown = (
        f"{error}: {error.detail}"
        if isinstance(error, GitRunError) and error.detail
        else str(error)
    )
    return _Done(
        "failed",
        from_sha,
        None,
        notes=(_note_of(error),),
        error_code=code,
        error_detail=scrub_detail(shown),
    )


def _note_of(error: Exception) -> str:
    if isinstance(error, InstallError):
        return f"error:{_code(error.code)}"
    return _slug(error)


def _slug(error: Exception) -> str:
    """A fixed slug for a failure: never text of the failure itself."""
    if isinstance(error, InstallError):
        return _code(error.code)
    if isinstance(error, GitRunError):
        return f"git:{error.kind}"
    if isinstance(error, TarRefused):
        return f"tar:{error.reason}"
    return "io_error"


def _code(code: str) -> str:
    return code if SYNC_CODE_PATTERN.fullmatch(code) else UNKNOWN_CODE
