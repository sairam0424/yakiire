"""The opportunistic background sync (OD-W2-35 B): when `yakiire sync` is started on the side.

This module is POLICY PLUS ARGV ONLY. It decides whether a command starts one background sync and
what that sync's request looks like; it starts nothing itself. The process is started by the
injected `SyncSpawn` (`cli_deps`), and the default adapter `proc_spawn` reaches `core.proc` by
import only: no module here names `subprocess`, `os.exec*` or `os.spawn*` (IC-30).

THE RULE. `maybe_spawn_sync` starts a sync iff ALL of these hold:

* the command is one of `SYNC_CALLERS` (`install`, `agent run`, `sync`); `plugin add`, `skill add`,
  `remove`, `list`, `info`, `show`, `validate`, `path`, `persona` and `agent list|detect` never do;
* the user did not say `--no-sync`;
* some layer of kind `company` set `sync.auto_update` to the boolean true. `EffectiveConfig.sync`
  cannot express this: it defaults to true, and a user or local layer can set it, so a clone's
  `.yakiire/` file could switch the sync on. Only the company layer (read from the marketplace
  copy) opts a machine in, and the layers are read as `LayerDoc`s, which hold only the fields a
  layer set;
* the marketplace is stale: it never synced, its recorded time is unreadable, it lies in the
  future, or `trusted_interval_minutes` have passed since it (`>=`).

TRUSTED LAYERS ONLY (security review of 22 Dec, MEDIUM). The merged `EffectiveConfig.sync` and
`.marketplace` are never read for the staleness test: a layer that lives in the clone (`local`,
`repo`, `dir`, a persona or group file, the environment) could set a huge `sync.interval_minutes`
and keep a machine from ever syncing its revocations, or name another marketplace whose record is
fresh. The rule reads the `LayerDoc`s themselves:

* interval: the last `company` layer that sets `sync.interval_minutes` (a whole number, anything
  else is skipped), else `layers.DEFAULT_SYNC_MINUTES`. The `user` layer (the user's own file under
  the yakiire home, outside every repository; the spec lets it set `sync`) may only SHORTEN it: the
  smaller value wins. The result is clamped into `MIN_SYNC_MINUTES` (the schema floor) and
  `MAX_SYNC_MINUTES` (24 h), so no layer, the company one included, holds a sync off for more than
  a day;
* marketplace: the last `company` layer that sets `marketplace.name`. The spec lets `local` name a
  marketplace too (the bootstrap), but that file lives in the clone, so it is not trusted here. No
  company name means the marketplace counts as never synced: the sync starts, and `yakiire sync`
  itself skips a marketplace that is fresh (the safe side, at the price of one cheap start).

WHICH MARKETPLACE. `state/sync-status.json` holds one record per marketplace (`{"marketplaces":
{name: {last_ok_at, interval, ...}}}`). `read_trusted_last_ok_at` reads the record of the TRUSTED
marketplace (`trusted_marketplace_name`); a missing file, record or value, a link, a corrupt or
oversize file, and a document of another schema all mean "never synced". The file is read through
`core.safeio`, and no database is opened.

FAILURE. A spawn that raises is swallowed into one scrubbed notice (the exception's type name, never
its text) and never fails the user's command; `maybe_spawn_sync` then returns False. A
`BaseException` (an exec double's sentinel, Ctrl-C) passes through.

PROPOSALS (the spec text is silent): `now` is epoch SECONDS (the caller divides `Clock.now_ms()` by
1000); the child starts in `roots.home` and logs to `<yakiire home>/state/sync.log`; its environment
is `HOME` and `YAKIIRE_HOME` from `roots`, plus the names of `child_env.PICKED_NAMES` and the
agent config variables when the injected `environ` has them, and nothing else (no token, no proxy,
no `PYTHON*`); a future record counts as stale, so a wrong clock heals itself at the next sync.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from yakiire.core import proc
from yakiire.core.clock import parse_utc
from yakiire.core.safeio import UnsafeFile, read_untrusted_text
from yakiire.install.child_env import PICKED_NAMES
from yakiire.install.cli_deps import SyncSpawn, SyncSpawnRequest
from yakiire.install.errors import scrub_text
from yakiire.install.roots import AGENT_DIR_VARIABLES
from yakiire.install.state_file import SCHEMA, StateFiles

if TYPE_CHECKING:
    from yakiire.install.layer_schema import LayerDoc
    from yakiire.install.layers import EffectiveConfig
    from yakiire.install.roots import Roots

__all__ = [
    "MAX_SYNC_MINUTES",
    "MIN_SYNC_MINUTES",
    "SYNC_CALLERS",
    "company_auto_update",
    "is_stale",
    "maybe_spawn_sync",
    "proc_spawn",
    "read_last_ok_at",
    "read_trusted_last_ok_at",
    "state_dir_of",
    "sync_argv",
    "sync_env",
    "trusted_interval_minutes",
    "trusted_marketplace_name",
]

# The commands that may start a sync on the side (OD-W2-35 B); matched exactly, never by prefix.
SYNC_CALLERS: Final = frozenset({"install", "agent run", "sync"})

# The file of `state_file.StateFiles.sync_status_path`; a test pins that the two names agree.
SYNC_STATUS_NAME: Final = "sync-status.json"
SYNC_LOG_NAME: Final = "sync.log"
MAX_STATUS_BYTES: Final = 1 << 20
SECONDS_PER_MINUTE: Final = 60
MS_PER_SECOND: Final = 1000
# No layer may hold the sync off longer than a day; the floor is the schema's own minimum.
MAX_SYNC_MINUTES: Final = 24 * 60
MIN_SYNC_MINUTES: Final = 15
# What the child may inherit besides `HOME` and `YAKIIRE_HOME`, which come from `roots`.
ENV_PASS_THROUGH: Final = (*PICKED_NAMES, *AGENT_DIR_VARIABLES)
HOME_VARIABLE: Final = "YAKIIRE_HOME"
START_FAILED_NOTICE: Final = "notice: the background sync could not be started ({kind})"

type Notice = Callable[[str], None]
type SpawnDetached = Callable[..., int]


def company_auto_update(docs: Sequence[LayerDoc]) -> bool:
    """True when some company layer set `sync.auto_update` to the boolean true (not "true" or 1)."""
    return any(doc.kind == "company" and doc.sync.get("auto_update") is True for doc in docs)


def trusted_interval_minutes(docs: Sequence[LayerDoc]) -> int:
    """The minutes after which the marketplace counts as stale, from the trusted layers only.

    The last `company` layer that sets `sync.interval_minutes` as a whole number, else the default;
    the `user` layer may shorten it and never lengthen it; the result lies in
    `MIN_SYNC_MINUTES`..`MAX_SYNC_MINUTES`. Every other layer is ignored, whatever it sets.
    """
    from yakiire.install.layers import DEFAULT_SYNC_MINUTES

    company = _last_interval(doc for doc in docs if doc.kind == "company")
    user = _last_interval(doc for doc in docs if doc.kind == "user")
    base = DEFAULT_SYNC_MINUTES if company is None else company
    wanted = base if user is None else min(base, user)
    return max(MIN_SYNC_MINUTES, min(wanted, MAX_SYNC_MINUTES))


def trusted_marketplace_name(docs: Sequence[LayerDoc]) -> str | None:
    """The marketplace named by the last `company` layer that names one; None when none does."""
    name: str | None = None
    for doc in docs:
        named = doc.marketplace.get("name") if doc.kind == "company" else None
        if isinstance(named, str):
            name = named
    return name


def _last_interval(docs: Iterable[LayerDoc]) -> int | None:
    """The last `sync.interval_minutes` among `docs` that is a whole number (never a bool)."""
    found: int | None = None
    for doc in docs:
        value = doc.sync.get("interval_minutes")
        if type(value) is int:
            found = value
    return found


def is_stale(last_ok_at: str | None, interval_minutes: int, now: float) -> bool:
    """True when the marketplace should sync: never synced, an unreadable or future time, or
    `interval_minutes` or more since `last_ok_at`. `now` is epoch seconds."""
    if last_ok_at is None:
        return True
    try:
        last_ms = parse_utc(last_ok_at)
    except (ValueError, OverflowError):
        return True
    age = now - last_ms / MS_PER_SECOND
    return age < 0 or age >= interval_minutes * SECONDS_PER_MINUTE


def state_dir_of(roots: Roots) -> Path | None:
    """`<yakiire home>/state`, or None when the roots name no yakiire home."""
    return None if roots.state_home is None else StateFiles(roots.state_home).state_dir


def read_last_ok_at(state_dir: Path, marketplace: str | None) -> str | None:
    """The `last_ok_at` of `marketplace` in `state/sync-status.json`; None means never synced.

    File only: a link (the file or its folder), an oversize or corrupt file, a document of another
    schema, a missing record and a value that is not a string all give None.
    """
    if marketplace is None or os.path.islink(state_dir):
        return None
    path = state_dir / SYNC_STATUS_NAME
    try:
        body = json.loads(read_untrusted_text(path, max_bytes=MAX_STATUS_BYTES))
    except (UnsafeFile, ValueError, RecursionError):
        return None
    if not isinstance(body, dict) or body.get("schema") != SCHEMA:
        return None
    records = body.get("marketplaces")
    record = records.get(marketplace) if isinstance(records, dict) else None
    stamp = record.get("last_ok_at") if isinstance(record, dict) else None
    return stamp if isinstance(stamp, str) else None


def read_trusted_last_ok_at(state_dir: Path, docs: Sequence[LayerDoc]) -> str | None:
    """The `last_ok_at` of the marketplace the trusted layers name; None means never synced.

    This is what a caller hands to `maybe_spawn_sync`. The name never comes from the merged
    configuration, where a clone's `local` layer could pick a marketplace whose record is fresh.
    """
    return read_last_ok_at(state_dir, trusted_marketplace_name(docs))


def sync_argv(python: str = sys.executable) -> tuple[str, ...]:
    """The command line of the background sync; `-I` comes first (`core.proc` PROC-4 refuses a
    running Python without it, a deliberate deviation from the spec text)."""
    return (python, "-I", "-m", "yakiire", "sync", "--trigger", "opportunistic", "-q")


def sync_env(roots: Roots, environ: Mapping[str, str]) -> Mapping[str, str]:
    """The environment of the child: `HOME` and `YAKIIRE_HOME` from `roots`, then the few names
    of `ENV_PASS_THROUGH` that `environ` has. Nothing else is inherited."""
    env = {"HOME": str(roots.home)}
    if roots.state_home is not None:
        env[HOME_VARIABLE] = str(roots.state_home)
    env.update({name: environ[name] for name in ENV_PASS_THROUGH if name in environ})
    return MappingProxyType(env)


def maybe_spawn_sync(
    command: str,
    *,
    docs: Sequence[LayerDoc],
    cfg: EffectiveConfig,
    roots: Roots,
    no_sync: bool,
    last_ok_at: str | None,
    now: float,
    spawn: SyncSpawn,
    environ: Mapping[str, str] | None = None,
    notice: Notice | None = None,
) -> bool:
    """Start one background sync when the rule of this module's docstring holds; True if started.

    `last_ok_at` comes from `read_trusted_last_ok_at` (the caller reads the file); `now` is epoch
    seconds. `cfg` is accepted so every caller keeps one signature and is NOT read: the interval and
    the marketplace come from the trusted layers of `docs`. A failing `spawn` is swallowed into one
    scrubbed notice through `notice` (stderr when None) and gives False.
    """
    if command not in SYNC_CALLERS or no_sync or not company_auto_update(docs):
        return False
    if not is_stale(last_ok_at, trusted_interval_minutes(docs), now):
        return False
    state_dir = state_dir_of(roots)
    if state_dir is None:
        return False
    request = SyncSpawnRequest(
        argv=sync_argv(),
        env=sync_env(roots, environ or {}),
        cwd=roots.home,
        log_path=state_dir / SYNC_LOG_NAME,
    )
    try:
        spawn(request)
    except Exception as failure:
        (notice or _say_notice)(scrub_text(START_FAILED_NOTICE.format(kind=type(failure).__name__)))
        return False
    return True


def proc_spawn(
    request: SyncSpawnRequest, *, spawn_detached: SpawnDetached = proc.spawn_detached
) -> int | None:
    """The default `SyncSpawn`: hand the request to `core.proc.spawn_detached` and return the pid.

    `core.proc` vets the argument vector (the running Python with `-I` first), the environment and
    the log file; a request without a folder or a log file is refused here, before it.
    """
    if request.cwd is None or request.log_path is None:
        raise proc.ProcRefused("the sync request names no folder or no log file")
    return spawn_detached(request.argv, cwd=request.cwd, env=request.env, log_path=request.log_path)


def _say_notice(text: str) -> None:
    from yakiire.install.cli_out import say

    say(text, err=True)
