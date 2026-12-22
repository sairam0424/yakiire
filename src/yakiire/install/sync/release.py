"""The release store of one marketplace, inside its FsJail (S03 5.8, W10-U5).

Layout, per marketplace NAME below `<home>/marketplaces` (the scope root of the jail):

    NAME/repo.git                 the bare repository (git writes it, not this module)
    NAME/releases/<sha12>         one extracted release per commit
    NAME/current                  a relative link `releases/<sha12>`, flipped atomically
    NAME/experiments/<sha12>      the experiment feed tree of one commit (only the newest is kept)
    .yakiire/tmp/<r|x>-<sha12>    the stage area every extraction starts in (any depth)

Every write goes through ONE jail per scope root (`sync_jail`): the stage is extracted by
`tarsafe`, judged by `validate` while it is still a stage, and only then moved into place with
`jail.replace`. The `current` link is flipped with `jail.symlink` of a temporary link followed by
`jail.replace` onto `current`, one rename, so a reader of `current/...` sees the old tree or the
new one and never a gap. A failure at any point removes the stage and leaves `current` as it was.

The scope root is shared by every marketplace, so the install lock (`.yakiire/install.lock` of the
same jail) is shared too, and the sweep of stale stage folders below is safe only while the caller
holds it: the engine takes the lock first (an installer without the lock must not call it).

PROPOSALS where the spec is silent: `prune` counts the folder `current` points to inside the
`keep` budget (a release is never removed under `current`, and the folder count stays at `keep`);
the age of a release is the `mtime_ns` of its folder, which `install_archive` sets to the clock
when it installs OR reuses a release, so a reused release counts as new and a tie falls back to
the larger name; a `current` that is a real folder is never removed (the flip fails typed and the
folder stays); a stage-named link is neither followed nor removed.
"""

import contextlib
import errno
import os
import re
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.ids import new_ulid
from yakiire.install.catalog import validate_release
from yakiire.install.errors import InstallError, install_error
from yakiire.install.fsjail import STAGE_AREA, AuditSink, FsJail
from yakiire.install.roots import real
from yakiire.install.state_file import ensure_private_directory
from yakiire.install.sync.tarsafe import TarCaps, TarRefused, extract_tar
from yakiire.install.sync.urls import check_name, check_sha

__all__ = [
    "KEEP_EXPERIMENTS",
    "KEEP_RELEASES",
    "SYNC_STAGE_PATTERN",
    "SyncLayout",
    "current_sha12",
    "flip_current",
    "install_archive",
    "prune",
    "release_name",
    "sweep_stages",
    "sync_jail",
]

KEEP_RELEASES: Final = 3
KEEP_EXPERIMENTS: Final = 1
SHA12_LENGTH: Final = 12
MARKETPLACES_DIR: Final = "marketplaces"
STATE_DIR: Final = "state"
EXPERIMENTS_STATE_FILE: Final = "experiments.json"
REPO_DIR: Final = "repo.git"
RELEASES_DIR: Final = "releases"
EXPERIMENTS_DIR: Final = "experiments"
CURRENT_LINK: Final = "current"
CURRENT_TMP_PREFIX: Final = "current.tmp-"
STAGE_PARENT: Final = "/".join(STAGE_AREA)
STAGE_KINDS: Final = {RELEASES_DIR: "r", EXPERIMENTS_DIR: "x"}
SYNC_STAGE_PATTERN: Final[re.Pattern[str]] = re.compile(r"[rx]-[0-9a-f]{12}")
SYNC_SHA12_PATTERN: Final[re.Pattern[str]] = re.compile(r"[0-9a-f]{12}")
SYNC_CURRENT_TARGET_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?:.*/)?releases/([0-9a-f]{12})/?"
)

Validate = Callable[[Path], object]


@dataclass(frozen=True, slots=True)
class SyncLayout:
    """Where everything of the sync lane lives below ONE injected folder, the yakiire home."""

    home: Path

    @property
    def root(self) -> Path:
        return self.home / MARKETPLACES_DIR

    @property
    def state_dir(self) -> Path:
        return self.home / STATE_DIR

    @property
    def experiments_state(self) -> Path:
        return self.state_dir / EXPERIMENTS_STATE_FILE

    def market_dir(self, name: str) -> Path:
        return self.root / check_name(name)

    def repo_git(self, name: str) -> Path:
        return self.market_dir(name) / REPO_DIR

    def releases(self, name: str) -> Path:
        return self.market_dir(name) / RELEASES_DIR

    def current(self, name: str) -> Path:
        return self.market_dir(name) / CURRENT_LINK

    def experiments(self, name: str) -> Path:
        return self.market_dir(name) / EXPERIMENTS_DIR

    def ensure_root(self) -> None:
        """Make `<home>/marketplaces` a private folder of ours: FsJail never creates its root."""
        ensure_private_directory(self.root)


def sync_jail(layout: SyncLayout, name: str, *, audit: AuditSink | None = None) -> FsJail:
    """The one jail of the sync lane: the scope root is `<home>/marketplaces` and the only
    folders it writes are `NAME`, `NAME/releases` and `NAME/experiments` (plus `.yakiire`)."""
    check_name(name)
    layout.ensure_root()
    roots = (name, f"{name}/{RELEASES_DIR}", f"{name}/{EXPERIMENTS_DIR}")
    return FsJail(layout.root, roots, audit=audit)


def release_name(sha: str) -> str:
    """The folder name of a commit: its first 12 hex digits (the commit passed `check_sha`)."""
    return check_sha(sha)[:SHA12_LENGTH]


def install_archive(
    layout: SyncLayout,
    jail: FsJail,
    name: str,
    sha: str,
    data: bytes,
    caps: TarCaps,
    *,
    folder: str = RELEASES_DIR,
    validate: Validate | None = validate_release,
    clock: Callable[[], float] = time.time,
) -> Path:
    """Extract `data` (a `git archive` tar) into `NAME/<folder>/<sha12>` and return that folder.

    An existing folder of that name that is a real folder and validates is reused; anything else
    is removed and rebuilt. `validate` judges the finished stage BEFORE it is moved into place.
    Any failure removes the stage and leaves every other folder, and `current`, as it was."""
    sha12 = release_name(sha)
    kind = _stage_kind(folder)
    _require_jail(layout, jail, name)
    parent_rel = f"{name}/{folder}"
    dest_rel = f"{parent_rel}/{sha12}"
    stage_rel = f"{STAGE_PARENT}/{kind}-{sha12}"
    sweep_stages(jail)
    if _is_reusable(jail, dest_rel, validate):
        _touch(jail, dest_rel, clock)
        return jail.path(dest_rel)
    if jail.lstat(dest_rel) is not None:
        jail.rmtree(dest_rel)
    try:
        _extract_and_judge(jail, stage_rel, data, caps, validate)
        jail.mkdirs(parent_rel)
        jail.replace(stage_rel, dest_rel)
    except BaseException:
        _remove_stage(jail, stage_rel)
        raise
    _touch(jail, dest_rel, clock)
    return jail.path(dest_rel)


def flip_current(
    layout: SyncLayout,
    jail: FsJail,
    name: str,
    sha12: str,
    *,
    new_id: Callable[[], str] = new_ulid,
) -> None:
    """Point `NAME/current` at `releases/<sha12>` with one rename; on failure the old link stays."""
    _require_jail(layout, jail, name)
    if SYNC_SHA12_PATTERN.fullmatch(sha12) is None:
        raise _invalid("release", "bad_sha")
    info = jail.lstat(f"{name}/{RELEASES_DIR}/{sha12}")
    if info is None or not stat.S_ISDIR(info.st_mode):
        raise _invalid("release", "release_missing")
    link_rel = f"{name}/{CURRENT_TMP_PREFIX}{new_id()}"
    jail.symlink(link_rel, f"{RELEASES_DIR}/{sha12}")
    try:
        jail.replace(link_rel, f"{name}/{CURRENT_LINK}")
    except BaseException:
        # The flip's own error is what the caller must see; a link that cannot be removed is
        # a leftover of ours with a unique name, and it harms nothing.
        with contextlib.suppress(InstallError, OSError):
            jail.unlink(link_rel)
        raise


def prune(
    layout: SyncLayout,
    jail: FsJail,
    name: str,
    *,
    keep: int = KEEP_RELEASES,
    folder: str = RELEASES_DIR,
) -> tuple[str, ...]:
    """Remove all but the `keep` newest real folders of `NAME/<folder>` and return their names.

    The release `current` points to is never removed and counts inside `keep`. Only folders
    named like a release (12 lower-case hex digits) are touched: a file, a link or any other
    name is foreign and stays."""
    _stage_kind(folder)
    if keep < 1:
        raise ValueError("keep must be at least 1")
    _require_jail(layout, jail, name)
    found = _real_folders(jail, f"{name}/{folder}", SYNC_SHA12_PATTERN)
    protected = _current_of(jail, name) if folder == RELEASES_DIR else None
    ranked = sorted(found, key=lambda item: (item[1], item[0]), reverse=True)
    wanted = [item[0] for item in ranked if item[0] != protected]
    kept = set(wanted[: keep - (1 if protected in dict(found) else 0)])
    removed = tuple(item[0] for item in ranked if item[0] != protected and item[0] not in kept)
    for sha12 in removed:
        jail.rmtree(f"{name}/{folder}/{sha12}")
    return removed


def current_sha12(layout: SyncLayout, name: str) -> str | None:
    """The release `NAME/current` points to, or None when it is missing or not such a link."""
    try:
        text = os.readlink(layout.current(name))
    except OSError:
        return None
    return _sha12_of_target(text)


def sweep_stages(jail: FsJail) -> tuple[str, ...]:
    """Remove stage folders left by an earlier run (the caller holds the lock). A link that is
    named like a stage is not a folder: it is neither followed nor removed."""
    removed = []
    for stage, _ in _real_folders(jail, STAGE_PARENT, SYNC_STAGE_PATTERN):
        jail.rmtree(f"{STAGE_PARENT}/{stage}")
        removed.append(stage)
    return tuple(removed)


# --- helpers ----------------------------------------------------------------------------------


def _stage_kind(folder: str) -> str:
    kind = STAGE_KINDS.get(folder)
    if kind is None:
        raise ValueError(f"folder must be one of {sorted(STAGE_KINDS)}")
    return kind


def _require_jail(layout: SyncLayout, jail: FsJail, name: str) -> None:
    """The jail must be the sync jail of this layout and this marketplace (a caller bug if not)."""
    check_name(name)
    expected = (name, f"{name}/{RELEASES_DIR}", f"{name}/{EXPERIMENTS_DIR}")
    if jail.scope_root != real(layout.root) or any(
        root not in jail.skills_roots for root in expected
    ):
        raise ValueError("the jail is not the sync jail of this layout and marketplace")


def _invalid(what: str, reason: str) -> InstallError:
    return install_error(
        "E_MARKETPLACE_INVALID", f"marketplace {what} refused ({reason})", {"reason": reason}
    )


def _is_reusable(jail: FsJail, dest_rel: str, validate: Validate | None) -> bool:
    info = jail.lstat(dest_rel)
    if info is None or not stat.S_ISDIR(info.st_mode):
        return False
    if validate is None:
        return True
    try:
        validate(jail.path(dest_rel))
    except InstallError:
        return False
    return True


def _extract_and_judge(
    jail: FsJail, stage_rel: str, data: bytes, caps: TarCaps, validate: Validate | None
) -> None:
    try:
        extract_tar(data, jail, stage_rel, caps)
    except TarRefused as exc:
        raise _invalid("archive", exc.reason) from exc
    if validate is not None:
        validate(jail.path(stage_rel))


def _remove_stage(jail: FsJail, stage_rel: str) -> None:
    """Remove the stage when it is a real folder; a link of that name is left alone. The error
    that made the install fail is the one the caller sees, so a failed cleanup is not raised: the
    next sweep removes the stage."""
    with contextlib.suppress(InstallError, OSError):
        info = jail.lstat(stage_rel)
        if info is not None and stat.S_ISDIR(info.st_mode):
            jail.rmtree(stage_rel)


def _touch(jail: FsJail, rel: str, clock: Callable[[], float]) -> None:
    """Set the age of a release folder to now, so `prune` ranks a reused release as new."""
    stamp = clock()
    jail.utime(rel, (stamp, stamp))


def _real_folders(jail: FsJail, rel: str, pattern: re.Pattern[str]) -> list[tuple[str, int]]:
    """(name, mtime_ns) of each real folder in `rel` whose name fullmatches `pattern`. The
    listing goes through the jail's own descriptor walk and nothing is followed."""
    found: list[tuple[str, int]] = []
    try:
        with jail.directory(rel) as fd, os.scandir(fd) as entries:
            for entry in entries:
                if pattern.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False):
                    found.append((entry.name, entry.stat(follow_symlinks=False).st_mtime_ns))
    except FileNotFoundError:
        return []
    return found


def _current_of(jail: FsJail, name: str) -> str | None:
    try:
        text = jail.readlink(f"{name}/{CURRENT_LINK}")
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.EINVAL:
            return None
        raise
    return _sha12_of_target(text)


def _sha12_of_target(text: str) -> str | None:
    matched = SYNC_CURRENT_TARGET_PATTERN.fullmatch(text)
    return matched.group(1) if matched else None
