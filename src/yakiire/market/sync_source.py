"""Find the releases a sync applies, verify each release commit, and fetch them (OD-W2-30, D11).

The release branch is a chain of release commits. Release 1 has one parent, the source commit it
was built from; every later release has the previous release as its first parent and its own source
commit as its last one. Below release 1 the first-parent chain continues into the history of
`main`, so one `rev-list` over the branch would list every commit of `main` (the verb has no
argument row in `core.proc` either). The walk is therefore manual:

- `release_chain(run, tip, since)` starts at the tip and reads each commit with `cat-file -p`. It
  stops, exclusive, at `since` (the release commit of the newest stored release), and stops at the
  first commit whose message is not a release message (that commit is `main` history). Every
  release found follows its FIRST parent. More than `limit` releases raise `SyncWindowError` before
  the walk reads further; commits of `main` are not releases and are never counted. The result is
  oldest first.
- The walk fails closed. A tip that is not a release commit, a `since` that is not reached (the
  branch was reset or rewritten), and, on a first sync, an oldest release that is not exactly the
  child of its own source commit (a foreign commit sits in the middle of the branch) are
  `SyncError`s. Nothing is silently truncated.
- `read_release_commit` verifies one release (PROPOSAL b): the message, the canonical bytes of
  `index.json`, and the parents agree. The message names the source commit and the digest of the
  index; the LAST parent must be that source commit and `index.source_commit`; the digest of the
  re-serialised index must be the digest of the message. Areas are read from
  `plugins/domain/<area>/AREA.yaml` of the release commit (PROPOSAL a: `index.json` carries no
  title or reviewers).
- `sync_releases` applies the chain oldest first, each release in its OWN `sync_projection`
  transaction with its release commit stored, so an error at release k keeps releases 1..k-1. A
  second run finds `since` at the tip and does nothing. `sync_from_remote` fetches the release
  branch once into a temporary bare repository that is removed afterwards, also on an error.

Budget: one process per commit read in the walk, and about four per release verified, so the cap of
500 bounds a sync at about 2500 git calls. Git is reached only through the `GitRunner` and `GitRun`
ports, and a failed call never decides anything by what git printed.

The module is pure: standard library and `yakiire.market` only; the connection is open and the id
source and the clock are injected (contract C2).
"""

import sqlite3
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.market.area import AreaSpec, parse_area
from yakiire.market.git_port import GitRunner, validate_ref
from yakiire.market.index import MarketIndex, index_sha256
from yakiire.market.index_read import IndexReadError, parse_release_message, read_release_index
from yakiire.market.remote_port import RELEASE_REF, SYNC_FETCH_REFSPEC, GitRun, RemoteGit
from yakiire.market.sync import SyncError, SyncResult, sync_projection
from yakiire.market.sync_rows import newest_release_id

__all__ = [
    "MAX_RELEASES_PER_SYNC",
    "ReleaseCommit",
    "SyncWindowError",
    "last_synced_commit",
    "read_release_commit",
    "release_chain",
    "sync_from_remote",
    "sync_releases",
]

MAX_RELEASES_PER_SYNC: Final = 500
MAX_AREA_FILE_BYTES: Final = 65_536
TEMP_PREFIX: Final = "yakiire-sync-"

_PARENT_PREFIX: Final = "parent "
_MISMATCH: Final = "release commit does not match its index"
_NOT_RELEASE: Final = "the commit is not a release commit"
_TIP_NOT_RELEASE: Final = "the tip of the release branch is not a release commit"
_SINCE_MISSING: Final = "release history does not contain the last synced release"
_NOT_CONTIGUOUS: Final = "release history is not contiguous"
_RELEASE_COMMIT: Final = "SELECT release_commit FROM mk_releases WHERE release_id = ?"


class SyncWindowError(SyncError):
    """More releases are waiting than one sync reads."""


@dataclass(frozen=True, slots=True)
class ReleaseCommit:
    """A verified release commit: its id, its index, the bare digest of the index and its areas."""

    commit: str
    index: MarketIndex
    index_sha256: str
    areas: tuple[AreaSpec, ...]


@dataclass(frozen=True, slots=True)
class _CommitText:
    parents: tuple[str, ...]
    message: str


@dataclass(frozen=True, slots=True)
class _Walked:
    commit: str
    parents: tuple[str, ...]
    source: str


# --- reading one commit -----------------------------------------------------------------------


def _read_commit(run: GitRun, commit: str) -> _CommitText:
    """The parents (in order) and the message of a commit, from `cat-file -p -- <commit>`."""
    raw = run.run(["cat-file", "-p", "--", validate_ref(commit)])
    header, _, message = raw.decode("utf-8", errors="replace").partition("\n\n")
    parents = tuple(
        line.removeprefix(_PARENT_PREFIX)
        for line in header.splitlines()
        if line.startswith(_PARENT_PREFIX)
    )
    return _CommitText(parents=parents, message=message)


def _message_parts(message: str) -> tuple[str, str] | None:
    """`(source_commit, index_sha256)` of a release message, or None when it is another message."""
    try:
        return parse_release_message(message)
    except IndexReadError:
        return None


# --- the walk ---------------------------------------------------------------------------------


def _require_contiguous(oldest: _Walked, stop: str | None) -> None:
    """On a first sync the oldest release is the only child of its own source commit."""
    if stop is None or oldest.parents != (stop,) or oldest.source != stop:
        raise SyncError(_NOT_CONTIGUOUS)


def release_chain(
    run: GitRun, tip: str, since: str | None, *, limit: int = MAX_RELEASES_PER_SYNC
) -> tuple[str, ...]:
    """The release commits between `since` (exclusive) and `tip`, oldest first.

    Raises `SyncWindowError` when more than `limit` releases are found and `SyncError` when the tip
    is not a release commit, when `since` is given and the first-parent chain of releases does not
    lead to it, or, with no `since`, when the oldest release is not the child of its source commit.
    """
    walked: list[_Walked] = []
    current: str | None = tip
    stop: str | None = None
    while current is not None and current != since:
        text = _read_commit(run, current)
        parts = _message_parts(text.message)
        if parts is None:
            stop = current
            break
        if len(walked) >= limit:
            raise SyncWindowError(f"more than {limit} releases are waiting to be synced")
        walked.append(_Walked(commit=current, parents=text.parents, source=parts[0]))
        current = text.parents[0] if text.parents else None
    if since is None or current != since:
        if stop == tip:
            raise SyncError(_TIP_NOT_RELEASE)
        if since is not None:
            raise SyncError(_SINCE_MISSING)
        _require_contiguous(walked[-1], stop)
    return tuple(item.commit for item in reversed(walked))


# --- one release ------------------------------------------------------------------------------


def _read_area(git: GitRunner, commit: str, name: str) -> AreaSpec:
    raw = git.show(commit, f"plugins/domain/{name}/AREA.yaml", max_bytes=MAX_AREA_FILE_BYTES)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SyncError("an AREA.yaml is not valid UTF-8") from None
    return parse_area(text, directory_name=name)


def read_release_commit(git: GitRunner, run: GitRun, commit: str) -> ReleaseCommit:
    """Verify one release commit and return what the sync needs from it.

    The message must be a release message, `index.json` must be canonical, the last parent must be
    the source commit of the message and of the index, and the digest of the index must be the one
    in the message (`SyncError`; a non-canonical index is an `IndexReadError`).
    """
    text = _read_commit(run, commit)
    parts = _message_parts(text.message)
    if parts is None:
        raise SyncError(_NOT_RELEASE)
    source, digest = parts
    index = read_release_index(git, commit)
    computed = index_sha256(index)
    agrees = (
        bool(text.parents)
        and text.parents[-1] == source
        and index.source_commit == source
        and computed == digest
    )
    if not agrees:
        raise SyncError(_MISMATCH)
    names = sorted({plugin.area for plugin in index.plugins if plugin.area is not None})
    areas = tuple(_read_area(git, commit, name) for name in names)
    return ReleaseCommit(commit=commit, index=index, index_sha256=computed, areas=areas)


# --- the sync ---------------------------------------------------------------------------------


def last_synced_commit(conn: sqlite3.Connection, marketplace: str) -> str | None:
    """The release commit of the newest stored release of `marketplace`; None when there is none."""
    release_id = newest_release_id(conn, marketplace)
    if release_id is None:
        return None
    row = conn.execute(_RELEASE_COMMIT, (release_id,)).fetchone()
    return None if row is None or row[0] is None else str(row[0])


def sync_releases(
    conn: sqlite3.Connection,
    git: GitRunner,
    run: GitRun,
    *,
    ref: str = RELEASE_REF,
    now: str,
    new_id: Callable[[], str],
) -> tuple[SyncResult, ...]:
    """Apply every release of `ref` that is not stored yet, oldest first, one transaction each.

    The marketplace name comes from the verified tip. A release of another marketplace in the
    chain is a `SyncError`. Each release is verified just before it is applied, so a bad release
    stops the sync with the releases before it kept. A repeated run applies nothing: `()`.
    """
    tip = git.rev_parse(ref)
    tip_release = read_release_commit(git, run, tip)
    marketplace = tip_release.index.marketplace
    chain = release_chain(run, tip, last_synced_commit(conn, marketplace))
    results: list[SyncResult] = []
    for commit in chain:
        release = tip_release if commit == tip else read_release_commit(git, run, commit)
        if release.index.marketplace != marketplace:
            raise SyncError("a release of another marketplace is in the history")
        results.append(
            sync_projection(
                conn,
                release.index,
                now=now,
                new_id=new_id,
                release_commit=commit,
                areas=release.areas,
            )
        )
    return tuple(results)


def sync_from_remote(
    conn: sqlite3.Connection,
    url: str,
    *,
    make_repo: Callable[[Path], tuple[GitRunner, GitRun]],
    remote_factory: Callable[[GitRun], RemoteGit],
    ref: str = RELEASE_REF,
    now: str,
    new_id: Callable[[], str],
) -> tuple[SyncResult, ...]:
    """Fetch the release branch once into a temporary bare repository and sync from it.

    `make_repo(path)` binds a `GitRunner` and a `GitRun` to the (empty) folder `path`; the folder
    is turned into a bare repository, `remote_factory(run)` gives the remote bound to that
    repository, and the folder is removed when the call ends, whatever the outcome.
    """
    refspec = SYNC_FETCH_REFSPEC if ref == RELEASE_REF else f"{ref}:{ref}"
    with tempfile.TemporaryDirectory(prefix=TEMP_PREFIX) as folder:
        git, run = make_repo(Path(folder))
        run.run(["init", "--bare", "--quiet"])
        remote_factory(run).fetch(url, refspec)
        return sync_releases(conn, git, run, ref=ref, now=now, new_id=new_id)
