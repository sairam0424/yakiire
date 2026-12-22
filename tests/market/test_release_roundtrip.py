"""The round trip: what `publish_release` pushes is what `sync_releases` accepts (M3-U09B).

This file is the joint owner of the commit-message contract with `index_read` and `sync_source`.
Releases are published with `publish_release` into a `FakeRemote` over a real temporary repository,
the pushed commit is written as the release branch of that repository (`gitrepo.write_ref`; a
local fake cannot push for real, blocker B4) and `sync_releases` reads it back into an in-memory
database:

- A first release gives 1 release row (source commit, release commit and the bare digest of the
  plan stored), the 2 plugin versions with their tags and the area of the source commit.
- A second release, published on top of the first, adds one release, one version (`pr-tools` 1.1.0
  and its tag) and moves the last synced commit; publishing both and syncing once applies both,
  oldest first.
- The message of the commit is exactly `release <source commit> index <sha256 of the committed
  index.json>` with the BARE digest, the parents are `[source]` and `[previous release, source]`.
- Changing one character of that message (a capital, a doubled space, a tab, a trailing space, a
  missing letter, one digit of the digest or of the source commit) makes the sync side refuse the
  commit and store nothing; the unedited message re-committed is accepted, so the edit is the cause.

Mutation check, each turns the named tests red: a message format that differs by one character
in `release_message` (the edit tests), the previous release dropped from the parents (the second
release and the parents test), a digest with a `sha256:` prefix (the message test).
"""

import hashlib
import sqlite3
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, gitrepo, m3db, m3env, m3world, releaserig
from tests.market.support.releaserig import IDENTITY, MARKET, Rig
from yakiire.market.index import MarketIndex
from yakiire.market.index_read import INDEX_PATH, MAX_INDEX_BYTES
from yakiire.market.release import ReleasePlan, plan_release
from yakiire.market.release_retry import ReleaseResult, publish_release
from yakiire.market.remote_port import RELEASE_REF
from yakiire.market.sync import SyncError
from yakiire.market.sync_source import last_synced_commit, sync_releases

no_network = fixtures.no_network
clean_git_env = m3env.clean_git_env
pytestmark = [pytest.mark.usefixtures("no_network", "clean_git_env"), pytest.mark.git]

FIRST_AT: Final = "2026-12-01T12:00:00Z"
SECOND_AT: Final = "2026-12-02T12:00:00Z"
NOW: Final = m3world.FIXED_NOW
MESSAGE_PREFIX_CHARS: Final = len("release ")


def flip(char: str) -> str:
    return "1" if char == "0" else "0"


EDITS: Final[dict[str, Callable[[str], str]]] = {
    "capital-r": lambda message: "R" + message[1:],
    "double-space": lambda message: message.replace("release ", "release  ", 1),
    "tab": lambda message: message.replace(" index ", "\tindex ", 1),
    "trailing-space": lambda message: message + " ",
    "missing-letter": lambda message: message.replace("index", "indx", 1),
    "digest-digit": lambda message: message[:-1] + flip(message[-1]),
    "source-digit": lambda message: (
        message[:MESSAGE_PREFIX_CHARS]
        + flip(message[MESSAGE_PREFIX_CHARS])
        + message[MESSAGE_PREFIX_CHARS + 1 :]
    ),
}


@dataclass(frozen=True, slots=True)
class Published:
    plan: ReleasePlan
    result: ReleaseResult


def first_index(source: str) -> MarketIndex:
    return m3world.make_index(source_commit=source, generated_at=FIRST_AT)


def second_index(source: str) -> MarketIndex:
    plugins = [m3world.make_plugin("pr-tools", version="1.1.0", tier="always-on")]
    return m3world.make_index(
        plugins=[*plugins, m3world.data_analyst()], source_commit=source, generated_at=SECOND_AT
    )


def publish_first(rig: Rig) -> tuple[Published, dict[str, str]]:
    plan = plan_release(None, first_index(rig.mains[0]), rig.git, marketplace_bytes=MARKET)
    remote = rig.remote({}, plan)
    result = publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert not result.noop
    return Published(plan, result), remote.refs


def publish_second(rig: Rig, first: Published, refs: dict[str, str]) -> Published:
    plan = plan_release(
        first_index(rig.mains[0]),
        second_index(rig.mains[1]),
        rig.git,
        marketplace_bytes=MARKET,
        previous_release_commit=first.result.release_commit,
    )
    remote = rig.remote(refs, plan)
    result = publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert not result.noop
    return Published(plan, result)


def point_release_branch_at(rig: Rig, commit: str) -> None:
    gitrepo.write_ref(rig.repo, RELEASE_REF, commit)


def sync(conn: sqlite3.Connection, rig: Rig, ids: m3world.FakeIds) -> int:
    return len(sync_releases(conn, rig.git, rig.run, now=NOW, new_id=ids))


def rows(conn: sqlite3.Connection, query: str) -> list[tuple[object, ...]]:
    return [tuple(row) for row in conn.execute(query).fetchall()]


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    db = m3db.open_memory_db()
    yield db
    db.close()


# --- publish, then sync -----------------------------------------------------------------------


def test_a_first_release_is_accepted_by_the_sync(tmp_path: Path, conn: sqlite3.Connection) -> None:
    rig = releaserig.make_rig(tmp_path, 1)
    first, _ = publish_first(rig)
    point_release_branch_at(rig, first.result.release_commit)
    assert sync(conn, rig, m3world.FakeIds()) == 1
    stored = rows(
        conn,
        "SELECT marketplace, source_commit, release_commit, index_sha256, plugin_count "
        "FROM mk_releases",
    )
    assert stored == [
        (
            m3world.MARKETPLACE_NAME,
            rig.mains[0],
            first.result.release_commit,
            first.plan.index_sha256,
            2,
        )
    ]
    versions = rows(conn, "SELECT plugin, version, tag FROM mk_plugin_versions ORDER BY plugin")
    assert versions == [
        ("data-analyst", "0.3.0", "data-analyst--v0.3.0"),
        ("pr-tools", "1.0.0", "pr-tools--v1.0.0"),
    ]
    assert tuple(sorted(str(row[2]) for row in versions)) == tuple(
        sorted(first.result.created_tags)
    )
    assert [row[0] for row in rows(conn, "SELECT name FROM mk_areas")] == ["data"]
    assert last_synced_commit(conn, m3world.MARKETPLACE_NAME) == first.result.release_commit


def test_a_second_release_is_accepted_after_the_first(
    tmp_path: Path, conn: sqlite3.Connection
) -> None:
    rig = releaserig.make_rig(tmp_path, 2)
    first, refs = publish_first(rig)
    point_release_branch_at(rig, first.result.release_commit)
    ids = m3world.FakeIds()
    assert sync(conn, rig, ids) == 1
    second = publish_second(rig, first, refs)
    assert second.result.created_tags == ("pr-tools--v1.1.0",)
    point_release_branch_at(rig, second.result.release_commit)
    assert sync(conn, rig, ids) == 1
    stored = rows(conn, "SELECT source_commit, release_commit FROM mk_releases ORDER BY release_id")
    assert stored == [
        (rig.mains[0], first.result.release_commit),
        (rig.mains[1], second.result.release_commit),
    ]
    added = rows(
        conn, "SELECT plugin, version, tag FROM mk_plugin_versions WHERE version = '1.1.0'"
    )
    assert added == [("pr-tools", "1.1.0", "pr-tools--v1.1.0")]
    assert rows(conn, "SELECT COUNT(*) FROM mk_plugin_versions") == [(3,)]
    assert last_synced_commit(conn, m3world.MARKETPLACE_NAME) == second.result.release_commit
    assert sync(conn, rig, ids) == 0


def test_two_published_releases_are_applied_by_one_sync_oldest_first(
    tmp_path: Path, conn: sqlite3.Connection
) -> None:
    rig = releaserig.make_rig(tmp_path, 2)
    first, refs = publish_first(rig)
    second = publish_second(rig, first, refs)
    point_release_branch_at(rig, second.result.release_commit)
    assert sync(conn, rig, m3world.FakeIds()) == 2
    stored = rows(conn, "SELECT release_commit FROM mk_releases ORDER BY release_id")
    assert stored == [(first.result.release_commit,), (second.result.release_commit,)]


# --- the message and the parents --------------------------------------------------------------


def test_the_message_and_the_parents_agree_with_the_committed_index(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 2)
    first, refs = publish_first(rig)
    second = publish_second(rig, first, refs)
    expected_parents = {
        first.result.release_commit: [rig.mains[0]],
        second.result.release_commit: [first.result.release_commit, rig.mains[1]],
    }
    for published, source in ((first, rig.mains[0]), (second, rig.mains[1])):
        commit = published.result.release_commit
        text = rig.commit_text(commit)
        blob = rig.git.show(commit, INDEX_PATH, max_bytes=MAX_INDEX_BYTES)
        digest = hashlib.sha256(blob).hexdigest()
        assert text.partition("\n\n")[2] == f"release {source} index {digest}\n"
        assert blob == published.plan.index_bytes
        assert published.plan.index_sha256 == digest
        assert rig.parents(commit) == expected_parents[commit]


# --- one character of the message -------------------------------------------------------------


def recommit(rig: Rig, commit: str, message: str) -> str:
    """The same tree and parents under another message."""
    tree = rig.commit_text(commit).splitlines()[0].removeprefix("tree ")
    when = releaserig.BASE_TIME
    return rig.git.commit_tree(tree, rig.parents(commit), message, identity=IDENTITY, when=when)


def test_the_unedited_message_recommitted_is_accepted(
    tmp_path: Path, conn: sqlite3.Connection
) -> None:
    rig = releaserig.make_rig(tmp_path, 1)
    first, _ = publish_first(rig)
    same = recommit(rig, first.result.release_commit, first.plan.message)
    point_release_branch_at(rig, same)
    assert sync(conn, rig, m3world.FakeIds()) == 1


@pytest.mark.parametrize("edit", sorted(EDITS))
def test_one_edited_character_of_the_message_breaks_the_sync_side(
    tmp_path: Path, conn: sqlite3.Connection, edit: str
) -> None:
    rig = releaserig.make_rig(tmp_path, 1)
    first, _ = publish_first(rig)
    edited = EDITS[edit](first.plan.message)
    assert edited != first.plan.message
    point_release_branch_at(rig, recommit(rig, first.result.release_commit, edited))
    before = m3db.table_rows(conn)
    with pytest.raises(SyncError):
        sync(conn, rig, m3world.FakeIds())
    assert m3db.table_rows(conn) == before
