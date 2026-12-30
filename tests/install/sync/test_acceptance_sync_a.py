"""Acceptance legs AT-S03-17 and AT-S03-18 of the sync lane (W10-U11a, plan step 19).

AT-S03-17: a sync of a local marketplace, then a second commit: a new `current_sha`, `current`
flips atomically (a reader thread never sees a gap), three releases are kept after four syncs and
`current` is never pruned. AT-S03-18: an unreachable URL gives a `failed` row and the previous
`current` stays; a held lock gives `skipped_locked`; `ftp://`, `http://`, userinfo and a `file://`
URL without the switch give `E_URL_SCHEME` and no byte of the userinfo is stored; `--background`
returns in under one second and leaves no child, lock or stage folder behind.

The fast legs run the real engine, store and CLI over hand tars (a FakeRemote). The slow legs run
the real git: the archive of a built commit comes from the REAL `ProcGit.archive` on a local bare
repository (RepoBackedRemote), a refused loopback connection goes through the real `ls-remote`
vetting, and `--background` starts a real detached child. Blocker B1 stands: `core.proc` forces
GIT_ALLOW_PROTOCOL=https:ssh, so real git can never fetch a local repository; the fetch of a local
marketplace runs on the transport port, and the first real https run is a human step (see
test_gitrun_real.py). The `leak_sweep` fixture checks after every test that no detached child, no
held lock, no stage folder and no `current.tmp-*` link is left.

Mutants this module is written against (each turns a named test red): current is replaced in two
steps (a gap for the reader); two releases are kept instead of three; the release that current
points to is pruned; the lock is skipped; http or ftp is accepted; the URL is stored with its
userinfo; a failed fetch moves current; the background spawn waits for the child; the spawned
child is not recorded and survives.
"""

import errno
import json
import os
import stat
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Final, NoReturn

import pytest
import typer
from typer.testing import CliRunner, Result

from tests.install.support import fixtures, sync_sweep
from tests.install.support import sync_engine_kit as kit
from tests.install.support.adapters_cli import PLAIN_HELP_ENV
from tests.install.support.env import TempWorld
from tests.install.support.sync_release_kit import MARKER, make_sha, release_files, sha12_of
from tests.install.support.sync_repos import (
    RepoBackedRemote,
    commit_tree,
    make_git_env,
    make_marketplace_repo,
    private_home,
    write_ref,
)
from tests.install.support.sync_sweep import Sweep
from yakiire.install.cli_sync import ALLOW_LOCAL_SWITCH, BACKGROUND_LOG, SyncOptions, build_sync_app
from yakiire.install.skillstore import locks
from yakiire.install.sync.engine import SyncOutcome
from yakiire.install.sync.gitrun import GitRunError, ProcGit
from yakiire.install.sync.release import KEEP_RELEASES, sync_jail
from yakiire.install.sync.spawn import LOG_SUFFIX

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
leak_sweep = sync_sweep.leak_sweep
pytestmark = pytest.mark.usefixtures("world", "write_audit", "leak_sweep")

TERMINAL_ENV: Final[Mapping[str, str | None]] = {
    **PLAIN_HELP_ENV,
    "CI": None,
    "GITHUB_ACTIONS": None,
    "PY_COLORS": None,
    "TERMINAL_WIDTH": None,
}
JOIN_S: Final = 2.0
TRANSIENT_RETRIES: Final = 3
BACKGROUND_BUDGET_S: Final = 1.0
PID: Final = 4242
SYSTEM_PATH: Final = "/usr/bin:/bin"
RELEASE_REF: Final = "release"
LOCAL_URL: Final = "file:///srv/market/acme.git"
REFUSED_CONNECTION_URL: Final = "https://localhost:1/acme.git"
UNREACHABLE_DETAIL: Final = (
    f"fatal: unable to access 'https://user:{kit.TOKEN}@example.invalid/acme.git/': "
    "Could not resolve host: example.invalid"
)
REFUSED_URLS: Final = (
    "ftp://example.invalid/acme.git",
    "http://example.invalid/acme.git",
    "git://example.invalid/acme.git",
    f"https://user:{kit.TOKEN}@example.invalid/acme.git",
    f"http://user:{kit.TOKEN}@example.invalid/acme.git",
    LOCAL_URL,
)
REFUSED_IDS: Final = ("ftp", "http", "git", "https-userinfo", "http-userinfo", "file-no-switch")


def mount(app: typer.Typer) -> typer.Typer:
    root = typer.Typer()
    root.add_typer(app, name="sync")
    return root


def invoke(app: typer.Typer, *argv: str) -> Result:
    return CliRunner().invoke(mount(app), ["sync", *argv], env=dict(TERMINAL_ENV))


def never_built(options: SyncOptions) -> NoReturn:
    raise AssertionError("the engine parts must not be built here")


def run_cli(rig: kit.Rig, *argv: str, env: Mapping[str, str]) -> Result:
    app = build_sync_app(lambda options: rig.deps, env=env)
    return invoke(app, "--home", str(rig.layout.home), *argv)


def record(rig: kit.Rig, url: str) -> None:
    with rig.db.store.transaction():
        rig.db.store.upsert_marketplace(kit.NAME, url, RELEASE_REF)


def marker_text(rig: kit.Rig) -> str:
    """The text of the marker below `current`; a read that races the replacement of the symlink
    can fail once with EINVAL on macOS (the old link is gone while the path is being read), so
    EINVAL is retried a few times; every other error, and a repeated EINVAL, is raised (a gap is
    ENOENT)."""
    path = rig.layout.current(kit.NAME) / MARKER
    for attempt in range(TRANSIENT_RETRIES):
        try:
            return path.read_text()
        except OSError as exc:
            if exc.errno != errno.EINVAL or attempt + 1 == TRANSIENT_RETRIES:
                raise
    raise AssertionError("unreachable")


def world_holds(world: TempWorld, text: str) -> bool:
    """True when any regular file below the world root holds the bytes of `text`."""
    needle = text.encode()
    return any(
        needle in path.read_bytes()
        for path in sorted(world.root.rglob("*"))
        if path.is_file() and not path.is_symlink()
    )


def advance(git_dir: Path, shas: list[str], number: int) -> str:
    """A new commit of release `number` on top of the last one; the ref moves to it."""
    sha = commit_tree(git_dir, release_files(str(number)), parents=(shas[-1],))
    write_ref(git_dir, RELEASE_REF, sha)
    shas.append(sha)
    return sha


def local_sync(rig: kit.Rig, source: Path) -> SyncOutcome:
    return kit.sync(rig, url=source.as_uri(), allow_local=True)


# --- AT-S03-17 ----------------------------------------------------------------------------------


def test_at_s03_17_a_second_commit_gives_a_new_current_sha_and_flips_current(
    world: TempWorld,
) -> None:
    rig = kit.build_rig(world)
    first = kit.sync(rig)
    assert (first.status, first.from_sha, first.to_sha) == ("ok", None, make_sha(1))
    assert kit.current_target(rig) == f"releases/{sha12_of(1)}" and marker_text(rig) == "1"
    kit.tick(rig, 1)
    second = kit.sync(rig.with_deps(transport=kit.remote(2)))
    assert (second.status, second.from_sha, second.to_sha) == ("ok", make_sha(1), make_sha(2))
    assert rig.db.store.marketplaces()[0].current_sha == make_sha(2)
    assert kit.current_target(rig) == f"releases/{sha12_of(2)}" and marker_text(rig) == "2"
    shas = [(event["attrs"]["from_sha"], event["attrs"]["to_sha"]) for event in kit.events(rig)]
    assert shas == [(None, make_sha(1)), (make_sha(1), make_sha(2))]
    assert kit.runs(rig) == [("ok", None), ("ok", None)]


def test_at_s03_17_a_reader_never_sees_a_gap_while_the_syncs_flip_current(world: TempWorld) -> None:
    rig = kit.build_rig(world)
    assert kit.sync(rig).status == "ok"
    stop = threading.Event()
    started = threading.Event()
    failures: list[BaseException] = []
    seen: set[str] = set()

    def read_loop() -> None:
        while not stop.is_set():
            try:
                seen.add(marker_text(rig))
            except BaseException as exc:
                failures.append(exc)
                return
            started.set()

    reader = threading.Thread(target=read_loop, daemon=True)
    reader.start()
    assert started.wait(JOIN_S)
    for number in (2, 3, 4):
        kit.tick(rig, 1)
        assert kit.sync(rig.with_deps(transport=kit.remote(number))).status == "ok"
    stop.set()
    reader.join(JOIN_S)
    assert not reader.is_alive()
    assert failures == []
    assert seen <= {"1", "2", "3", "4"}
    assert marker_text(rig) == "4"


def test_at_s03_17_three_releases_are_kept_after_four_syncs_and_current_is_never_pruned(
    world: TempWorld,
) -> None:
    rig = kit.build_rig(world)
    for number in (1, 2, 3, 4):
        outcome = kit.sync(rig.with_deps(transport=kit.remote(number)))
        assert (outcome.status, outcome.to_sha) == ("ok", make_sha(number))
        kit.tick(rig, 1)
        assert marker_text(rig) == str(number)
        assert len(kit.release_folders(rig)) <= KEEP_RELEASES
    assert kit.release_folders(rig) == sorted(sha12_of(number) for number in (2, 3, 4))
    assert kit.current_target(rig) == f"releases/{sha12_of(4)}"
    assert kit.stage_folders(rig) == []
    back = kit.sync(rig.with_deps(transport=kit.remote(2)))
    assert (back.status, back.from_sha, back.to_sha) == ("ok", make_sha(4), make_sha(2))
    assert kit.current_target(rig) == f"releases/{sha12_of(2)}" and marker_text(rig) == "2"
    assert sha12_of(2) in kit.release_folders(rig)
    assert len(kit.release_folders(rig)) == KEEP_RELEASES


def test_at_s03_17_the_local_switch_lets_the_cli_sync_a_file_url(world: TempWorld) -> None:
    rig = kit.build_rig(world)
    record(rig, LOCAL_URL)
    on = run_cli(rig, env={ALLOW_LOCAL_SWITCH: "1"})
    assert on.exit_code == 0, on.output
    assert f"{kit.NAME}: ok" in on.stdout
    assert rig.db.store.marketplaces()[0].url == LOCAL_URL
    assert kit.current_target(rig) == f"releases/{sha12_of(1)}"


@pytest.mark.slow
@pytest.mark.git
def test_at_s03_17_real_git_archives_of_four_commits_flip_current_and_keep_three(
    world: TempWorld,
) -> None:
    git_dir, first = make_marketplace_repo(world.root / "source", release_files("1"))
    shas = [first]
    remote = RepoBackedRemote(git_dir)
    rig = kit.build_rig(world).with_deps(transport=remote)
    for number in (1, 2, 3, 4):
        if number > 1:
            advance(git_dir, shas, number)
        kit.tick(rig, 1)
        outcome = local_sync(rig, git_dir)
        assert (outcome.status, outcome.to_sha) == ("ok", shas[-1]), outcome
        assert marker_text(rig) == str(number)
    assert len(set(shas)) == 4
    assert kit.release_folders(rig) == sorted(sha[:12] for sha in shas[1:])
    assert kit.current_target(rig) == f"releases/{shas[-1][:12]}"
    assert (rig.layout.current(kit.NAME) / "plugins/p/skills/s/SKILL.md").is_file()
    assert [call for call in remote.calls if call[0] == "archive"] == [
        ("archive", sha) for sha in shas
    ]
    assert kit.stage_folders(rig) == []


# --- AT-S03-18 ----------------------------------------------------------------------------------


def test_at_s03_18_an_unreachable_remote_gives_a_failed_row_and_keeps_current(
    world: TempWorld,
) -> None:
    rig = kit.build_rig(world)
    assert kit.sync(rig).status == "ok"
    kit.tick(rig, 1)
    unreachable = GitRunError("unreachable", "ls-remote", 128, UNREACHABLE_DETAIL)
    failed = kit.sync(rig.with_deps(transport=kit.FailingRemote(unreachable)))
    assert (failed.status, failed.error_code) == ("failed", None)
    assert failed.notes == ("git:unreachable",)
    assert kit.runs(rig) == [("ok", None), ("failed", None)]
    assert rig.db.store.marketplaces()[0].current_sha == make_sha(1)
    assert kit.current_target(rig) == f"releases/{sha12_of(1)}" and marker_text(rig) == "1"
    assert kit.release_folders(rig) == [sha12_of(1)] and kit.stage_folders(rig) == []
    assert kit.TOKEN not in str(failed) and not world_holds(world, kit.TOKEN)
    kit.tick(rig, 1)
    assert kit.sync(rig.with_deps(transport=kit.remote(2))).to_sha == make_sha(2)


def test_at_s03_18_a_held_lock_gives_skipped_locked_and_touches_nothing(world: TempWorld) -> None:
    transport = kit.remote(1)
    rig = kit.build_rig(world, transport)
    held = locks.try_lock(sync_jail(rig.layout, kit.NAME))
    assert held is not None
    try:
        outcome = kit.sync(rig)
    finally:
        held.release()
    assert outcome.status == "skipped_locked" and outcome.error_code is None
    assert transport.calls == [] and kit.current_target(rig) is None
    assert kit.runs(rig) == [("skipped_locked", None)]
    assert kit.sync(rig).status == "ok"


@pytest.mark.parametrize("url", REFUSED_URLS, ids=REFUSED_IDS)
def test_at_s03_18_a_refused_url_gives_e_url_scheme_and_stores_no_userinfo(
    world: TempWorld, url: str
) -> None:
    transport = kit.remote(1)
    rig = kit.build_rig(world, transport)
    outcome = kit.sync(rig, url=url)
    assert (outcome.status, outcome.error_code) == ("failed", "E_URL_SCHEME")
    assert transport.calls == [] and kit.current_target(rig) is None
    assert kit.runs(rig) == [("failed", "E_URL_SCHEME")]
    assert kit.TOKEN not in str(outcome) and kit.TOKEN not in kit.stored_text(rig)
    assert not world_holds(world, kit.TOKEN)


def test_at_s03_18_the_cli_exits_two_for_ftp_and_for_a_file_url_without_the_switch(
    world: TempWorld,
) -> None:
    rig = kit.build_rig(world)
    for url in ("ftp://example.invalid/acme.git", LOCAL_URL):
        record(rig, url)
        refused = run_cli(rig, env={"PATH": SYSTEM_PATH})
        assert refused.exit_code == 2 and "E_URL_SCHEME" in refused.stderr, refused.output
    assert kit.current_target(rig) is None


class RecordingSpawner:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], *, cwd: Path, env: dict[str, str], log_path: Path) -> int:
        self.calls.append(argv)
        return PID


def test_at_s03_18_background_prints_the_pid_at_once_without_building_the_engine(
    world: TempWorld,
) -> None:
    world.yakiire_home.chmod(0o700)
    spawner = RecordingSpawner()
    app = build_sync_app(never_built, spawner, env={"PATH": SYSTEM_PATH})
    began = time.monotonic()
    result = invoke(app, "--home", str(world.yakiire_home), "--background", "--json")
    assert time.monotonic() - began < BACKGROUND_BUDGET_S
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {"pid": PID}
    (argv,) = spawner.calls
    assert argv[1:] == ["-I", "-m", "yakiire", "sync", "--trigger", "manual", "-q"]


@pytest.mark.slow
def test_at_s03_18_a_real_background_child_returns_in_under_a_second_and_leaks_nothing(
    world: TempWorld, leak_sweep: Sweep
) -> None:
    world.yakiire_home.chmod(0o700)
    env = {
        "PATH": SYSTEM_PATH,
        "HOME": str(world.home),
        "YAKIIRE_HOME": str(world.yakiire_home),
    }
    app = build_sync_app(never_built, env=env)
    began = time.monotonic()
    result = invoke(app, "--home", str(world.yakiire_home), "--background", "--json")
    elapsed = time.monotonic() - began
    assert result.exit_code == 0, result.output
    pid = leak_sweep.track(int(json.loads(result.stdout)["pid"]))
    assert pid > 0 and elapsed < BACKGROUND_BUDGET_S
    folder = world.yakiire_home / "marketplaces" / ".yakiire"
    assert stat.S_IMODE(folder.lstat().st_mode) == 0o700
    log = folder / f"{BACKGROUND_LOG}{LOG_SUFFIX}"
    assert stat.S_ISREG(log.lstat().st_mode) and stat.S_IMODE(log.lstat().st_mode) == 0o600


@pytest.mark.slow
@pytest.mark.git
def test_at_s03_18_a_real_refused_connection_gives_a_failed_row_and_keeps_current(
    world: TempWorld,
) -> None:
    git_dir, first = make_marketplace_repo(world.root / "source", release_files("1"))
    rig = kit.build_rig(world).with_deps(transport=RepoBackedRemote(git_dir))
    assert local_sync(rig, git_dir).status == "ok"
    kit.tick(rig, 1)
    real = ProcGit(make_git_env(private_home(git_dir)))
    failed = kit.sync(rig.with_deps(transport=real), url=REFUSED_CONNECTION_URL)
    assert (failed.status, failed.error_code) == ("failed", None), failed
    assert len(failed.notes) == 1 and failed.notes[0].startswith("git:")
    assert kit.runs(rig) == [("ok", None), ("failed", None)]
    assert kit.current_target(rig) == f"releases/{first[:12]}" and marker_text(rig) == "1"
    assert os.path.isdir(rig.layout.repo_git(kit.NAME))
    assert kit.stage_folders(rig) == []
