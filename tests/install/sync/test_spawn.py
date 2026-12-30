"""The detached background run, fast legs: the log is made private before anything starts.

No process is started here except through an injected spawner; the one real-vetting test below is
refused before `core.proc` starts anything. The real child is in test_spawn_real.py.
"""

import os
import queue
import stat
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

import pytest

from tests.install.support import fixtures
from tests.install.support.sync_leaks import assert_no_sync_leftovers, gone
from tests.install.support.sync_release_kit import Kit, build_kit
from yakiire.core import proc
from yakiire.install.fsjail import FsJail
from yakiire.install.skillstore.locks import try_lock
from yakiire.install.sync.release import SyncLayout, sync_jail
from yakiire.install.sync.spawn import (
    BACKGROUND_ENV_NAMES,
    background_env,
    background_sync_argv,
    prepare_log,
    spawn_background,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

LOG = "sync"
LOG_REL: Final = ".yakiire/sync.log"
FOLDER_REL: Final = ".yakiire"
FIFO_JOIN_S: Final = 2.0
OUTSIDE_TEXT: Final = "outside"
PICKED: Final = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/tmp/h",
    "LANG": "C",
    "LC_ALL": "C",
    "LC_CTYPE": "C",
    "TERM": "dumb",
    "TMPDIR": "/tmp/t",
    "YAKIIRE_HOME": "/tmp/y",
    "YAKIIRE_GROUP": "platform",
    "YAKIIRE_PERSONAS": "data-scientist",
    "CLAUDE_CONFIG_DIR": "/tmp/claude",
    "CODEX_HOME": "/tmp/codex",
    "GEMINI_CLI_HOME": "/tmp/gemini",
    "CURSOR_CONFIG_DIR": "/tmp/cursor",
    "XDG_CONFIG_HOME": "/tmp/xdg",
}
LEAKY: Final = {
    "GIT_DIR": "/g",
    "GIT_SSH_COMMAND": "ssh -v",
    "GITHUB_TOKEN": "tok",
    "SSH_AUTH_SOCK": "/s",
    "PYTHONPATH": "/p",
    "LD_PRELOAD": "/l",
    "EXTRA": "x",
}


@pytest.fixture
def kit(tmp_path: Path) -> Kit:
    return build_kit(tmp_path)


class RecordingSpawner:
    """Stands for `proc.spawn_detached`: notes the call and the state of the log at that time."""

    def __init__(self, pid: int = 4242) -> None:
        self.pid = pid
        self.calls: list[dict[str, Any]] = []

    def __call__(self, argv: list[str], **keywords: Any) -> int:
        log_path: Path = keywords["log_path"]
        info = log_path.lstat()
        self.calls.append({"argv": argv, "log_mode": stat.S_IMODE(info.st_mode), **keywords})
        return self.pid


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def run_spawn(kit: Kit, spawner: Any, *, log_name: str = LOG) -> int:
    return spawn_background(
        ["python", "-I"],
        jail=kit.jail,
        log_name=log_name,
        env=PICKED,
        cwd=kit.base,
        spawner=spawner,
    )


# --- argv and environment ---------------------------------------------------------------------


@pytest.mark.parametrize("trigger", ["opportunistic", "schedule", "manual"])
def test_argv_shape_runs_the_python_isolated_without_a_shell(trigger: str) -> None:
    argv = background_sync_argv(trigger)
    assert argv == [sys.executable, "-I", "-m", "yakiire", "sync", "--trigger", trigger, "-q"]
    assert argv[1] == "-I"
    assert "-c" not in argv
    assert os.path.basename(argv[0]) not in {"sh", "bash", "zsh", "env"}


def test_argv_default_trigger_is_opportunistic() -> None:
    assert background_sync_argv()[argv_index("--trigger") + 1] == "opportunistic"


def argv_index(flag: str) -> int:
    return background_sync_argv().index(flag)


@pytest.mark.parametrize("trigger", ["", "Manual", "a b", "--force", "x;y", "a" * 17, "a\n"])
def test_argv_refuses_a_trigger_that_is_not_a_short_word(trigger: str) -> None:
    with pytest.raises(ValueError, match="trigger"):
        background_sync_argv(trigger)


def test_env_holds_only_the_picked_names() -> None:
    source = {**PICKED, **LEAKY}
    assert background_env(source) == PICKED
    assert set(BACKGROUND_ENV_NAMES) == set(PICKED)


def test_env_leaves_out_what_the_source_lacks() -> None:
    assert background_env({"PATH": "/usr/bin", **LEAKY}) == {"PATH": "/usr/bin"}


def test_env_from_the_real_environment_has_no_git_or_token_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name, value in {**LEAKY, "YAKIIRE_HOME": "/tmp/y"}.items():
        monkeypatch.setenv(name, value)
    env = background_env()
    assert set(env) <= set(BACKGROUND_ENV_NAMES)
    assert env["YAKIIRE_HOME"] == "/tmp/y"
    assert not [name for name in env if name.startswith("GIT_") or "TOKEN" in name]


# --- the log ----------------------------------------------------------------------------------


def test_log_is_private_in_a_private_folder(kit: Kit) -> None:
    path = prepare_log(kit.jail, LOG)
    assert path == kit.jail.path(LOG_REL)
    assert path.is_file()
    assert mode_of(path) == 0o600
    assert mode_of(kit.jail.path(FOLDER_REL)) == 0o700
    assert kit.audit.outside() == ()


def test_log_is_reused_and_appended_to_not_replaced(kit: Kit) -> None:
    first = prepare_log(kit.jail, LOG)
    first.write_text("kept\n")
    assert prepare_log(kit.jail, LOG) == first
    assert first.read_text() == "kept\n"
    assert mode_of(first) == 0o600


def test_a_wide_log_file_of_ours_is_made_private(kit: Kit) -> None:
    path = prepare_log(kit.jail, LOG)
    path.chmod(0o644)
    prepare_log(kit.jail, LOG)
    assert mode_of(path) == 0o600


@pytest.mark.parametrize("mode", [0o755, 0o750, 0o705, 0o701, 0o770])
def test_a_folder_open_to_group_or_others_is_refused(kit: Kit, mode: int) -> None:
    prepare_log(kit.jail, LOG)
    kit.jail.path(LOG_REL).unlink()
    kit.jail.path(FOLDER_REL).chmod(mode)
    with pytest.raises(proc.LogUnavailable):
        prepare_log(kit.jail, LOG)
    assert not kit.jail.path(LOG_REL).exists()
    kit.jail.path(FOLDER_REL).chmod(0o700)
    assert prepare_log(kit.jail, LOG).is_file()


def test_the_log_is_never_made_through_a_symlink_leaf(kit: Kit) -> None:
    target = kit.outside / "keep.txt"
    target.chmod(0o644)
    kit.jail.mkdirs(FOLDER_REL)
    kit.jail.path(LOG_REL).symlink_to(target)
    with pytest.raises(proc.LogUnavailable):
        prepare_log(kit.jail, LOG)
    assert target.read_text() == OUTSIDE_TEXT
    assert mode_of(target) == 0o644


def test_the_log_is_never_made_below_a_symlinked_folder(kit: Kit) -> None:
    elsewhere = kit.outside / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    (kit.layout.root / FOLDER_REL).symlink_to(elsewhere)
    with pytest.raises(proc.LogUnavailable):
        prepare_log(kit.jail, LOG)
    assert list(elsewhere.iterdir()) == []


def test_a_directory_at_the_log_path_is_refused(kit: Kit) -> None:
    kit.jail.mkdirs(FOLDER_REL)
    kit.jail.path(LOG_REL).mkdir()
    with pytest.raises(proc.LogUnavailable):
        prepare_log(kit.jail, LOG)


def test_a_foreign_owner_is_refused(kit: Kit) -> None:
    prepare_log(kit.jail, LOG)
    stranger = FsJail(kit.layout.root, kit.jail.skills_roots, euid=os.geteuid() + 1)
    with pytest.raises(proc.LogUnavailable):
        prepare_log(stranger, LOG)


@pytest.mark.parametrize("name", ["", "A", "a/b", "..", "a.log", "x" * 33, "a b", "a_b", "é"])
def test_a_log_name_that_is_not_a_short_slug_is_refused(kit: Kit, name: str) -> None:
    with pytest.raises(proc.LogUnavailable):
        prepare_log(kit.jail, name)
    assert not kit.jail.path(FOLDER_REL).exists()


@pytest.fixture
def fifo_threads() -> Iterator[list[tuple[threading.Thread, Path]]]:
    """A FIFO left blocking a thread is released by opening its read end without blocking."""
    started: list[tuple[threading.Thread, Path]] = []
    yield started
    for thread, fifo in started:
        if thread.is_alive():
            os.close(os.open(fifo, os.O_RDONLY | os.O_NONBLOCK))
        thread.join(FIFO_JOIN_S)


def test_a_fifo_at_the_log_path_is_refused_without_a_hang(
    kit: Kit, fifo_threads: list[tuple[threading.Thread, Path]]
) -> None:
    kit.jail.mkdirs(FOLDER_REL)
    fifo = kit.jail.path(LOG_REL)
    os.mkfifo(fifo, 0o600)
    outcome: queue.Queue[BaseException | Path] = queue.Queue()

    def attempt() -> None:
        try:
            outcome.put(prepare_log(kit.jail, LOG))
        except BaseException as error:
            outcome.put(error)

    thread = threading.Thread(target=attempt, daemon=True)
    fifo_threads.append((thread, fifo))
    thread.start()
    thread.join(FIFO_JOIN_S)
    assert not thread.is_alive(), "prepare_log blocked on a FIFO"
    assert isinstance(outcome.get_nowait(), proc.LogUnavailable)
    assert stat.S_ISFIFO(fifo.lstat().st_mode)


# --- spawn_background -------------------------------------------------------------------------


def test_the_log_is_ready_before_the_spawner_runs(kit: Kit) -> None:
    spawner = RecordingSpawner(pid=777)
    assert run_spawn(kit, spawner) == 777
    (call,) = spawner.calls
    assert call["log_mode"] == 0o600
    assert call["log_path"] == kit.jail.path(LOG_REL)
    assert call["argv"] == ["python", "-I"]
    assert call["cwd"] == kit.base
    assert call["env"] == PICKED


@pytest.mark.parametrize("refusal", ["directory", "wide-folder", "bad-name", "symlink"])
def test_the_spawner_is_not_called_after_a_refusal(kit: Kit, refusal: str) -> None:
    name = LOG
    if refusal == "directory":
        kit.jail.mkdirs(FOLDER_REL)
        kit.jail.path(LOG_REL).mkdir()
    elif refusal == "wide-folder":
        kit.jail.mkdirs(FOLDER_REL)
        kit.jail.path(FOLDER_REL).chmod(0o755)
    elif refusal == "symlink":
        kit.jail.mkdirs(FOLDER_REL)
        kit.jail.path(LOG_REL).symlink_to(kit.outside / "keep.txt")
    else:
        name = "Bad Name"
    spawner = RecordingSpawner()
    with pytest.raises(proc.LogUnavailable):
        run_spawn(kit, spawner, log_name=name)
    assert spawner.calls == []


def test_the_real_vetting_refuses_the_python_without_the_isolated_flag(kit: Kit) -> None:
    argv = [sys.executable, "-m", "yakiire", "sync", "--trigger", "manual", "-q"]
    with pytest.raises(proc.ProcRefused):
        spawn_background(
            argv, jail=kit.jail, log_name=LOG, env=background_env(PICKED), cwd=kit.base
        )


def test_the_real_vetting_refuses_a_shell(kit: Kit) -> None:
    with pytest.raises(proc.ProcRefused):
        spawn_background(
            ["sh", "-c", "true"],
            jail=kit.jail,
            log_name=LOG,
            env=background_env(PICKED),
            cwd=kit.base,
        )


# --- the leak helpers -------------------------------------------------------------------------


def test_gone_is_false_for_a_live_process_and_bounded() -> None:
    assert gone(os.getpid(), timeout_s=0.1) is False


def test_the_leak_check_fails_on_a_live_pid(kit: Kit) -> None:
    with pytest.raises(AssertionError, match="still alive"):
        assert_no_sync_leftovers(kit.layout.home, [os.getpid()], timeout_s=0.1)


def test_the_leak_check_fails_on_a_planted_held_lock_and_passes_once_released(kit: Kit) -> None:
    held = try_lock(sync_jail(SyncLayout(kit.layout.home), "other"))
    assert held is not None
    with pytest.raises(AssertionError, match="lock"):
        assert_no_sync_leftovers(kit.layout.home, [])
    held.release()
    assert_no_sync_leftovers(kit.layout.home, [])


def test_the_leak_check_makes_nothing_when_there_is_no_sync_root(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert_no_sync_leftovers(empty, [])
    assert list(empty.iterdir()) == []
