"""`write_result` and `default_result_path`: modes, refusals and the leftovers of a failed write.

Every case that checks a mode runs under a umask of 0 and of 077, because the umask is what a
create without an explicit chmod would obey. A FIFO case runs in a daemon thread that is joined
with a time limit, so a command that opened it would fail the test instead of blocking the run.
"""

import errno
import hashlib
import os
import stat
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.core.ids import new_ulid
from yakiire.install import exitmap
from yakiire.install.errors import InstallError
from yakiire.install.mcp.resultfile import (
    RESULT_FILE_MODE,
    RUN_DIR_MODE,
    WrittenResult,
    default_result_path,
    write_result,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

DATA: Final = b'{"server":"s","tool":"t","isError":false}\n'
OLD: Final = b"old bytes that must survive\n"
THREAD_WAIT_SECONDS: Final = 5
EXIT_FAILURE: Final = 1
EXIT_USAGE: Final = 2
UMASKS: Final = (pytest.param(0o000, id="umask-000"), pytest.param(0o077, id="umask-077"))
BAD_ULIDS: Final = ("", "not-a-ulid", "../../etc/passwd", "U" * 26, "0" * 25, "0" * 27, "a" * 26)


@contextmanager
def umask(value: int) -> Iterator[None]:
    previous = os.umask(value)
    try:
        yield
    finally:
        os.umask(previous)


def mode_of(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def names(directory: Path) -> list[str]:
    return sorted(entry.name for entry in directory.iterdir())


def refused(error: InstallError, code: str, reason: str) -> None:
    assert error.code == code
    assert error.exit_code == exitmap.exit_status(code)
    assert dict(error.details) == {"reason": reason}


def refusal_of(path: Path, *, create_only: bool = True) -> InstallError:
    with pytest.raises(InstallError) as caught:
        write_result(path, DATA, create_only=create_only)
    return caught.value


def output_folder(tmp_path: Path) -> Path:
    folder = tmp_path / "out"
    folder.mkdir()
    return folder


def run_in_thread(action: Callable[[], WrittenResult]) -> list[object]:
    outcome: list[object] = []

    def target() -> None:
        try:
            outcome.append(action())
        except BaseException as exc:
            outcome.append(exc)

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(THREAD_WAIT_SECONDS)
    assert not thread.is_alive(), "write_result did not return: it blocked on the path"
    return outcome


# ---- the names and the constants ----------------------------------------------------------


def test_the_modes_are_owner_only() -> None:
    assert RUN_DIR_MODE == 0o700
    assert RESULT_FILE_MODE == 0o600


def test_the_default_path_is_runs_mcp_ulid_json(tmp_path: Path) -> None:
    ulid = new_ulid()
    assert default_result_path(tmp_path, ulid) == tmp_path / "runs" / "mcp" / f"{ulid}.json"


@pytest.mark.parametrize("bad", BAD_ULIDS)
def test_the_default_path_refuses_a_name_that_is_not_a_ulid(tmp_path: Path, bad: str) -> None:
    with pytest.raises(ValueError, match="ULID"):
        default_result_path(tmp_path, bad)


# ---- the default tree -----------------------------------------------------------------------


@pytest.mark.parametrize("mask", UMASKS)
def test_a_missing_state_chain_is_made_0700_and_the_file_0600(tmp_path: Path, mask: int) -> None:
    state = tmp_path / "a" / "b" / "state"
    path = default_result_path(state, new_ulid())
    with umask(mask):
        written = write_result(path, DATA)
    chain = (tmp_path / "a", tmp_path / "a" / "b", state, state / "runs", state / "runs" / "mcp")
    assert [mode_of(directory) for directory in chain] == [0o700] * len(chain)
    assert mode_of(path) == 0o600
    assert path.read_bytes() == DATA
    assert written.path == path


@pytest.mark.parametrize("mask", UMASKS)
def test_an_existing_state_folder_is_left_alone(tmp_path: Path, mask: int) -> None:
    state = tmp_path / "state"
    state.mkdir()
    state.chmod(0o755)
    with umask(mask):
        write_result(default_result_path(state, new_ulid()), DATA)
    assert mode_of(state) == 0o755
    assert mode_of(state / "runs") == 0o700
    assert mode_of(state / "runs" / "mcp") == 0o700


@pytest.mark.parametrize("mask", UMASKS)
def test_a_wider_runs_and_mcp_folder_are_tightened(tmp_path: Path, mask: int) -> None:
    state = tmp_path / "state"
    runs = state / "runs"
    run_dir = runs / "mcp"
    run_dir.mkdir(parents=True)
    runs.chmod(0o755)
    run_dir.chmod(0o777)
    with umask(mask):
        path = default_result_path(state, new_ulid())
        write_result(path, DATA)
    assert mode_of(runs) == 0o700
    assert mode_of(run_dir) == 0o700
    assert mode_of(path) == 0o600


def test_the_hash_and_the_size_are_those_of_the_file(tmp_path: Path) -> None:
    path = default_result_path(tmp_path / "state", new_ulid())
    written = write_result(path, DATA)
    on_disk = path.read_bytes()
    assert written.sha256 == hashlib.sha256(on_disk).hexdigest()
    assert written.size_bytes == os.stat(path).st_size == len(on_disk)


def test_the_hash_is_over_the_bytes_not_over_a_text_form(tmp_path: Path) -> None:
    data = "r\u00e9sum\u00e9 \u2713\n".encode()
    written = write_result(default_result_path(tmp_path / "state", new_ulid()), data)
    assert written.sha256 == hashlib.sha256(data).hexdigest()
    assert written.size_bytes == len(data) > len("r\u00e9sum\u00e9 \u2713\n")


def test_an_empty_result_is_a_real_file_of_size_zero(tmp_path: Path) -> None:
    path = default_result_path(tmp_path / "state", new_ulid())
    written = write_result(path, b"")
    assert written.size_bytes == 0
    assert written.sha256 == hashlib.sha256(b"").hexdigest()
    assert path.read_bytes() == b""


def test_a_second_write_to_the_same_default_path_is_refused(tmp_path: Path) -> None:
    path = default_result_path(tmp_path / "state", new_ulid())
    write_result(path, OLD)
    refused(refusal_of(path), "E_GATEWAY_BAD_ARGS", "output_exists")
    assert path.read_bytes() == OLD


def test_a_symlinked_runs_folder_is_refused_and_the_target_is_untouched(tmp_path: Path) -> None:
    state = tmp_path / "state"
    elsewhere = tmp_path / "elsewhere"
    state.mkdir()
    elsewhere.mkdir()
    (state / "runs").symlink_to(elsewhere)
    error = refusal_of(default_result_path(state, new_ulid()))
    refused(error, "E_PATH_ESCAPE", "run_dir_symlink")
    assert error.exit_code == EXIT_FAILURE
    assert names(elsewhere) == []
    assert os.readlink(state / "runs") == str(elsewhere)


def test_a_symlinked_mcp_folder_is_refused_and_the_target_is_untouched(tmp_path: Path) -> None:
    state = tmp_path / "state"
    elsewhere = tmp_path / "elsewhere"
    (state / "runs").mkdir(parents=True)
    elsewhere.mkdir()
    (state / "runs" / "mcp").symlink_to(elsewhere)
    refused(refusal_of(default_result_path(state, new_ulid())), "E_PATH_ESCAPE", "run_dir_symlink")
    assert names(elsewhere) == []


def test_a_dangling_runs_link_is_refused_and_nothing_is_made_behind_it(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    target = tmp_path / "nowhere"
    (state / "runs").symlink_to(target)
    refused(refusal_of(default_result_path(state, new_ulid())), "E_PATH_ESCAPE", "run_dir_symlink")
    assert not target.exists()


def test_a_file_where_runs_should_be_is_refused_and_left_alone(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    (state / "runs").write_bytes(OLD)
    refused(
        refusal_of(default_result_path(state, new_ulid())), "E_PATH_ESCAPE", "run_dir_not_directory"
    )
    assert (state / "runs").read_bytes() == OLD


# ---- a path the caller chose ------------------------------------------------------------------


@pytest.mark.parametrize("mask", UMASKS)
def test_an_output_file_is_created_0600_whatever_the_umask(tmp_path: Path, mask: int) -> None:
    folder = output_folder(tmp_path)
    path = folder / "result.json"
    with umask(mask):
        written = write_result(path, DATA)
    assert mode_of(path) == 0o600
    assert path.read_bytes() == DATA
    assert written == WrittenResult(path, len(DATA), hashlib.sha256(DATA).hexdigest())
    assert names(folder) == ["result.json"]


def test_a_missing_parent_folder_is_refused_and_not_created(tmp_path: Path) -> None:
    path = tmp_path / "missing" / "result.json"
    refused(refusal_of(path), "E_GATEWAY_BAD_ARGS", "output_parent_missing")
    assert not (tmp_path / "missing").exists()


def test_a_parent_that_is_a_file_is_refused(tmp_path: Path) -> None:
    (tmp_path / "plain").write_bytes(OLD)
    refused(
        refusal_of(tmp_path / "plain" / "r.json"), "E_GATEWAY_BAD_ARGS", "output_parent_missing"
    )
    assert (tmp_path / "plain").read_bytes() == OLD


def test_a_runs_mcp_path_without_a_ulid_name_does_not_make_folders(tmp_path: Path) -> None:
    path = tmp_path / "state" / "runs" / "mcp" / "mine.json"
    refused(refusal_of(path), "E_GATEWAY_BAD_ARGS", "output_parent_missing")
    assert not (tmp_path / "state").exists()


def test_an_existing_file_is_refused_with_bytes_mode_and_time_unchanged(tmp_path: Path) -> None:
    path = output_folder(tmp_path) / "result.json"
    path.write_bytes(OLD)
    path.chmod(0o644)
    before = os.lstat(path)
    refused(refusal_of(path), "E_GATEWAY_BAD_ARGS", "output_exists")
    after = os.lstat(path)
    assert path.read_bytes() == OLD
    assert (after.st_mode, after.st_mtime_ns, after.st_ino) == (
        before.st_mode,
        before.st_mtime_ns,
        before.st_ino,
    )


def test_an_existing_folder_is_refused_and_not_written_into(tmp_path: Path) -> None:
    path = output_folder(tmp_path) / "result.json"
    path.mkdir()
    refused(refusal_of(path), "E_GATEWAY_BAD_ARGS", "output_exists")
    assert names(path) == []


def test_a_fifo_is_refused_without_ever_being_opened(tmp_path: Path) -> None:
    path = output_folder(tmp_path) / "result.json"
    os.mkfifo(path)
    outcome = run_in_thread(lambda: write_result(path, DATA))
    assert len(outcome) == 1
    assert isinstance(outcome[0], InstallError)
    refused(outcome[0], "E_GATEWAY_BAD_ARGS", "output_exists")
    assert stat.S_ISFIFO(os.lstat(path).st_mode)


def test_a_symlink_to_a_file_is_refused_and_the_target_is_untouched(tmp_path: Path) -> None:
    folder = output_folder(tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_bytes(OLD)
    link = folder / "result.json"
    link.symlink_to(victim)
    refused(refusal_of(link), "E_GATEWAY_BAD_ARGS", "output_symlink")
    assert victim.read_bytes() == OLD
    assert os.readlink(link) == str(victim)


def test_a_dangling_symlink_is_refused_and_its_target_is_not_created(tmp_path: Path) -> None:
    folder = output_folder(tmp_path)
    target = tmp_path / "nowhere.txt"
    link = folder / "result.json"
    link.symlink_to(target)
    refused(refusal_of(link), "E_GATEWAY_BAD_ARGS", "output_symlink")
    assert not target.exists()
    assert os.readlink(link) == str(target)


def test_a_symlink_to_a_folder_is_refused(tmp_path: Path) -> None:
    folder = output_folder(tmp_path)
    target = tmp_path / "target-folder"
    target.mkdir()
    link = folder / "result.json"
    link.symlink_to(target)
    refused(refusal_of(link), "E_GATEWAY_BAD_ARGS", "output_symlink")
    assert names(target) == []


def test_a_refusal_names_neither_the_path_nor_the_bytes(tmp_path: Path) -> None:
    path = output_folder(tmp_path) / "result.json"
    path.write_bytes(OLD)
    error = refusal_of(path)
    shown = f"{error} {error.message} {dict(error.details)}"
    assert str(tmp_path) not in shown
    assert "old bytes" not in shown


def racing_open(competitor: Callable[[Path], None]) -> Callable[..., int]:
    """An `os.open` that lets a competitor take the path just before the first create."""
    real_open = os.open
    state = {"done": False}

    def wrapper(path: str | Path, flags: int, mode: int = 0o777) -> int:
        if flags & os.O_CREAT and not state["done"]:
            state["done"] = True
            competitor(Path(path))
        return real_open(path, flags, mode)

    return wrapper


def plant_file(target: Path) -> None:
    target.write_bytes(OLD)


def plant_link_to(victim: Path) -> Callable[[Path], None]:
    def plant(target: Path) -> None:
        target.symlink_to(victim)

    return plant


def test_a_file_that_appears_before_the_create_is_not_overwritten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = output_folder(tmp_path)
    path = folder / "result.json"
    monkeypatch.setattr(os, "open", racing_open(plant_file))
    refused(refusal_of(path), "E_GATEWAY_BAD_ARGS", "output_exists")
    assert path.read_bytes() == OLD
    assert names(folder) == ["result.json"]


def test_a_symlink_that_appears_before_the_create_is_not_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = output_folder(tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_bytes(OLD)
    path = folder / "result.json"
    monkeypatch.setattr(os, "open", racing_open(plant_link_to(victim)))
    refused(refusal_of(path), "E_GATEWAY_BAD_ARGS", "output_exists")
    assert victim.read_bytes() == OLD
    assert os.readlink(path) == str(victim)


# ---- replacing, with create_only=False --------------------------------------------------------


def test_create_only_false_makes_a_missing_file(tmp_path: Path) -> None:
    path = output_folder(tmp_path) / "result.json"
    written = write_result(path, DATA, create_only=False)
    assert path.read_bytes() == DATA
    assert written.size_bytes == len(DATA)


@pytest.mark.parametrize("mask", UMASKS)
def test_create_only_false_replaces_a_regular_file_with_a_private_one(
    tmp_path: Path, mask: int
) -> None:
    folder = output_folder(tmp_path)
    path = folder / "result.json"
    path.write_bytes(OLD)
    path.chmod(0o644)
    with umask(mask):
        write_result(path, DATA, create_only=False)
    assert path.read_bytes() == DATA
    assert mode_of(path) == 0o600
    assert names(folder) == ["result.json"]


def test_create_only_false_still_refuses_a_symlink_and_a_folder(tmp_path: Path) -> None:
    folder = output_folder(tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_bytes(OLD)
    (folder / "link.json").symlink_to(victim)
    (folder / "dir.json").mkdir()
    refused(
        refusal_of(folder / "link.json", create_only=False), "E_GATEWAY_BAD_ARGS", "output_symlink"
    )
    refused(
        refusal_of(folder / "dir.json", create_only=False), "E_GATEWAY_BAD_ARGS", "output_exists"
    )
    assert victim.read_bytes() == OLD


def test_a_failed_replace_keeps_the_old_file_and_leaves_no_temporary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = output_folder(tmp_path)
    path = folder / "result.json"
    path.write_bytes(OLD)

    def broken_replace(source: object, target: object) -> None:
        raise OSError(errno.EXDEV, "replace failed")

    monkeypatch.setattr(os, "replace", broken_replace)
    with pytest.raises(OSError, match="replace failed"):
        write_result(path, DATA, create_only=False)
    assert path.read_bytes() == OLD
    assert names(folder) == ["result.json"]


# ---- a failed write leaves nothing ------------------------------------------------------------


def test_a_failed_fsync_removes_the_whole_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = output_folder(tmp_path)

    def broken_fsync(descriptor: int) -> None:
        raise OSError(errno.EIO, "fsync failed")

    monkeypatch.setattr(os, "fsync", broken_fsync)
    with pytest.raises(OSError, match="fsync failed"):
        write_result(folder / "result.json", DATA)
    assert names(folder) == []


def test_a_write_that_fails_half_way_removes_the_partial_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = output_folder(tmp_path)
    real_write = os.write
    calls: list[int] = []

    def failing_write(descriptor: int, data: bytes | memoryview) -> int:
        calls.append(len(data))
        if len(calls) == 1:
            return real_write(descriptor, bytes(data[:3]))
        raise OSError(errno.ENOSPC, "no space left")

    monkeypatch.setattr(os, "write", failing_write)
    with pytest.raises(OSError, match="no space left"):
        write_result(folder / "result.json", DATA)
    assert len(calls) == 2
    assert names(folder) == []


def test_a_failed_write_to_the_default_tree_removes_the_file_but_keeps_the_folders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state"

    def broken_fsync(descriptor: int) -> None:
        raise OSError(errno.EIO, "fsync failed")

    monkeypatch.setattr(os, "fsync", broken_fsync)
    with pytest.raises(OSError, match="fsync failed"):
        write_result(default_result_path(state, new_ulid()), DATA)
    assert names(state / "runs" / "mcp") == []


def test_short_writes_still_produce_the_whole_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = output_folder(tmp_path)
    data = bytes(range(256)) * 64
    real_write = os.write

    def short_write(descriptor: int, chunk: bytes | memoryview) -> int:
        return real_write(descriptor, bytes(chunk[:1000]))

    monkeypatch.setattr(os, "write", short_write)
    written = write_result(folder / "result.json", data)
    assert (folder / "result.json").read_bytes() == data
    assert written.size_bytes == len(data)
    assert written.sha256 == hashlib.sha256(data).hexdigest()


def test_a_write_that_makes_no_progress_is_an_error_and_leaves_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = output_folder(tmp_path)

    def stalled_write(descriptor: int, chunk: bytes | memoryview) -> int:
        return 0

    monkeypatch.setattr(os, "write", stalled_write)
    with pytest.raises(OSError, match="no progress"):
        write_result(folder / "result.json", DATA)
    assert names(folder) == []
