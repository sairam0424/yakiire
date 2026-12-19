"""core.proc, fix round on mutant M-eacces-check-dropped: a program that is not executable.

A program given by absolute path in a trusted folder is refused as ProgramNotFound ("Permission
denied") when its file has no execute permission, and the refusal comes BEFORE anything is created
or started: no log file is opened for spawn_detached, no process is asked of the operating system
for run, and the exec function of exec_replace is never reached. The operating system would refuse
such a program too, so the error text alone cannot tell the check from its absence: the tests
therefore watch what the call leaves behind (the log file), what it asks of the operating system
(subprocess.Popen is replaced by a function that fails the test) and what it hands to the injected
exec function. Each test also flips the same file to executable and shows that the very same call
starts it, so the permission is the only thing that differs between refusal and start.
"""

import subprocess
from pathlib import Path
from typing import Any, NoReturn

import pytest

from tests.core.test_proc import Replaced, marker_program, pinned_env, replacing, wait_until
from tests.core.test_proc_resolve import ENTRIES, GIT_TAIL, start_run, start_spawn
from yakiire.core import proc
from yakiire.core.proc import ProgramNotFound

NOT_EXECUTABLE = 0o644
EXECUTABLE = 0o755


def no_process(*args: Any, **kwargs: Any) -> NoReturn:
    raise AssertionError("a process was about to be started")


@pytest.mark.parametrize("entry", ENTRIES)
def test_a_trusted_program_without_execute_permission_is_refused_before_anything_starts(
    entry: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "marker"
    program = marker_program(tmp_path / "bin", "git", marker)
    Path(program).chmod(NOT_EXECUTABLE)
    monkeypatch.setattr(subprocess, "Popen", no_process)
    with pytest.raises(ProgramNotFound, match="Permission denied") as caught:
        entry([program, *GIT_TAIL], pinned_env(tmp_path), tmp_path, [tmp_path / "bin"])
    assert caught.value.program == "git"
    assert not marker.exists()
    assert not (tmp_path / "detached.log").exists()


def test_run_starts_the_trusted_program_once_it_is_executable(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    program = marker_program(tmp_path / "bin", "git", marker)
    Path(program).chmod(NOT_EXECUTABLE)
    with pytest.raises(ProgramNotFound, match="Permission denied"):
        start_run([program, *GIT_TAIL], pinned_env(tmp_path), tmp_path, [tmp_path / "bin"])
    assert not marker.exists()
    Path(program).chmod(EXECUTABLE)
    result = start_run([program, *GIT_TAIL], pinned_env(tmp_path), tmp_path, [tmp_path / "bin"])
    assert result.stdout == b"ran\n"
    assert marker.exists()


def test_spawn_detached_starts_the_trusted_program_and_opens_its_log_once_it_is_executable(
    tmp_path: Path,
) -> None:
    marker = tmp_path / "marker"
    program = marker_program(tmp_path / "bin", "git", marker)
    Path(program).chmod(NOT_EXECUTABLE)
    with pytest.raises(ProgramNotFound, match="Permission denied"):
        start_spawn([program, *GIT_TAIL], pinned_env(tmp_path), tmp_path, [tmp_path / "bin"])
    assert not (tmp_path / "detached.log").exists()
    Path(program).chmod(EXECUTABLE)
    start_spawn([program, *GIT_TAIL], pinned_env(tmp_path), tmp_path, [tmp_path / "bin"])
    wait_until(marker.exists, "the detached program to start")
    assert (tmp_path / "detached.log").exists()


def test_exec_replace_hands_the_trusted_program_over_once_it_is_executable(tmp_path: Path) -> None:
    program = marker_program(tmp_path / "bin", "git", tmp_path / "marker")
    Path(program).chmod(NOT_EXECUTABLE)
    with pytest.raises(ProgramNotFound, match="Permission denied"):
        proc.exec_replace(
            [program, *GIT_TAIL],
            pinned_env(tmp_path),
            execvpe=no_process,
            trusted_dirs=[tmp_path / "bin"],
        )
    Path(program).chmod(EXECUTABLE)
    with pytest.raises(Replaced) as caught:
        proc.exec_replace(
            [program, *GIT_TAIL],
            pinned_env(tmp_path),
            execvpe=replacing,
            trusted_dirs=[tmp_path / "bin"],
        )
    assert caught.value.file == program
