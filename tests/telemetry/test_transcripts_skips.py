"""What the transcript reader skipped, could not open, or never saw, said with names and numbers.

A history kept behind a symlink, a file that cannot be opened and a window that reaches past the
oldest session file all make a "never used" list too long. The reader counts each one so the
command line can say so.
"""

import os
import time
from pathlib import Path

import pytest

from tests.telemetry.transcript_helpers import (
    assistant_skill,
    skill_result,
    write_transcript,
)
from yakiire.telemetry import transcripts

DAY_SECONDS = 86_400
needs_non_root = pytest.mark.skipif(os.geteuid() == 0, reason="root can open any file")
needs_fifo = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")


def _session(directory: Path, name: str = "s.jsonl") -> Path:
    return write_transcript(
        directory, name, [assistant_skill("alpha", f"t-{name}", 1), skill_result(f"t-{name}", 2)]
    )


def _age(path: Path, days: float) -> None:
    moment = time.time() - days * DAY_SECONDS
    os.utime(path, (moment, moment))


def test_a_symlinked_session_file_and_a_symlinked_folder_are_counted_not_followed(
    tmp_path: Path,
) -> None:
    elsewhere = tmp_path / "elsewhere"
    real = _session(elsewhere / "real-project")
    projects = tmp_path / "projects"
    projects.mkdir()
    (projects / "file-link.jsonl").symlink_to(real)
    (projects / "folder-link").symlink_to(elsewhere / "real-project", target_is_directory=True)
    result = transcripts.read_transcripts(projects)
    assert result.symlinks_skipped == 2
    assert result.rows == () and result.files_read == 0


def test_a_symlink_to_a_file_that_is_not_a_session_file_is_not_counted(tmp_path: Path) -> None:
    projects = tmp_path / "projects"
    projects.mkdir()
    plain = tmp_path / "plain.txt"
    plain.write_text("x")
    (projects / "notes.txt").symlink_to(plain)
    assert transcripts.read_transcripts(projects).symlinks_skipped == 0


@needs_fifo
def test_a_named_pipe_with_a_session_name_is_counted_and_never_opened(tmp_path: Path) -> None:
    projects = tmp_path / "projects"
    projects.mkdir()
    os.mkfifo(projects / "pipe.jsonl")
    result = transcripts.read_transcripts(projects)  # a read would block forever
    assert result.special_skipped == 1 and result.files_read == 0


@needs_non_root
def test_the_files_that_could_not_be_opened_are_named_first_three_in_order(tmp_path: Path) -> None:
    projects = tmp_path / "projects"
    locked = [_session(projects / "p", f"s{index}.jsonl") for index in range(5)]
    for path in locked:
        path.chmod(0)
    try:
        result = transcripts.read_transcripts(projects, workers=1)
    finally:
        for path in locked:
            path.chmod(0o600)
    assert result.unreadable_files == 5
    assert result.problem_paths == tuple(str(path) for path in sorted(locked)[:3])


@needs_non_root
def test_a_folder_that_could_not_be_listed_is_named(tmp_path: Path) -> None:
    projects = tmp_path / "projects"
    _session(projects / "ok")
    shut = projects / "shut"
    shut.mkdir()
    shut.chmod(0)
    try:
        result = transcripts.read_transcripts(projects)
    finally:
        shut.chmod(0o700)
    assert result.unreadable_directories == 1
    assert result.problem_paths == (str(shut),)


def test_the_oldest_session_file_counts_even_when_it_is_outside_the_window(
    tmp_path: Path,
) -> None:
    projects = tmp_path / "projects"
    old = _session(projects / "p", "old.jsonl")
    new = _session(projects / "p", "new.jsonl")
    _age(old, 40)
    _age(new, 2)
    since_ms = int((time.time() - 7 * DAY_SECONDS) * 1000)
    result = transcripts.read_transcripts(projects, since_ms=since_ms)
    assert result.files_read == 1  # only the new one is opened
    assert result.oldest_session_ms is not None
    assert abs(result.oldest_session_ms - int((time.time() - 40 * DAY_SECONDS) * 1000)) < 5_000


def test_there_is_no_oldest_session_without_any_session_file(tmp_path: Path) -> None:
    projects = tmp_path / "projects"
    projects.mkdir()
    assert transcripts.read_transcripts(projects).oldest_session_ms is None
    assert transcripts.read_transcripts(tmp_path / "missing").oldest_session_ms is None


def test_a_symlinked_session_file_does_not_set_the_oldest_session(tmp_path: Path) -> None:
    projects = tmp_path / "projects"
    real = _session(tmp_path / "elsewhere")
    _age(real, 90)
    projects.mkdir()
    (projects / "link.jsonl").symlink_to(real)
    assert transcripts.read_transcripts(projects).oldest_session_ms is None


def test_a_path_longer_than_the_system_allows_reads_as_an_empty_history() -> None:
    result = transcripts.read_transcripts(Path("/tmp/" + "x" * 5000))
    assert result.rows == () and result.files_read == 0 and result.oldest_session_ms is None
