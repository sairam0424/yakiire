"""Doubles of the sync lane tests: a fake git program, a recording runner and a fake remote.

The fake git program is a shell script in a folder of its own that is put alone on PATH, so the
bare `git` of an argv resolves to it through the REAL `core.proc` vetting (R-1: a fake runner would
hide a refused argv). It prints the text it was built with and exits with the status it was
built with; it never touches the network and never reads the real home.
"""

import io
import stat
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from yakiire.core import proc
from yakiire.install.sync.gitrun import GitRunError

FAKE_STDOUT_NAME: Final = "stdout.txt"
FAKE_STDERR_NAME: Final = "stderr.txt"
SHELL: Final = "/bin/sh"
CAT: Final = "/bin/cat"
SLEEP: Final = "/bin/sleep"
HEAD: Final = "/usr/bin/head"


def fake_git_folder(
    folder: Path,
    *,
    exit_code: int = 0,
    stdout: bytes = b"",
    stderr: bytes = b"",
    body: str | None = None,
) -> Path:
    """Make `folder` (it must not exist yet) hold an executable `git` that prints `stdout` and
    `stderr` and exits with `exit_code`, or runs `body` (shell text) instead. Returns the folder,
    the one entry a test puts on PATH."""
    folder.mkdir(parents=True)
    (folder / FAKE_STDOUT_NAME).write_bytes(stdout)
    (folder / FAKE_STDERR_NAME).write_bytes(stderr)
    script = body or (
        f"{CAT} '{folder / FAKE_STDOUT_NAME}'\n"
        f"{CAT} '{folder / FAKE_STDERR_NAME}' >&2\n"
        f"exit {exit_code}\n"
    )
    program = folder / "git"
    program.write_text(f"#!{SHELL}\n{script}", encoding="utf-8")
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    return folder


@dataclass(frozen=True, slots=True)
class RecordedCall:
    """One call a RecordingRun saw: everything `proc.run` was given."""

    argv: tuple[str, ...]
    cwd: Path
    env: Mapping[str, str]
    timeout_s: float
    max_output_bytes: int
    trusted_dirs: tuple[Path, ...]


@dataclass(slots=True)
class RecordingRun:
    """A stand-in for `proc.run` that records each call and answers in turn from `results`; an
    answer that is an exception is raised. With no answer left it returns an empty success."""

    results: list[proc.RunResult | Exception] = field(default_factory=list)
    calls: list[RecordedCall] = field(default_factory=list)

    def __call__(
        self,
        argv: list[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout_s: float,
        max_output_bytes: int,
        trusted_dirs: tuple[Path, ...] = (),
    ) -> proc.RunResult:
        self.calls.append(
            RecordedCall(
                tuple(argv), Path(cwd), dict(env), timeout_s, max_output_bytes, trusted_dirs
            )
        )
        if not self.results:
            return ok_result()
        answer = self.results.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def ok_result(stdout: bytes = b"", stderr: bytes = b"") -> proc.RunResult:
    return proc.RunResult(0, stdout, stderr)


def failed_result(returncode: int, stderr: bytes = b"") -> proc.RunResult:
    return proc.RunResult(returncode, b"", stderr)


def tar_of(files: Mapping[str, bytes]) -> bytes:
    """A plain tar of regular files, built by hand with tarfile in memory."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class FakeRemote:
    """A GitTransport over hand-built data: `refs` maps a ref to its sha, `archives` a sha to the
    tar bytes. Each call is recorded as (verb, ref or sha). A ref that is absent has no sha and a
    fetch of it is `ref_missing`; an archive larger than `max_bytes` is `output_too_large`."""

    def __init__(self, refs: Mapping[str, str], archives: Mapping[str, bytes]) -> None:
        self._refs = dict(refs)
        self._archives = dict(archives)
        self.calls: list[tuple[str, str]] = []

    def ensure_repo(self, git_dir: Path) -> None:
        self.calls.append(("ensure_repo", git_dir.name))

    def remote_sha(self, git_dir: Path, url: str, ref: str) -> str | None:
        self.calls.append(("remote_sha", ref))
        return self._refs.get(ref)

    def fetch(self, git_dir: Path, url: str, ref: str) -> str:
        self.calls.append(("fetch", ref))
        sha = self._refs.get(ref)
        if sha is None:
            raise GitRunError("ref_missing", "fetch", 128, "couldn't find remote ref")
        return sha

    def archive(self, git_dir: Path, sha: str, *, max_bytes: int) -> bytes:
        self.calls.append(("archive", sha))
        data = self._archives[sha]
        if len(data) > max_bytes:
            raise GitRunError("output_too_large", "archive", -1, "archive is over the limit")
        return data
