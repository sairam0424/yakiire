"""Builders shared by the write-side tests: a scope root, a jail, a staged skill, a recorder."""

import errno
import os
import signal
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import pytest

from tests.install.skillstore.helpers import build_good, build_optout
from tests.install.support.audit import WriteAudit
from yakiire.core.ids import new_ulid
from yakiire.install.fsjail import AuditSink, FsJail
from yakiire.install.skillstore.stage import StagedSkill, stage_skill
from yakiire.install.skillstore.swap import prepare_stage_dir

CANONICAL: Final = ".agents/skills"
LINK_ROOT: Final = ".claude/skills"
OTHER_ROOT: Final = ".other/skills"
SKILLS_ROOTS: Final = (CANONICAL, LINK_ROOT, OTHER_ROOT)


@dataclass(slots=True)
class Recorder:
    """An audit sink that keeps the reported paths in order (a recorder is mutable by nature)."""

    writes: list[Path] = field(default_factory=list)

    def record(self, path: str | os.PathLike[str]) -> None:
        self.writes.append(Path(path))


def make_scope(base: Path, name: str = "repo") -> Path:
    """An empty scope root: resolved (macOS /var is a link), owned by us, mode 0755."""
    scope = base.resolve() / name
    scope.mkdir()
    scope.chmod(0o755)
    return scope


def new_jail(
    scope: Path,
    audit: AuditSink | WriteAudit | None = None,
    *,
    euid: int | None = None,
    device_probe: Callable[[int], int] | None = None,
) -> FsJail:
    return FsJail(scope, SKILLS_ROOTS, audit=audit, euid=euid, device_probe=device_probe)


def staged(
    jail: FsJail,
    work: Path,
    name: str = "slugify",
    *,
    files: Mapping[str, str] | None = None,
    optout: bool = False,
) -> StagedSkill:
    """Build a skill under `work` and stage it where the swap expects it."""
    source = (build_optout if optout else build_good)(work, name, files)
    return stage_skill(source, prepare_stage_dir(jail, new_ulid()))


def content_map(root: Path) -> dict[str, tuple[int, bytes | None]]:
    """Mode and bytes of every entry under `root` (a link or special file has no bytes)."""
    out: dict[str, tuple[int, bytes | None]] = {}
    for path in [root, *sorted(root.rglob("*"))]:
        info = os.lstat(path)
        regular = path.is_file() and not path.is_symlink()
        out[str(path.relative_to(root))] = (info.st_mode, path.read_bytes() if regular else None)
    return out


def count_replaces(
    monkeypatch: pytest.MonkeyPatch, *, fail_on: int | None = None, code: int = errno.EIO
) -> list[int]:
    """Wrap os.replace: record each call and raise OSError(code) on call number `fail_on`."""
    real = os.replace
    calls: list[int] = []

    def wrapper(
        src: str, dst: str, *, src_dir_fd: int | None = None, dst_dir_fd: int | None = None
    ) -> None:
        calls.append(len(calls) + 1)
        if fail_on == len(calls):
            raise OSError(code, os.strerror(code))
        real(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "replace", wrapper)
    return calls


def tmp_entries(scope: Path) -> list[str]:
    """Names left in `<scope>/.yakiire/tmp` (empty when the folder does not exist)."""
    tmp = scope / ".yakiire" / "tmp"
    return sorted(entry.name for entry in tmp.iterdir()) if tmp.exists() else []


@contextmanager
def deadline(seconds: int) -> Iterator[None]:
    """Raise TimeoutError in the test when the body is still blocked after `seconds`."""

    def fire(signum: int, frame: object) -> None:
        raise TimeoutError("the call hung")

    previous = signal.signal(signal.SIGALRM, fire)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
