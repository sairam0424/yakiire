"""A fake claude validator for the MK-021 tests (test code only).

`FakeValidator` is a `ClaudeValidator`: called with the folder to validate, the claude program and
the timeout, it answers from the outcome it was given (a `FakeOutcome`, or a function from the
folder to one, so a test can echo the folder in a message) or raises what it was told to raise.
While it is called the folder still exists, so it records a `Seen`: everything below the folder
(entries, link targets, executable files and the bytes of every regular file), which is the only
way a test can look at a copy that the code under test removes afterwards.

`ok`, `skipped_run`, `warn`, `error` and `info` build outcomes and findings with the field names of
the real adapter (`status`, `findings`, `reason`; `severity`, `message`).
"""

import os
import stat
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Final

__all__ = [
    "MARKETPLACE_PATH",
    "FakeFinding",
    "FakeOutcome",
    "FakeValidator",
    "Seen",
    "error",
    "info",
    "ok",
    "skipped_run",
    "warn",
]

MARKETPLACE_PATH: Final = ".claude-plugin/marketplace.json"
_OWNER_EXEC: Final = 0o100


@dataclass(frozen=True, slots=True)
class FakeFinding:
    """One finding of the fake validator."""

    severity: str
    message: str


@dataclass(frozen=True, slots=True)
class FakeOutcome:
    """What a run of the fake validator came to."""

    status: str = "ok"
    findings: tuple[FakeFinding, ...] = ()
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class Seen:
    """The folder a call was handed, as it looked during the call."""

    path: Path
    claude_bin: str | None
    timeout_s: float
    entries: tuple[str, ...]
    links: Mapping[str, str]
    executable: frozenset[str]
    files: Mapping[str, bytes] = field(default_factory=dict)

    @property
    def marketplace(self) -> bytes | None:
        """The bytes of the generated marketplace.json the folder held, if any."""
        return self.files.get(MARKETPLACE_PATH)


def ok(*findings: FakeFinding) -> FakeOutcome:
    """A run that happened, with the given findings."""
    return FakeOutcome("ok", tuple(findings))


def skipped_run(reason: str | None = "claude is not installed") -> FakeOutcome:
    """A run that could not happen, as the adapter reports it."""
    return FakeOutcome("skipped", (), reason)


def warn(message: str) -> FakeFinding:
    return FakeFinding("warn", message)


def error(message: str) -> FakeFinding:
    return FakeFinding("error", message)


def info(message: str) -> FakeFinding:
    return FakeFinding("info", message)


def look_at(folder: Path, claude_bin: str | None, timeout_s: float) -> Seen:
    """Walk `folder` without following a link and write down what is in it."""
    entries: list[str] = []
    links: dict[str, str] = {}
    executable: set[str] = set()
    files: dict[str, bytes] = {}
    pending = [folder]
    while pending:
        current = pending.pop()
        with os.scandir(current) as listing:
            children = list(listing)
        for child in children:
            relative = Path(child.path).relative_to(folder).as_posix()
            entries.append(relative)
            info_ = child.stat(follow_symlinks=False)
            if stat.S_ISLNK(info_.st_mode):
                links[relative] = os.readlink(child.path)
            elif stat.S_ISDIR(info_.st_mode):
                pending.append(Path(child.path))
            elif stat.S_ISREG(info_.st_mode):
                files[relative] = Path(child.path).read_bytes()
                if info_.st_mode & _OWNER_EXEC:
                    executable.add(relative)
    return Seen(
        path=folder,
        claude_bin=claude_bin,
        timeout_s=timeout_s,
        entries=tuple(sorted(entries)),
        links=MappingProxyType(links),
        executable=frozenset(executable),
        files=MappingProxyType(files),
    )


class FakeValidator:
    """A validator that records what it was handed and answers from a table."""

    def __init__(
        self,
        outcome: FakeOutcome | Callable[[Path], FakeOutcome] = FakeOutcome(),
        raises: BaseException | None = None,
    ) -> None:
        self._outcome = outcome
        self._raises = raises
        self.calls: list[Seen] = []

    def __call__(self, path: Path, claude_bin: str | None, timeout_s: float) -> FakeOutcome:
        self.calls.append(look_at(path, claude_bin, timeout_s))
        if self._raises is not None:
            raise self._raises
        if callable(self._outcome):
            return self._outcome(path)
        return self._outcome
