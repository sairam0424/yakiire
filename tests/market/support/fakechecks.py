"""Fake checks, a lock probe and a bare context for the engine tests (test code only).

- `FakeCheck(id, findings, sleep_s=0, raises=None)` is a check that answers from a table: it
  returns the findings it was given, after sleeping and unless it was told to raise. It records the
  context and the thread of every run, so a test can see what the engine handed it and where.
- `LockProbe` counts how many threads are inside it at the same moment. `probe_ports(probe)` builds
  `Ports` whose hasher, inspector and scanner each visit the probe on every call, and
  `ProbeCheck` is a check that calls all of them through the ports of its context. Run behind the
  engine's shared lock, `probe.max_inside` stays at 1; run without it, several threads overlap.
- `make_context(**changes)` is a `CheckContext` with nothing in it, for tests that call a fake
  check directly.

A path that is not in a table is a mistake in the test, so the fakes of `fakes.py` raise; the
probe ports answer the same fixed values for every path, since the probe only watches the threads.
"""

import threading
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from tests.market.support import fakes
from yakiire.market import config_model
from yakiire.market.ci_model import (
    CheckContext,
    CiEvent,
    CiOptions,
    ClaudeMode,
    RetiredLoad,
)
from yakiire.market.models import Tier
from yakiire.market.ports import LintCounts, Ports, ScanVerdict, SkillDoc, TreeManifestLike
from yakiire.market.report import CheckFinding

HEAD_SHA: Final = "9f3c1d2" + "0" * 33
CLOCK_TIME: Final = datetime(2026, 12, 20, tzinfo=UTC)
PROBE_HOLD_S: Final = 0.02
PROBE_SKILL: Final = SkillDoc(name="probe", description="probe", when_to_use=None, lines=1)


class FakeCheck:
    """A check that returns the findings it was given and records how it was run."""

    def __init__(
        self,
        id: str,
        findings: Sequence[CheckFinding] = (),
        sleep_s: float = 0,
        raises: BaseException | None = None,
    ) -> None:
        self._id = id
        self._findings = tuple(findings)
        self._sleep_s = sleep_s
        self._raises = raises
        self.contexts: list[CheckContext] = []
        self.threads: list[str] = []

    @property
    def id(self) -> str:
        return self._id

    @property
    def name(self) -> str:
        return f"fake {self._id}"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        self.contexts.append(ctx)
        self.threads.append(threading.current_thread().name)
        if self._sleep_s:
            time.sleep(self._sleep_s)
        if self._raises is not None:
            raise self._raises
        return self._findings


class LockProbe:
    """Counts the threads inside `visit` at the same time, and records who came and where."""

    def __init__(self, hold_s: float = PROBE_HOLD_S) -> None:
        self._hold_s = hold_s
        self._guard = threading.Lock()
        self._inside = 0
        self.max_inside = 0
        self.visits: list[tuple[str, str]] = []

    def visit(self, port: str) -> None:
        with self._guard:
            self._inside += 1
            self.max_inside = max(self.max_inside, self._inside)
            self.visits.append((port, threading.current_thread().name))
        time.sleep(self._hold_s)
        with self._guard:
            self._inside -= 1


class _ProbeHasher:
    def __init__(self, probe: LockProbe) -> None:
        self._probe = probe

    def manifest(self, path: Path, *, budget_bytes: int | None = None) -> TreeManifestLike:
        self._probe.visit("hasher")
        return fakes.manifest_of({})


class _ProbeInspector:
    def __init__(self, probe: LockProbe) -> None:
        self._probe = probe

    def inspect(self, d: Path) -> SkillDoc:
        self._probe.visit("inspector.inspect")
        return PROBE_SKILL

    def lint(self, d: Path, tier: Tier) -> LintCounts:
        self._probe.visit("inspector.lint")
        return fakes.CLEAN_LINT


class _ProbeScanner:
    def __init__(self, probe: LockProbe) -> None:
        self._probe = probe

    def scan(self, d: Path) -> ScanVerdict:
        self._probe.visit("scanner")
        return fakes.SAFE_VERDICT


def probe_ports(probe: LockProbe) -> Ports:
    """Ports whose hasher, inspector and scanner visit `probe` on every call; no git."""
    return Ports(
        hasher=_ProbeHasher(probe),
        inspector=_ProbeInspector(probe),
        scanner=_ProbeScanner(probe),
        git=None,
        clock=lambda: CLOCK_TIME,
    )


class ProbeCheck:
    """A check that calls every probed port `rounds` times through the ports of its context."""

    def __init__(self, id: str, rounds: int = 1) -> None:
        self._id = id
        self._rounds = rounds

    @property
    def id(self) -> str:
        return self._id

    @property
    def name(self) -> str:
        return f"probe {self._id}"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        for _ in range(self._rounds):
            ctx.ports.hasher.manifest(ctx.root)
            ctx.ports.inspector.inspect(ctx.root)
            ctx.ports.inspector.lint(ctx.root, Tier.CORE)
            ctx.ports.scanner.scan(ctx.root)
        return ()


def make_context(**changes: Any) -> CheckContext:
    """A context with no plugins, no base and fakes for the ports; `changes` replace fields."""
    fields: dict[str, Any] = {
        "root": Path("."),
        "cfg": config_model.DEFAULT_CONFIG,
        "head_cfg": config_model.DEFAULT_CONFIG,
        "base": None,
        "head": "HEAD",
        "head_sha": HEAD_SHA,
        "event": CiEvent.PULL_REQUEST,
        "pr": None,
        "ports": Ports(
            hasher=fakes.FakeHasher({}),
            inspector=fakes.FakeInspector({}),
            scanner=fakes.FakeScanner({}),
            git=None,
            clock=lambda: CLOCK_TIME,
        ),
        "github": None,
        "options": CiOptions(),
        "claude_validate": ClaudeMode.AUTO,
        "claude_bin": None,
        "plugins": (),
        "selected": (),
        "changes": (),
        "diff_paths": (),
        "base_view": None,
        "areas": {},
        "retired": RetiredLoad((), None),
        "base_retired": None,
    }
    return CheckContext(**{**fields, **changes})
