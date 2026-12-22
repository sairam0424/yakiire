"""The CLI dependencies of a test, built from the isolated world, with doubles that start nothing.

`make_deps(chain, **overrides)` returns an `InstallCliDeps` over a `flow_world.Chain` (the real
planner, the real apply path and the real directory adapters over the temp tree). The doubles are
the seams the dependencies offer:

* `RecordingSpawn` notes each sync it is asked for and starts nothing;
* `RecordingExec` is the exec function: it records the program, argv and environment and raises
  `ExecSentinel`, a `BaseException`, so no `except Exception` swallows it and the test run is
  never replaced;
* `ScriptedPrompt` answers from a script and records each question;
* `RecordingGate` is an `InstallGate` that records each candidate and answers from a table.

The engine is built FROM the `GateChoice` (the one home of the gate answers): `engine_for` copies
`choice.asker` and `choice.override` into the `InstallDeps` and nothing else.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, NoReturn

from tests.install.support import apply_world as aw
from tests.install.support import flow_world as flow
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner
from yakiire.core.clock import FixedClock
from yakiire.install.cli_ask import GateChoice
from yakiire.install.cli_deps import (
    ConfigBundle,
    EngineParts,
    InstallCliDeps,
    SyncSpawnRequest,
)
from yakiire.install.gate import CandidateLike, GateOutcome, installer_source_hash
from yakiire.install.roots import Roots
from yakiire.install.runner import CommandRunner
from yakiire.install.seam import AgentId

OVERRIDE_ASK = GateOutcome(
    "ask",
    "no_scan_requires_approval",
    required={"approval": "override"},
    observed={"gate": "skipped"},
)
ORDINARY_ASK = GateOutcome(
    "ask", "approval_required", required={"approval": "approve"}, observed={}
)
FIXED_NOW_MS = 1_800_000_000_000


class ExecSentinel(BaseException):
    """What the exec double raises: the process "was replaced", the test run was not."""


@dataclass(frozen=True, slots=True)
class ExecCall:
    program: str
    argv: tuple[str, ...]
    env: Mapping[str, str]


class RecordingExec:
    """The `ExecFunction` of a test: it records the call and stops the run with the sentinel."""

    def __init__(self) -> None:
        self.calls: list[ExecCall] = []

    def __call__(self, program: str, argv: list[str], env: dict[str, str]) -> NoReturn:
        self.calls.append(ExecCall(program, tuple(argv), MappingProxyType(dict(env))))
        raise ExecSentinel(program)


class RecordingSpawn:
    """The `SyncSpawn` of a test: it notes the request and starts no process."""

    def __init__(self) -> None:
        self.requests: list[SyncSpawnRequest] = []

    def __call__(self, request: SyncSpawnRequest) -> None:
        self.requests.append(request)


class ScriptedPrompt:
    """A prompt that answers `answers` in order (then `default`) and records each question."""

    def __init__(self, answers: Sequence[bool] = (), *, default: bool = False) -> None:
        self._answers = list(answers)
        self._default = default
        self.questions: list[str] = []

    def __call__(self, question: str) -> bool:
        self.questions.append(question)
        return self._answers.pop(0) if self._answers else self._default


class RecordingGate:
    """An InstallGate that records each candidate and answers from a table by item name."""

    def __init__(
        self,
        answers: Mapping[str, GateOutcome] | None = None,
        *,
        default: GateOutcome | None = None,
    ) -> None:
        self.answers = dict(answers or {})
        self.default = default
        self.decided: list[str] = []

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        self.decided.append(candidate.name)
        answer = self.answers.get(candidate.name, self.default)
        if answer is not None:
            return answer
        return GateOutcome("allow", "scanned", scanned_hash=installer_source_hash(candidate))


class RecordingSkippedGate:
    """The skipped-gate ledger sink of a run: it records the fields of each `--no-scan` install."""

    def __init__(self) -> None:
        self.calls: list[Mapping[str, object]] = []

    def __call__(self, **fields: object) -> None:
        self.calls.append(MappingProxyType(dict(fields)))


class RecordingWithdraw:
    """A withdraw sink that records each withdrawal."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def withdraw(
        self,
        subject_key: str,
        source_sha256: str,
        tier: str | None,
        actor: str,
        *,
        agent: str | None = None,
    ) -> None:
        self.calls.append((subject_key, source_sha256))


def make_chain(world: TempWorld, audit: WriteAudit, *agents: AgentId) -> flow.Chain:
    """The real chain of a test over the acme catalog, for the given agents."""
    apply_world = aw.build_apply_world(world, audit)
    return flow.build_chain(apply_world, *(agents or ("codex",)))


def make_deps(
    chain: flow.Chain, *, skipped: RecordingSkippedGate | None = None, **overrides: Any
) -> InstallCliDeps:
    """Dependencies over `chain`; `overrides` replace any field of `InstallCliDeps`.

    `skipped` is the ledger sink of an install whose scan was skipped (the apply path refuses a
    `--no-scan` install that has none); a test that reads what it recorded passes its own.
    """
    sink = skipped if skipped is not None else RecordingSkippedGate()

    def roots_for(home: Path | None, cwd: Path | None) -> Roots:
        return chain.apply_world.roots

    def config_for(roots: Roots, environ: Mapping[str, str]) -> ConfigBundle:
        return ConfigBundle((), pr.build_config(), chain.load)

    def engine_for(roots: Roots, choice: GateChoice) -> EngineParts:
        built = replace(
            flow.deps_of(chain),
            asker=choice.asker,
            override=choice.override,
            ctx_for=lambda tokens: chain.ctx(tokens, skipped_gate=sink),
        )
        return EngineParts(built, RecordingWithdraw())

    def runner_for(roots: Roots) -> CommandRunner:
        return FakeRunner()

    base = InstallCliDeps(
        environ=lambda: MappingProxyType({}),
        roots_for=roots_for,
        config_for=config_for,
        engine_for=engine_for,
        runner_for=runner_for,
        prompt=None,
        spawn=RecordingSpawn(),
        exec_fn=RecordingExec(),
        clock=FixedClock(FIXED_NOW_MS),
    )
    return replace(base, **overrides)
