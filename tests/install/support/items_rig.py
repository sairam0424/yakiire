"""The rig of the run_items tests: the real chain, a recording gate and a recording withdraw sink.

`rig_over(chain, cfg)` builds the `InstallDeps` of the real chain (real planner, real apply path,
real directory adapters, real recorder) with `cfg` as the base config, the gate and the answerers
of a `GateChoice` (the one home of the gate answers), and an apply context that carries the ledger
sink of a skipped scan. `live_rows` reads the rows of the install table that are not removed.
"""

from dataclasses import dataclass, replace

from tests.install.support import cli_world as cw
from tests.install.support import flow_world as flow
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from yakiire.install.add_skill import InstallDeps
from yakiire.install.cli_ask import GateChoice, gate_choice
from yakiire.install.cli_deps import EngineParts
from yakiire.install.frozen import LockSnapshot
from yakiire.install.layers import EffectiveConfig
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentId, InstalledRow, LockVerifier


@dataclass(frozen=True, slots=True)
class ItemsRig:
    """The deps of one run and the doubles inside them."""

    chain: flow.Chain
    deps: InstallDeps
    engine: EngineParts
    choice: GateChoice
    gate: cw.RecordingGate
    skipped: cw.RecordingSkippedGate
    withdraw: cw.RecordingWithdraw

    @property
    def roots(self) -> Roots:
        return self.chain.apply_world.roots


def new_chain(world: TempWorld, audit: WriteAudit, *agents: AgentId) -> flow.Chain:
    return cw.make_chain(world, audit, *agents)


def rig_over(
    chain: flow.Chain,
    cfg: EffectiveConfig,
    *,
    choice: GateChoice | None = None,
    gate: cw.RecordingGate | None = None,
    lock: LockSnapshot | None = None,
    skills_lock: LockVerifier | None = None,
) -> ItemsRig:
    picked = gate_choice(yes=False, no_scan=False, prompt=None) if choice is None else choice
    recording = cw.RecordingGate() if gate is None else gate
    skipped = cw.RecordingSkippedGate()
    withdraw = cw.RecordingWithdraw()
    deps = replace(
        flow.deps_of(chain),
        base_cfg=cfg,
        gate=recording,
        asker=picked.asker,
        override=picked.override,
        ctx_for=lambda tokens: chain.ctx(tokens, skipped_gate=skipped),
    )
    engine = EngineParts(deps, withdraw, lock, skills_lock)
    return ItemsRig(chain, deps, engine, picked, recording, skipped, withdraw)


def live_rows(rig: ItemsRig) -> list[InstalledRow]:
    return [row for row in rig.chain.state().rows if row.status != "removed"]
