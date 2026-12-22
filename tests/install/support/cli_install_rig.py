"""The rig of the `yakiire install` tests: the real chain behind the CLI dependencies.

`deps_for(chain, cfg, ...)` builds `InstallCliDeps` whose engine is the real chain (real planner,
real gate path, real directory adapters and recorder over the temp tree) with `cfg` as the base
config of the install chain. The engine is built FROM the `GateChoice` (one home of the gate
answers): `engine_for` copies `choice.asker` and `choice.override` and nothing else. The doubles
are the gate (it records each candidate), the ledger sink of a skipped scan, the withdraw sink,
the sync spawn and the prompt; none of them starts a process. `EscapingAdapter` is an agent
adapter that refuses every op with a chosen typed error, to give one agent a failed outcome.
"""

from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any

from tests.install.support import cli_env
from tests.install.support import cli_world as cw
from tests.install.support import flow_world as flow
from tests.install.support import pure_reconcile as pr
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.cli_ask import GateChoice
from yakiire.install.cli_deps import EngineParts, InstallCliDeps
from yakiire.install.cli_install import build_install_app
from yakiire.install.errors import install_error
from yakiire.install.layers import EffectiveConfig
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentId, InstalledRow, OpResult, PlannedOp

AdaptersFor = Callable[[DirectoryApplier], Mapping[AgentId, AgentAdapter]]


class EscapingAdapter(flow.FlowAdapter):
    """An adapter whose every op fails with the typed error `code` (set on the class below)."""

    code = "E_PATH_ESCAPE"

    def apply(self, op: PlannedOp) -> OpResult:
        raise install_error(self.code, "the target is not inside the scope root", {"reason": "x"})


def failing_adapters(chain: flow.Chain, agent: AgentId, code: str) -> AdaptersFor:
    """The chain's adapters with `agent` replaced by one that fails every op with `code`."""
    failing = type("FailingAdapter", (EscapingAdapter,), {"code": code})

    def adapters_for(applier: DirectoryApplier) -> Mapping[AgentId, AgentAdapter]:
        adapters = dict(chain.adapters_for(applier))
        adapters[agent] = failing(agent, applier, chain.cache)
        return adapters

    return adapters_for


def engine_over(
    chain: flow.Chain,
    cfg: EffectiveConfig | None = None,
    *,
    gate: cw.RecordingGate | None = None,
    skipped: cw.RecordingSkippedGate | None = None,
    adapters_for: AdaptersFor | None = None,
) -> Callable[[Roots, GateChoice], EngineParts]:
    recorded = cw.RecordingGate() if gate is None else gate
    sink = cw.RecordingSkippedGate() if skipped is None else skipped
    config = pr.build_config() if cfg is None else cfg

    def engine_for(roots: Roots, choice: GateChoice) -> EngineParts:
        built = replace(
            flow.deps_of(chain),
            base_cfg=config,
            gate=recorded,
            asker=choice.asker,
            override=choice.override,
            adapters_for=chain.adapters_for if adapters_for is None else adapters_for,
            ctx_for=lambda tokens: chain.ctx(tokens, skipped_gate=sink),
        )
        return EngineParts(built, cw.RecordingWithdraw())

    return engine_for


def deps_for(
    chain: flow.Chain,
    cfg: EffectiveConfig | None = None,
    *,
    gate: cw.RecordingGate | None = None,
    skipped: cw.RecordingSkippedGate | None = None,
    adapters_for: AdaptersFor | None = None,
    **overrides: Any,
) -> InstallCliDeps:
    engine = engine_over(chain, cfg, gate=gate, skipped=skipped, adapters_for=adapters_for)
    return cw.make_deps(chain, skipped=skipped, engine_for=engine, **overrides)


def run_install(deps: InstallCliDeps, *argv: str) -> Any:
    """Run `yakiire install ARGV` through the one-command app in the plain terminal."""
    return cli_env.invoke(build_install_app(deps), argv)


def live(chain: flow.Chain) -> list[InstalledRow]:
    """The rows of the install table that are not removed."""
    return [row for row in chain.state().rows if row.status != "removed"]
