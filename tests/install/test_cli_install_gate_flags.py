"""Pins of `yakiire install` found open by the verifier of unit U5a (fix round 2).

Each test fails against one named mutant of `cli_install.py`:

* `--yes` alone must never turn the scan off: the `GateChoice` that the engine is built from and
  the `PlanOptions` of the planner carry `no_scan` only when `--no-scan` was given (mutant:
  `gate_choice(no_scan=flags.no_scan or flags.yes)`), and `--no-scan` does carry it;
* `--prune` with `--agent` is refused by the command itself with its fixed usage text, not by the
  library's ValueError that would print as an internal error (mutant: the refusal deleted);
* `--scope` other than the default without a REF is refused, not dropped: the whole configuration
  is reconciled with no scope of its own (mutant: the refusal deleted).

Every CliRunner call runs in a plain terminal (`cli_env`, through `run_install`).
"""

from dataclasses import dataclass, replace
from typing import Any, Final

import pytest

from tests.install.support import cli_world as cw
from tests.install.support import fixtures
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_env import flat_text
from tests.install.support.cli_install_rig import deps_for, live, run_install
from tests.install.support.env import TempWorld
from tests.install.support.flow_world import Chain
from tests.install.support.items_rig import new_chain
from yakiire.install import run_items
from yakiire.install.cli_ask import GateChoice
from yakiire.install.cli_deps import EngineParts, InstallCliDeps
from yakiire.install.reconcile import plan_reconcile
from yakiire.install.roots import Roots
from yakiire.install.seam import PlanOptions

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

KINDS: Final = {
    "plugin": ("plugin:data-analyst", "--agent", "codex"),
    "skill": ("skill:pr-review", "--agent", "codex"),
    "whole": (),
}
PLANS_THROUGH_RUN_ITEMS: Final = frozenset({"plugin", "whole"})
PLAN_OPTIONS_ARGUMENT: Final = 4


@dataclass(frozen=True, slots=True)
class Seen:
    """What one run showed: its result, the choices the engine was built from, the doubles."""

    result: Any
    chain: Chain
    gate: cw.RecordingGate
    skipped: cw.RecordingSkippedGate
    prompt: cw.ScriptedPrompt
    choices: list[GateChoice]
    options: list[PlanOptions]


def recording(deps: InstallCliDeps, choices: list[GateChoice]) -> InstallCliDeps:
    """The dependencies, with the `GateChoice` of each engine build recorded."""
    inner = deps.engine_for

    def engine_for(roots: Roots, choice: GateChoice) -> EngineParts:
        choices.append(choice)
        return inner(roots, choice)

    return replace(deps, engine_for=engine_for)


def plan_options_seen(monkeypatch: pytest.MonkeyPatch) -> list[PlanOptions]:
    """The `PlanOptions` of every `plan_reconcile` call that goes through `run_items`."""
    seen: list[PlanOptions] = []
    real = plan_reconcile

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.append(args[PLAN_OPTIONS_ARGUMENT])
        return real(*args, **kwargs)

    monkeypatch.setattr(run_items, "plan_reconcile", spy)
    return seen


def run_recorded(
    world: TempWorld,
    write_audit: WriteAudit,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    *flags: str,
    ask: Any = None,
) -> Seen:
    chain = new_chain(world, write_audit, "codex")
    gate = cw.RecordingGate(default=ask)
    skipped = cw.RecordingSkippedGate()
    prompt = cw.ScriptedPrompt(default=True)
    choices: list[GateChoice] = []
    options = plan_options_seen(monkeypatch)
    cfg = pr.build_config(plugins=[pr.want("plugin", "tracing")])
    deps = recording(deps_for(chain, cfg, gate=gate, skipped=skipped, prompt=prompt), choices)
    result = run_install(deps, *KINDS[kind], *flags)
    return Seen(result, chain, gate, skipped, prompt, choices, options)


@pytest.mark.parametrize("flags", [(), ("--yes",)], ids=["no-flags", "yes"])
@pytest.mark.parametrize("kind", list(KINDS))
def test_the_scan_stays_on_without_no_scan_also_with_yes(
    world: TempWorld,
    write_audit: WriteAudit,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    flags: tuple[str, ...],
) -> None:
    seen = run_recorded(world, write_audit, monkeypatch, kind, *flags)
    assert seen.result.exit_code == 0, seen.result.output
    assert live(seen.chain)
    assert seen.gate.decided
    assert seen.choices
    assert all(not choice.no_scan and choice.override is None for choice in seen.choices)
    assert seen.skipped.calls == []
    if kind in PLANS_THROUGH_RUN_ITEMS:
        assert seen.options
        assert all(not options.no_scan for options in seen.options)


@pytest.mark.parametrize(
    "flags", [("--no-scan",), ("--yes", "--no-scan")], ids=["no-scan", "yes-and-no-scan"]
)
@pytest.mark.parametrize("kind", list(KINDS))
def test_no_scan_reaches_the_choice_and_the_planner_and_the_gate_still_decides(
    world: TempWorld,
    write_audit: WriteAudit,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    flags: tuple[str, ...],
) -> None:
    seen = run_recorded(world, write_audit, monkeypatch, kind, *flags, ask=cw.OVERRIDE_ASK)
    assert seen.result.exit_code == 0, seen.result.output
    assert seen.gate.decided
    assert seen.prompt.questions
    assert seen.choices
    assert all(choice.no_scan and choice.override is not None for choice in seen.choices)
    if kind in PLANS_THROUGH_RUN_ITEMS:
        assert seen.options
        assert all(options.no_scan for options in seen.options)


def whole_config() -> Any:
    return pr.build_config(plugins=[pr.want("plugin", name) for name in ("tracing", "misc-utils")])


def test_prune_with_agent_is_refused_by_the_command_with_its_own_text(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain, whole_config()), "--prune", "--agent", "codex")
    assert result.exit_code == 2
    assert "cannot be combined with --agent" in flat_text(result.output)
    assert "internal error" not in result.output
    assert live(chain) == []


def test_scope_without_a_ref_is_refused_and_the_default_scope_is_not(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain, whole_config())
    refused = run_install(deps, "--scope", "project")
    assert refused.exit_code == 2
    assert "applies only to a run with references" in refused.output
    assert "internal error" not in refused.output
    assert live(chain) == []
    explicit = run_install(deps, "--scope", "user", "--dry-run")
    assert explicit.exit_code == 2
    assert "applies only to a run with references" in explicit.output
    assert "internal error" not in explicit.output
    assert live(chain) == []
    default = run_install(deps, "--dry-run")
    assert default.exit_code == 0, default.output
    assert live(chain) == []
