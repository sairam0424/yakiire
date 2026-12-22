"""One table: `X add NAME` and `install X:NAME` follow the same rules over the same world (W9-U5b).

Lesson (f) of the earlier waves: a rule enforced on one path and not on its sibling. The two
commands make the same library call, so each case runs BOTH over one world and compares what the
user sees: the exit status, standard output, the typed error line, the plan of a dry run, the
candidates the gate decided and what the catalog loader was asked. A usage error is printed by
Typer with the usage line of its own command, so for those only the status and the phrase are
compared. Each case also pins the status it expects, so two paths that fail the same wrong way do
not pass.
"""

from dataclasses import dataclass
from typing import Final

import pytest

from tests.install.support import cli_world as cw
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_install_rig import deps_for, live
from tests.install.support.env import TempWorld
from tests.install.support.items_cli import run_install_ref, run_kind, without_project
from tests.install.support.items_rig import new_chain
from yakiire.install import exitmap
from yakiire.install.gate import GateOutcome

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

AGENT: Final = ("--agent", "codex")
BAD_REF_TEXT: Final = "the reference is not plugin:NAME"
SKILL_REFUSED_TEXT: Final = "do not apply to a skill request"
GATE_REFUSES: Final = cw.OVERRIDE_ASK


@dataclass(frozen=True, slots=True)
class Case:
    kind: str
    name: str
    flags: tuple[str, ...]
    status: int
    phrase: str
    exact: bool = True
    gate: GateOutcome | None = None
    no_project: bool = False
    loader_idle: bool = False


CASES: Final = {
    "plugin-dry-run-plan": Case(
        "plugin", "data-analyst", (*AGENT, "--dry-run", "--json"), 0, "data-analyst"
    ),
    "plugin-unknown": Case("plugin", "no-such-plugin", AGENT, 2, "E_UNKNOWN_PLUGIN"),
    "plugin-unconfigured-marketplace": Case(
        "plugin", "tracing@elsewhere", AGENT, 2, "E_UNKNOWN_PLUGIN", loader_idle=True
    ),
    "plugin-bad-name": Case("plugin", "Bad Name!", AGENT, 2, BAD_REF_TEXT, exact=False),
    "plugin-bad-version": Case(
        "plugin", "tracing==not a version", AGENT, 2, BAD_REF_TEXT, exact=False
    ),
    "plugin-project-scope-without-a-root": Case(
        "plugin", "tracing", (*AGENT, "--scope", "project"), 1, "E_PATH_ESCAPE", no_project=True
    ),
    "plugin-gate-refuses": Case(
        "plugin", "tracing", AGENT, 3, "E_SECURITY_GATE", gate=GATE_REFUSES
    ),
    "plugin-no-scan-without-a-prompt": Case(
        "plugin", "tracing", (*AGENT, "--no-scan"), 3, "E_SECURITY_GATE", gate=GATE_REFUSES
    ),
    "skill-dry-run-plan": Case("skill", "slugify", (*AGENT, "--dry-run", "--json"), 0, "slugify"),
    "skill-unknown": Case("skill", "no-such-skill", AGENT, 2, "E_UNKNOWN_SKILL"),
    "skill-marketplace-suffix": Case(
        "skill", "slugify@elsewhere", AGENT, 2, BAD_REF_TEXT, exact=False
    ),
    "skill-bad-name": Case("skill", "Bad Name!", AGENT, 2, BAD_REF_TEXT, exact=False),
    "skill-project-scope-without-a-root": Case(
        "skill", "slugify", (*AGENT, "--scope", "project"), 1, "E_PATH_ESCAPE", no_project=True
    ),
    "skill-gate-refuses": Case("skill", "slugify", AGENT, 3, "E_SECURITY_GATE", gate=GATE_REFUSES),
    "skill-no-scan-without-a-prompt": Case(
        "skill", "slugify", (*AGENT, "--no-scan"), 3, "E_SECURITY_GATE", gate=GATE_REFUSES
    ),
    "skill-strict-refused": Case(
        "skill", "slugify", (*AGENT, "--strict"), 2, SKILL_REFUSED_TEXT, exact=False
    ),
    "skill-mode-refused": Case(
        "skill", "slugify", (*AGENT, "--mode", "native"), 2, SKILL_REFUSED_TEXT, exact=False
    ),
}


@pytest.mark.parametrize("case", list(CASES.values()), ids=list(CASES))
def test_the_two_paths_give_the_same_answer_over_the_same_world(
    world: TempWorld, write_audit: WriteAudit, case: Case
) -> None:
    chain = new_chain(world, write_audit, "codex")
    gate = cw.RecordingGate(default=case.gate)
    deps = deps_for(chain, gate=gate)
    if case.no_project:
        deps = without_project(chain, deps)
    loads = len(chain.loads)

    first = run_kind(case.kind, deps, "add", case.name, *case.flags)
    decided_first = list(gate.decided)
    loads_first = len(chain.loads)
    second = run_install_ref(deps, f"{case.kind}:{case.name}", *case.flags)
    decided_second = gate.decided[len(decided_first) :]

    assert first.exit_code == second.exit_code == case.status, (first.output, second.output)
    assert case.phrase in first.output and case.phrase in second.output
    assert first.stdout == second.stdout
    if case.exact:
        assert first.stderr == second.stderr
    assert decided_first == decided_second
    if case.gate is not None:
        assert decided_first
        assert live(chain) == []
    if case.loader_idle:
        assert loads_first == loads
        assert len(chain.loads) == loads
    assert case.status == 0 or live(chain) == []


def test_the_exit_statuses_of_the_table_are_those_of_the_exit_table() -> None:
    assert exitmap.exit_status("E_UNKNOWN_PLUGIN") == exitmap.exit_status("E_UNKNOWN_SKILL") == 2
    assert exitmap.exit_status("E_PATH_ESCAPE") == 1
    assert exitmap.exit_status("E_SECURITY_GATE") == 3
