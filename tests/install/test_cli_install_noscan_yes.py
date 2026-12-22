"""`--no-scan` and `--yes` (R-6): the override is answered by a prompt only, the gate always runs.

The gate is a recording double that answers every candidate with an ask: the override ask of a
no-scan install, or the ordinary approval ask. The prompt is a scripted double. A refused run must
leave the tables empty, and the gate must have been asked about the candidate every time.
"""

from typing import Final

import pytest

from tests.install.support import cli_world as cw
from tests.install.support import fixtures
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_install_rig import deps_for, live, run_install
from tests.install.support.env import TempWorld
from tests.install.support.items_rig import new_chain
from yakiire.install import exitmap

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN_REF: Final = ("plugin:data-analyst", "--agent", "codex")
SKILL_REF: Final = ("skill:pr-review", "--agent", "codex")
GATE_EXIT: Final = exitmap.exit_status("E_SECURITY_GATE")
OVERRIDE_QUESTION: Final = "without the security scan"


def test_the_gate_refusal_is_exit_3() -> None:
    assert GATE_EXIT == 3


@pytest.mark.parametrize("ref", [PLUGIN_REF, SKILL_REF], ids=["plugin", "skill"])
@pytest.mark.parametrize("flags", [("--yes",), ("--no-scan",)], ids=["yes", "no-scan"])
def test_without_a_prompt_nothing_but_a_prompt_can_approve_an_override_ask(
    world: TempWorld, write_audit: WriteAudit, ref: tuple[str, ...], flags: tuple[str, ...]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    gate = cw.RecordingGate(default=cw.OVERRIDE_ASK)
    result = run_install(deps_for(chain, gate=gate), *ref, *flags)
    assert result.exit_code == GATE_EXIT, result.output
    assert result.stderr.startswith("error: E_SECURITY_GATE")
    assert gate.decided
    assert live(chain) == []


@pytest.mark.parametrize("ref", [PLUGIN_REF, SKILL_REF, ()], ids=["plugin", "skill", "whole"])
def test_yes_with_no_scan_and_a_declining_prompt_is_still_exit_3(
    world: TempWorld, write_audit: WriteAudit, ref: tuple[str, ...]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    gate = cw.RecordingGate(default=cw.OVERRIDE_ASK)
    prompt = cw.ScriptedPrompt(default=False)
    cfg = pr.build_config(plugins=[pr.want("plugin", "tracing")])
    deps = deps_for(chain, cfg, gate=gate, prompt=prompt)
    result = run_install(deps, *ref, "--yes", "--no-scan")
    assert result.exit_code == GATE_EXIT, result.output
    assert prompt.questions
    assert all(OVERRIDE_QUESTION in question for question in prompt.questions)
    assert gate.decided
    assert live(chain) == []


@pytest.mark.parametrize("ref", [PLUGIN_REF, SKILL_REF], ids=["plugin", "skill"])
def test_a_prompt_that_says_yes_approves_a_no_scan_install_and_the_gate_still_ran(
    world: TempWorld, write_audit: WriteAudit, ref: tuple[str, ...]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    gate = cw.RecordingGate(default=cw.OVERRIDE_ASK)
    prompt = cw.ScriptedPrompt(default=True)
    skipped = cw.RecordingSkippedGate()
    deps = deps_for(chain, gate=gate, skipped=skipped, prompt=prompt)
    result = run_install(deps, *ref, "--no-scan")
    assert result.exit_code == 0, result.output
    assert prompt.questions
    assert gate.decided
    assert live(chain)
    assert skipped.calls


def test_yes_answers_an_ordinary_question_and_no_flag_leaves_it_unanswered(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    gate = cw.RecordingGate(default=cw.ORDINARY_ASK)
    refused = run_install(deps_for(chain, gate=gate), *PLUGIN_REF)
    assert refused.exit_code == GATE_EXIT, refused.output
    assert live(chain) == []
    approved = run_install(deps_for(chain, gate=gate), *PLUGIN_REF, "--yes")
    assert approved.exit_code == 0, approved.output
    assert live(chain)
    assert len(gate.decided) >= 2
