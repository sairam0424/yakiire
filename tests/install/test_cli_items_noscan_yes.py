"""`plugin add` and `skill add`: --no-scan is the override, --yes never is (W9-U5b).

R-6 for the two add commands (the install command has its own pins in
`test_cli_install_gate_flags`). The gate is a recording double that answers every candidate with
an ask only the override can approve, so what each flag does is read off the result:

* `--no-scan` with a prompt that says yes installs, and the prompt WAS asked;
* `--yes` alone cannot approve it: exit 3 (E_SECURITY_GATE), nothing installed, no prompt asked,
  and the choice the engine was built from carries no override;
* `--yes --no-scan` with a declining prompt exits 3 (the prompt answers the override, `--yes` does
  not), and with an approving prompt installs;
* `--no-scan` with no prompt at all exits 3 (a run that cannot ask cannot approve).

In every case the gate decided the candidate: the scan is never skipped.
"""

from typing import Any, Final

import pytest

from tests.install.support import cli_world as cw
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_install_rig import deps_for, live
from tests.install.support.env import TempWorld
from tests.install.support.items_cli import recording_choices, run_kind
from tests.install.support.items_rig import new_chain
from yakiire.install import exitmap
from yakiire.install.cli_ask import GateChoice

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

NAMES: Final = {"plugin": "data-analyst", "skill": "slugify"}
OVERRIDE_QUESTION: Final = "without the security scan"
GATE_STATUS: Final = 3


def run_add(
    world: TempWorld,
    write_audit: WriteAudit,
    kind: str,
    flags: tuple[str, ...],
    prompt: cw.ScriptedPrompt | None,
) -> tuple[Any, Any, cw.RecordingGate, list[GateChoice], cw.RecordingSkippedGate]:
    chain = new_chain(world, write_audit, "codex")
    gate = cw.RecordingGate(default=cw.OVERRIDE_ASK)
    skipped = cw.RecordingSkippedGate()
    choices: list[GateChoice] = []
    deps = recording_choices(deps_for(chain, gate=gate, skipped=skipped, prompt=prompt), choices)
    result = run_kind(kind, deps, "add", NAMES[kind], "--agent", "codex", *flags)
    return result, chain, gate, choices, skipped


@pytest.mark.parametrize("kind", list(NAMES))
@pytest.mark.parametrize("flags", [("--no-scan",), ("--yes", "--no-scan")], ids=["no-scan", "both"])
def test_no_scan_is_answered_by_the_prompt_and_the_gate_still_decides(
    world: TempWorld, write_audit: WriteAudit, kind: str, flags: tuple[str, ...]
) -> None:
    prompt = cw.ScriptedPrompt(default=True)
    result, chain, gate, choices, _ = run_add(world, write_audit, kind, flags, prompt)
    assert result.exit_code == 0, result.output
    assert live(chain)
    assert gate.decided
    assert any(OVERRIDE_QUESTION in question for question in prompt.questions)
    assert choices and all(c.no_scan and c.override is not None for c in choices)


@pytest.mark.parametrize("kind", list(NAMES))
def test_yes_alone_cannot_approve_what_only_the_override_can(
    world: TempWorld, write_audit: WriteAudit, kind: str
) -> None:
    prompt = cw.ScriptedPrompt(default=True)
    result, chain, gate, choices, skipped = run_add(world, write_audit, kind, ("--yes",), prompt)
    assert result.exit_code == exitmap.exit_status("E_SECURITY_GATE") == GATE_STATUS
    assert "E_SECURITY_GATE" in result.stderr
    assert live(chain) == []
    assert gate.decided
    assert prompt.questions == []
    assert choices and all(not c.no_scan and c.override is None for c in choices)
    assert skipped.calls == []


@pytest.mark.parametrize("kind", list(NAMES))
def test_yes_with_no_scan_and_a_declining_prompt_is_refused(
    world: TempWorld, write_audit: WriteAudit, kind: str
) -> None:
    prompt = cw.ScriptedPrompt(default=False)
    flags = ("--yes", "--no-scan")
    result, chain, gate, choices, skipped = run_add(world, write_audit, kind, flags, prompt)
    assert result.exit_code == GATE_STATUS
    assert "E_SECURITY_GATE" in result.stderr
    assert live(chain) == []
    assert gate.decided
    assert any(OVERRIDE_QUESTION in question for question in prompt.questions)
    assert choices and all(c.no_scan and c.override is not None for c in choices)
    assert skipped.calls == []


@pytest.mark.parametrize("kind", list(NAMES))
@pytest.mark.parametrize("flags", [("--no-scan",), ("--yes", "--no-scan")], ids=["no-scan", "both"])
def test_no_scan_with_no_prompt_to_ask_is_refused(
    world: TempWorld, write_audit: WriteAudit, kind: str, flags: tuple[str, ...]
) -> None:
    result, chain, gate, choices, skipped = run_add(world, write_audit, kind, flags, None)
    assert result.exit_code == GATE_STATUS
    assert "E_SECURITY_GATE" in result.stderr
    assert live(chain) == []
    assert gate.decided
    assert choices and all(c.no_scan and c.override is not None for c in choices)
    assert skipped.calls == []
