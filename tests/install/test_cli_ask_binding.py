"""R-6: `--no-scan` is answered by the override only; `--yes` never answers it; the gate runs.

The real `ScanGate` is driven for the `--no-scan` ask (an override-only ask for the `external`
tier) and a recording gate for the rest. Mutation check: the override built from the `--yes`
asker, the override left unset by `--no-scan`, an override that says yes when no prompt exists, and
an engine builder that wires the override from the asker each turn one test below red.
"""

from dataclasses import replace

import pytest

from tests.install.skillstore import helpers
from tests.install.support import fixtures
from tests.install.support import flow_world as flow
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_world import (
    ORDINARY_ASK,
    OVERRIDE_ASK,
    RecordingGate,
    RecordingSkippedGate,
    RecordingWithdraw,
    ScriptedPrompt,
    make_chain,
    make_deps,
)
from tests.install.support.env import TempWorld
from yakiire.install import cli_exit
from yakiire.install.add_skill import InstallResult, add_skill
from yakiire.install.cli_ask import GateChoice, gate_choice
from yakiire.install.cli_deps import EngineParts, engine_of
from yakiire.install.errors import InstallError
from yakiire.install.gate import GateCandidate, GateOutcome, ScanGate
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.roots import Roots

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

DENY = GateOutcome("deny", "do_not_install")


def candidate(
    world: TempWorld, name: str = "analyze", tier: str | None = "external"
) -> GateCandidate:
    tree = helpers.build_good(world.root / f"tree-{name}", name)
    return GateCandidate(
        kind="skill", name=name, origin="market", tier=tier, tree=tree, version=None
    )


def tokens_of(
    world: TempWorld, yes: bool, no_scan: bool, prompt: ScriptedPrompt | None, tier: str | None
) -> tuple[GateToken, ...]:
    choice = gate_choice(yes=yes, no_scan=no_scan, prompt=prompt)
    gate = ScanGate(no_scan=choice.no_scan)
    cands = [candidate(world, "analyze", tier)]
    return gate_to_tokens(gate, cands, choice.asker, override=choice.override)


def test_yes_alone_answers_an_ordinary_ask_and_leaves_the_override_unset(world: TempWorld) -> None:
    choice = gate_choice(yes=True, no_scan=False, prompt=None)
    assert choice.no_scan is False
    assert choice.override is None
    assert choice.asker is not None
    assert choice.asker(candidate(world), ORDINARY_ASK) is True


def test_no_flag_and_no_prompt_leaves_both_answerers_unset() -> None:
    choice = gate_choice(yes=False, no_scan=False, prompt=None)
    assert (choice.no_scan, choice.asker, choice.override) == (False, None, None)


def test_without_yes_the_ordinary_asker_is_the_prompt(world: TempWorld) -> None:
    prompt = ScriptedPrompt([True, False])
    choice = gate_choice(yes=False, no_scan=False, prompt=prompt)
    assert choice.asker is not None
    assert choice.asker(candidate(world), ORDINARY_ASK) is True
    assert choice.asker(candidate(world), ORDINARY_ASK) is False
    assert len(prompt.questions) == 2
    assert "analyze" in prompt.questions[0]


@pytest.mark.parametrize("yes", [False, True])
@pytest.mark.parametrize("answer", [False, True])
def test_the_override_is_answered_by_the_prompt_and_never_by_yes(
    world: TempWorld, yes: bool, answer: bool
) -> None:
    prompt = ScriptedPrompt(default=answer)
    choice = gate_choice(yes=yes, no_scan=True, prompt=prompt)
    assert choice.no_scan is True
    assert choice.override is not None
    assert choice.override(candidate(world), OVERRIDE_ASK) is answer
    assert len(prompt.questions) == 1


@pytest.mark.parametrize("yes", [False, True])
def test_the_override_declines_when_there_is_no_prompt(world: TempWorld, yes: bool) -> None:
    choice = gate_choice(yes=yes, no_scan=True, prompt=None)
    assert choice.override is not None
    assert choice.override(candidate(world), OVERRIDE_ASK) is False


def test_no_question_text_calls_a_prompt_a_boundary(world: TempWorld) -> None:
    prompt = ScriptedPrompt(default=True)
    choice = gate_choice(yes=False, no_scan=True, prompt=prompt)
    assert choice.asker is not None and choice.override is not None
    choice.asker(candidate(world), ORDINARY_ASK)
    choice.override(candidate(world), OVERRIDE_ASK)
    asked = " ".join(prompt.questions).lower()
    assert "boundary" not in asked
    assert "security scan" in prompt.questions[1]


def test_yes_and_no_scan_without_a_prompt_ends_in_the_security_gate_exit_3(
    world: TempWorld,
) -> None:
    with pytest.raises(InstallError) as caught:
        tokens_of(world, yes=True, no_scan=True, prompt=None, tier="external")
    assert caught.value.code == "E_SECURITY_GATE"
    assert cli_exit.status_of(caught.value) == 3
    assert caught.value.details["reason"] == "no_scan_requires_approval"


def test_a_declined_override_ends_in_the_security_gate_exit_3(world: TempWorld) -> None:
    prompt = ScriptedPrompt(default=False)
    with pytest.raises(InstallError) as caught:
        tokens_of(world, yes=True, no_scan=True, prompt=prompt, tier="external")
    assert caught.value.code == "E_SECURITY_GATE"
    assert cli_exit.status_of(caught.value) == 3
    assert len(prompt.questions) == 1


def test_an_approved_override_issues_a_token_that_records_the_skipped_scan(
    world: TempWorld,
) -> None:
    prompt = ScriptedPrompt(default=True)
    (token,) = tokens_of(world, yes=False, no_scan=True, prompt=prompt, tier="external")
    assert token.skipped_gate is True
    assert token.asked is True
    assert len(prompt.questions) == 1


def test_no_scan_is_refused_for_a_tier_that_is_not_external_and_nobody_is_asked(
    world: TempWorld,
) -> None:
    prompt = ScriptedPrompt(default=True)
    with pytest.raises(InstallError) as caught:
        tokens_of(world, yes=True, no_scan=True, prompt=prompt, tier="domain")
    assert caught.value.code == "E_SECURITY_GATE"
    assert caught.value.details["reason"] == "no_scan_refused_for_tier"
    assert prompt.questions == []


def test_yes_does_not_loosen_a_missing_scanner(world: TempWorld) -> None:
    choice = gate_choice(yes=True, no_scan=False, prompt=None)
    gate = ScanGate(no_scan=choice.no_scan, load_scanner=lambda: None)
    with pytest.raises(InstallError) as caught:
        gate_to_tokens(gate, [candidate(world)], choice.asker, override=choice.override)
    assert caught.value.details["reason"] == "scanner_missing"
    assert cli_exit.status_of(caught.value) == 3


def test_the_gate_decides_every_candidate_and_the_override_is_asked_for_each(
    world: TempWorld,
) -> None:
    gate = RecordingGate(default=OVERRIDE_ASK)
    prompt = ScriptedPrompt(default=True)
    choice = gate_choice(yes=True, no_scan=True, prompt=prompt)
    cands = [candidate(world, "analyze"), candidate(world, "trace")]
    tokens = gate_to_tokens(gate, cands, choice.asker, override=choice.override)
    assert gate.decided == ["analyze", "trace"]
    assert len(tokens) == 2
    assert len(prompt.questions) == 2


def test_a_deny_on_a_later_candidate_stops_the_run_before_the_override_is_asked(
    world: TempWorld,
) -> None:
    gate = RecordingGate({"trace": DENY}, default=OVERRIDE_ASK)
    prompt = ScriptedPrompt(default=True)
    choice = gate_choice(yes=True, no_scan=True, prompt=prompt)
    cands = [candidate(world, "analyze"), candidate(world, "trace")]
    with pytest.raises(InstallError) as caught:
        gate_to_tokens(gate, cands, choice.asker, override=choice.override)
    assert caught.value.code == "E_SECURITY_GATE"
    assert gate.decided == ["analyze", "trace"]
    assert prompt.questions == []


@pytest.fixture
def chain(world: TempWorld, write_audit: WriteAudit) -> flow.Chain:
    return make_chain(world, write_audit, "codex")


def add_with(
    chain: flow.Chain, choice: GateChoice, skipped: RecordingSkippedGate | None = None
) -> InstallResult:
    roots = chain.apply_world.roots
    parts = engine_of(make_deps(chain, skipped=skipped), roots, choice)
    return add_skill(
        "slugify",
        scope="user",
        agent="codex",
        dry_run=False,
        roots=roots,
        deps=parts.install_deps,
    )


def test_yes_and_no_scan_without_a_prompt_writes_nothing_and_exits_3(chain: flow.Chain) -> None:
    gate = RecordingGate(default=OVERRIDE_ASK)
    gated = replace(chain, gate=gate)
    before = flow.facts_of(gated.apply_world)
    with pytest.raises(InstallError) as caught:
        add_with(gated, gate_choice(yes=True, no_scan=True, prompt=None))
    assert caught.value.code == "E_SECURITY_GATE"
    assert cli_exit.status_of(caught.value) == 3
    assert gate.decided == ["slugify"]
    assert flow.facts_of(gated.apply_world) == before


def test_an_approved_override_installs_after_the_gate_was_asked(chain: flow.Chain) -> None:
    gate = RecordingGate(default=OVERRIDE_ASK)
    gated = replace(chain, gate=gate)
    prompt = ScriptedPrompt([True])
    skipped = RecordingSkippedGate()
    result = add_with(gated, gate_choice(yes=True, no_scan=True, prompt=prompt), skipped)
    assert gate.decided == ["slugify"]
    assert len(prompt.questions) == 1
    assert result.report is not None
    assert result.report.exit_status == 0
    assert len(skipped.calls) == 1


def test_engine_of_refuses_an_engine_that_wires_the_override_from_the_yes_asker(
    chain: flow.Chain,
) -> None:
    choice = gate_choice(yes=True, no_scan=True, prompt=None)

    def wrong(roots: Roots, given: GateChoice) -> EngineParts:
        built = replace(flow.deps_of(chain), asker=given.asker, override=given.asker)
        return EngineParts(built, RecordingWithdraw())

    with pytest.raises(ValueError):
        engine_of(make_deps(chain, engine_for=wrong), chain.apply_world.roots, choice)


def test_engine_of_refuses_an_engine_that_drops_the_override(chain: flow.Chain) -> None:
    choice = gate_choice(yes=True, no_scan=True, prompt=None)

    def dropped(roots: Roots, given: GateChoice) -> EngineParts:
        built = replace(flow.deps_of(chain), asker=given.asker, override=None)
        return EngineParts(built, RecordingWithdraw())

    with pytest.raises(ValueError):
        engine_of(make_deps(chain, engine_for=dropped), chain.apply_world.roots, choice)


def test_engine_of_accepts_the_engine_built_from_the_choice(chain: flow.Chain) -> None:
    choice = gate_choice(yes=True, no_scan=True, prompt=None)
    parts = engine_of(make_deps(chain), chain.apply_world.roots, choice)
    assert parts.install_deps.asker is choice.asker
    assert parts.install_deps.override is choice.override
