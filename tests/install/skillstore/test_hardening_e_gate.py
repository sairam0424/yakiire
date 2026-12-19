"""R-6 hardening of the install gate: `--no-scan` must never skip the gate by omission.

Two holes are closed here. A tier value that is not `external` (an unknown spelling such as
"Core" or "core ") must meet the `no_scan_refused_for_tier` refusal, not the override-only ask,
and an override-only ask must be answerable by the new `override` callback alone, never by the
ordinary asker (which is what `--yes` binds to).
"""

import inspect
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.install.skillstore.test_gate import candidate, good_skill, never_loaded
from tests.install.skillstore.test_gate_flow import ScriptedGate, gate_error, named
from tests.install.support import fixtures
from yakiire.install.gate import (
    UNSCANNED_WARNING,
    GatedItem,
    GateOutcome,
    ScanGate,
    gate_all,
    gate_then_apply,
)
from yakiire.install.skillstore.hashroles import strict_folder_hash

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

HASH_B = "b" * 64
ASK_OVERRIDE = GateOutcome(
    "ask",
    "no_scan_requires_approval",
    required={"approval": "override"},
    observed={"source_sha256": HASH_B},
)
ASK_PLAIN = GateOutcome("ask", "needs_a_yes", observed={"source_sha256": HASH_B})
NOT_EXTERNAL = (
    "Core",
    "core ",
    " core",
    "CORE",
    "Domain",
    "always_on",
    "External",
    "EXTERNAL",
    "external ",
    " external",
    "ext",
    "marketplace",
    "unknown",
    "",
)


class Answerer:
    """An asker (or override) that answers a fixed yes or no and records every question."""

    def __init__(self, answer: bool) -> None:
        self.answer = answer
        self.seen: list[tuple[str, str]] = []

    def __call__(self, item: object, outcome: GateOutcome) -> bool:
        self.seen.append((getattr(item, "name", "?"), outcome.reason))
        return self.answer


# --- (a) --no-scan reaches an ask for the tier "external" only --------------------------------


@pytest.mark.parametrize("tier", NOT_EXTERNAL)
def test_no_scan_on_a_tier_value_that_is_not_external_is_refused(tmp_path: Path, tier: str) -> None:
    gate = ScanGate(no_scan=True, load_scanner=never_loaded)
    outcome = gate.decide(candidate(good_skill(tmp_path), tier=tier))
    assert (outcome.decision, outcome.reason) == ("deny", "no_scan_refused_for_tier")
    assert outcome.observed["tier"] == tier
    assert not outcome.requires_override


def test_no_scan_on_the_external_tier_is_still_an_override_only_ask(tmp_path: Path) -> None:
    gate = ScanGate(no_scan=True, load_scanner=never_loaded)
    outcome = gate.decide(candidate(good_skill(tmp_path), tier="external"))
    assert (outcome.decision, outcome.reason) == ("ask", "no_scan_requires_approval")
    assert outcome.requires_override
    assert outcome.warnings == (UNSCANNED_WARNING,)


@pytest.mark.parametrize("tier", ["Core", "core ", ""])
def test_a_yes_never_turns_a_no_scan_on_an_unknown_tier_into_an_install(
    tmp_path: Path, tier: str
) -> None:
    item = named(tmp_path, "one", tier=tier)
    applied: list[str] = []
    asker = Answerer(True)
    error = gate_error(
        lambda: gate_then_apply(
            ScanGate(no_scan=True, load_scanner=never_loaded),
            [item],
            lambda gated: applied.append(gated.candidate.name),
            asker,
        )
    )
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert error.details["reason"] == "no_scan_refused_for_tier"
    assert asker.seen == []
    assert applied == []


# --- (b) an override-only ask is put to `override`, never to the asker -------------------------


@pytest.mark.parametrize("function", [gate_all, gate_then_apply])
def test_override_is_a_keyword_only_parameter_that_defaults_to_none(
    function: Callable[..., object],
) -> None:
    parameter = inspect.signature(function).parameters["override"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is None


def test_the_positional_signatures_are_unchanged() -> None:
    assert list(inspect.signature(gate_all).parameters)[:3] == ["gate", "candidates", "asker"]
    assert list(inspect.signature(gate_then_apply).parameters)[:4] == [
        "gate",
        "candidates",
        "apply",
        "asker",
    ]


def test_gate_all_an_override_only_ask_goes_to_override_and_never_to_the_asker(
    tmp_path: Path,
) -> None:
    asker, override = Answerer(True), Answerer(True)
    gate = ScriptedGate({"a": ASK_OVERRIDE}, [])
    gated = gate_all(gate, [named(tmp_path, "a")], asker, override=override)
    assert asker.seen == []
    assert override.seen == [("a", "no_scan_requires_approval")]
    assert [(g.candidate.name, g.asked, g.source_sha256) for g in gated] == [("a", True, HASH_B)]


def test_gate_all_an_asker_yes_never_answers_an_override_only_ask(tmp_path: Path) -> None:
    asker, override = Answerer(True), Answerer(False)
    gate = ScriptedGate({"a": ASK_OVERRIDE}, [])
    error = gate_error(lambda: gate_all(gate, [named(tmp_path, "a")], asker, override=override))
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert error.details["decision"] == "ask"
    assert error.details["reason"] == "no_scan_requires_approval"
    assert error.details["interactive"] is True
    assert asker.seen == []
    assert override.seen == [("a", "no_scan_requires_approval")]


def test_gate_all_an_override_alone_answers_an_override_only_ask(tmp_path: Path) -> None:
    override = Answerer(True)
    gate = ScriptedGate({"a": ASK_OVERRIDE}, [])
    (gated,) = gate_all(gate, [named(tmp_path, "a")], override=override)
    assert (gated.candidate.name, gated.asked) == ("a", True)


def test_gate_all_an_ordinary_ask_still_goes_to_the_asker_never_to_override(
    tmp_path: Path,
) -> None:
    asker, override = Answerer(True), Answerer(False)
    gate = ScriptedGate({"a": ASK_PLAIN}, [])
    gated = gate_all(gate, [named(tmp_path, "a")], asker, override=override)
    assert asker.seen == [("a", "needs_a_yes")]
    assert override.seen == []
    assert [(g.candidate.name, g.asked) for g in gated] == [("a", True)]


def test_gate_all_an_override_never_answers_an_ordinary_ask(tmp_path: Path) -> None:
    override = Answerer(True)
    gate = ScriptedGate({"a": ASK_PLAIN}, [])
    error = gate_error(lambda: gate_all(gate, [named(tmp_path, "a")], override=override))
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert error.details["interactive"] is False
    assert override.seen == []


def test_gate_all_a_mixed_plan_routes_each_ask_to_its_own_callback(tmp_path: Path) -> None:
    asker, override = Answerer(True), Answerer(True)
    answers = {"a": ASK_OVERRIDE, "b": ASK_PLAIN, "c": GateOutcome("allow", "scanned")}
    gate = ScriptedGate(answers, [])
    items = [named(tmp_path, n) for n in ("a", "b", "c")]
    gated = gate_all(gate, items, asker, override=override)
    assert [(g.candidate.name, g.asked) for g in gated] == [("a", True), ("b", True), ("c", False)]
    assert asker.seen == [("b", "needs_a_yes")]
    assert override.seen == [("a", "no_scan_requires_approval")]


def test_gate_all_a_later_deny_comes_before_an_override_question(tmp_path: Path) -> None:
    asker, override = Answerer(True), Answerer(True)
    answers = {"a": ASK_OVERRIDE, "b": GateOutcome("deny", "do_not_install")}
    items = [named(tmp_path, "a"), named(tmp_path, "b")]
    error = gate_error(lambda: gate_all(ScriptedGate(answers, []), items, asker, override=override))
    assert error.details["item"] == "b"
    assert asker.seen == [] and override.seen == []


def test_gate_then_apply_passes_override_through(tmp_path: Path) -> None:
    applied: list[str] = []

    def apply(gated: GatedItem) -> str:
        applied.append(gated.candidate.name)
        return gated.candidate.name

    asker, override = Answerer(True), Answerer(True)
    gate = ScriptedGate({"a": ASK_OVERRIDE}, [])
    done = gate_then_apply(gate, [named(tmp_path, "a")], apply, asker, override=override)
    assert done == ("a",)
    assert applied == ["a"]
    assert asker.seen == []
    assert override.seen == [("a", "no_scan_requires_approval")]


def test_gate_then_apply_a_declined_override_applies_nothing(tmp_path: Path) -> None:
    applied: list[str] = []
    asker, override = Answerer(True), Answerer(False)
    gate = ScriptedGate({"a": ASK_OVERRIDE}, [])
    error = gate_error(
        lambda: gate_then_apply(
            gate,
            [named(tmp_path, "a")],
            lambda gated: applied.append(gated.candidate.name),
            asker,
            override=override,
        )
    )
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert applied == []
    assert asker.seen == []


# --- the real ScanGate with --no-scan, end to end ---------------------------------------------


def test_a_real_no_scan_on_external_proceeds_on_an_override_with_the_installer_hash(
    tmp_path: Path,
) -> None:
    item = named(tmp_path, "one", tier="external")
    gate = ScanGate(no_scan=True, load_scanner=never_loaded)
    (gated,) = gate_all(gate, [item], Answerer(False), override=Answerer(True))
    assert gated.asked
    assert gated.outcome.warnings == (UNSCANNED_WARNING,)
    assert gated.source_sha256 == strict_folder_hash(item.tree)


def test_a_real_no_scan_on_external_is_refused_when_only_the_asker_says_yes(
    tmp_path: Path,
) -> None:
    item = named(tmp_path, "one", tier="external")
    gate = ScanGate(no_scan=True, load_scanner=never_loaded)
    asker = Answerer(True)
    error = gate_error(lambda: gate_all(gate, [item], asker, override=Answerer(False)))
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert error.details["reason"] == "no_scan_requires_approval"
    assert asker.seen == []
