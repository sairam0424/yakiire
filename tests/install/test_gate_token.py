"""The gate token (S03 D-1 option 2): it is issued by `gate_to_tokens` only, after the gate ran.

The gate is a recording double wherever a test is about the token's own rules; the real `ScanGate`
is driven for the `--no-scan` ask, because that one is answered by `override` and nobody else.
"""

import dataclasses
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.install.skillstore import helpers
from tests.install.support import fixtures
from yakiire.install.errors import InstallError
from yakiire.install.gate import (
    CandidateLike,
    GateCandidate,
    GatedItem,
    GateOutcome,
    ScanGate,
)
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.seam import ItemKind
from yakiire.install.skillstore.hashroles import strict_folder_hash

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

OVERRIDE_ASK = GateOutcome(
    "ask",
    "no_scan_requires_approval",
    required={"approval": "override"},
    observed={"gate": "skipped"},
)


class RecordingGate:
    """An InstallGate that answers from a table by item name and records each call."""

    def __init__(self, answers: dict[str, GateOutcome] | None = None) -> None:
        self.answers = answers or {}
        self.decided: list[str] = []

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        name = candidate.name
        self.decided.append(name)
        answer = self.answers.get(name)
        if answer is not None:
            return answer
        tree = candidate.tree
        return GateOutcome("allow", "scanned", scanned_hash=strict_folder_hash(tree))


def never_loaded() -> None:
    raise AssertionError("the scanner was loaded")


def skill_candidate(
    tmp_path: Path, name: str, *, kind: ItemKind = "skill", tier: str | None = "domain"
) -> GateCandidate:
    tree = helpers.build_good(tmp_path / "work", name)
    return GateCandidate(kind=kind, name=name, origin="market", tier=tier, tree=tree, version=None)


def gated_item(tmp_path: Path) -> GatedItem:
    item = skill_candidate(tmp_path, "one")
    outcome = GateOutcome("allow", "scanned", scanned_hash=strict_folder_hash(item.tree))
    return GatedItem(item, outcome, strict_folder_hash(item.tree), asked=False)


def refusal_of(run: Callable[[], object]) -> InstallError:
    with pytest.raises(InstallError) as caught:
        run()
    return caught.value


# --- a token cannot be built by hand --------------------------------------------------------


def test_a_token_built_by_hand_with_a_foreign_issuer_is_a_type_error(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        GateToken(gated_item(tmp_path), object())


def test_a_token_built_by_hand_by_keyword_is_a_type_error(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        GateToken(item=gated_item(tmp_path), _issuer=None)


def test_a_token_built_without_an_issuer_is_a_type_error(tmp_path: Path) -> None:
    build: Callable[..., GateToken] = GateToken
    with pytest.raises(TypeError):
        build(gated_item(tmp_path))


def test_a_token_is_frozen(tmp_path: Path) -> None:
    (token,) = gate_to_tokens(RecordingGate(), [skill_candidate(tmp_path, "one")])
    field_name = "item"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(token, field_name, gated_item(tmp_path))


def test_the_repr_of_a_token_does_not_show_the_issuer(tmp_path: Path) -> None:
    (token,) = gate_to_tokens(RecordingGate(), [skill_candidate(tmp_path, "one")])
    assert "_issuer" not in repr(token)
    assert "GateToken" in repr(token)


# --- a token needs the gate to have said yes ------------------------------------------------


def test_a_deny_raises_before_any_token_and_before_any_question(tmp_path: Path) -> None:
    gate = RecordingGate(
        {
            "a": OVERRIDE_ASK,
            "b": GateOutcome("deny", "do_not_install"),
        }
    )
    items = [skill_candidate(tmp_path, n) for n in ("a", "b", "c")]
    asked: list[str] = []

    def asker(item: object, _outcome: GateOutcome) -> bool:
        asked.append(getattr(item, "name", "?"))
        return True

    error = refusal_of(lambda: gate_to_tokens(gate, items, asker, override=asker))
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert (error.details["item"], error.details["reason"]) == ("b", "do_not_install")
    assert asked == []
    assert gate.decided == ["a", "b"]


def test_a_real_scan_gate_deny_is_a_refusal_not_a_token(tmp_path: Path) -> None:
    item = skill_candidate(tmp_path, "one", tier="domain")
    gate = ScanGate(no_scan=True, load_scanner=never_loaded)
    error = refusal_of(lambda: gate_to_tokens(gate, [item], override=lambda _c, _o: True))
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert error.details["reason"] == "no_scan_refused_for_tier"


def test_an_ask_with_neither_asker_nor_override_is_refused(tmp_path: Path) -> None:
    gate = RecordingGate({"a": GateOutcome("ask", "needs_a_yes")})
    error = refusal_of(lambda: gate_to_tokens(gate, [skill_candidate(tmp_path, "a")]))
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert error.details["decision"] == "ask"
    assert error.details["interactive"] is False


def test_an_ask_a_human_declines_is_refused(tmp_path: Path) -> None:
    gate = RecordingGate({"a": GateOutcome("ask", "needs_a_yes")})
    error = refusal_of(
        lambda: gate_to_tokens(gate, [skill_candidate(tmp_path, "a")], lambda _c, _o: False)
    )
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert error.details["interactive"] is True


def test_an_ask_a_human_approves_gives_an_asked_token(tmp_path: Path) -> None:
    gate = RecordingGate({"a": GateOutcome("ask", "needs_a_yes")})
    (token,) = gate_to_tokens(gate, [skill_candidate(tmp_path, "a")], lambda _c, _o: True)
    assert token.asked is True
    assert token.skipped_gate is False


# --- --no-scan is answered by the override only ---------------------------------------------


def test_the_no_scan_ask_is_answered_by_the_override_only(tmp_path: Path) -> None:
    item = skill_candidate(tmp_path, "one", tier="external")
    gate = ScanGate(no_scan=True, load_scanner=never_loaded)
    asked: list[str] = []

    def asker(candidate: object, _outcome: GateOutcome) -> bool:
        asked.append(getattr(candidate, "name", "?"))
        return True

    (token,) = gate_to_tokens(gate, [item], asker, override=lambda _c, _o: True)
    assert asked == []
    assert token.asked is True
    assert token.skipped_gate is True
    assert token.source_sha256 == strict_folder_hash(item.tree)


def test_a_blanket_yes_never_approves_the_no_scan_ask(tmp_path: Path) -> None:
    item = skill_candidate(tmp_path, "one", tier="external")
    gate = ScanGate(no_scan=True, load_scanner=never_loaded)
    error = refusal_of(lambda: gate_to_tokens(gate, [item], lambda _c, _o: True))
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert error.details["reason"] == "no_scan_requires_approval"


def test_the_no_scan_ask_without_any_answerer_is_refused(tmp_path: Path) -> None:
    item = skill_candidate(tmp_path, "one", tier="external")
    gate = ScanGate(no_scan=True, load_scanner=never_loaded)
    error = refusal_of(lambda: gate_to_tokens(gate, [item]))
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)


def test_a_scanned_item_did_not_skip_the_gate(tmp_path: Path) -> None:
    (token,) = gate_to_tokens(RecordingGate(), [skill_candidate(tmp_path, "one")])
    assert token.skipped_gate is False


# --- order, count and the properties ---------------------------------------------------------


def test_the_tokens_keep_the_order_and_the_count_of_the_candidates(tmp_path: Path) -> None:
    names = ("c", "a", "b")
    gate = RecordingGate()
    tokens = gate_to_tokens(gate, [skill_candidate(tmp_path, n) for n in names])
    assert [t.candidate.name for t in tokens] == list(names)
    assert gate.decided == list(names)
    assert all(isinstance(t, GateToken) for t in tokens)
    assert all(not t.asked and not t.skipped_gate for t in tokens)


def test_an_empty_plan_gives_no_tokens() -> None:
    assert gate_to_tokens(RecordingGate(), []) == ()


def test_the_properties_read_the_gated_item(tmp_path: Path) -> None:
    item = skill_candidate(tmp_path, "one")
    (token,) = gate_to_tokens(RecordingGate(), [item])
    assert token.candidate is item
    assert token.item.candidate is item
    assert token.source_sha256 == strict_folder_hash(item.tree)
    assert token.source_sha256 == token.item.source_sha256


def test_the_gate_names_the_hash_the_token_carries_even_when_it_is_not_the_tree_hash(
    tmp_path: Path,
) -> None:
    named = "b" * 64
    gate = RecordingGate({"one": GateOutcome("allow", "scanned", scanned_hash=named)})
    (token,) = gate_to_tokens(gate, [skill_candidate(tmp_path, "one")])
    assert token.source_sha256 == named


def test_the_version_of_the_candidate_is_kept(tmp_path: Path) -> None:
    tree = helpers.build_good(tmp_path / "work", "one")
    (token,) = gate_to_tokens(
        RecordingGate(), [GateCandidate("skill", "one", "m", None, tree, "1.0")]
    )
    assert token.candidate.version == "1.0"
