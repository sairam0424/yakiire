"""R-6, the strict half: `--no-scan` never reaches the gate by omission.

An override-only ask is answered by `override` ONLY: a caller that passes just an asker (what
`--yes` binds to), or nothing, gets a refusal. A `--no-scan` on an item whose tier is missing is
refused like any tier that is not `external`, and a revoked item still reports `revoked` first.
"""

from pathlib import Path

import pytest

from tests.install.skillstore.test_gate import candidate, good_skill, never_loaded
from tests.install.skillstore.test_gate_flow import ScriptedGate, gate_error, named
from tests.install.skillstore.test_hardening_e_gate import ASK_OVERRIDE, Answerer
from tests.install.support import fixtures
from yakiire.install.gate import ScanGate, gate_all
from yakiire.install.skillstore.hashroles import strict_folder_hash

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


def test_an_override_only_ask_with_only_an_asker_is_a_refusal(tmp_path: Path) -> None:
    asker = Answerer(True)
    gate = ScriptedGate({"a": ASK_OVERRIDE}, [])
    error = gate_error(lambda: gate_all(gate, [named(tmp_path, "a")], asker))
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert error.details["reason"] == "no_scan_requires_approval"
    assert asker.seen == []


def test_an_override_only_ask_with_nobody_to_answer_is_a_refusal(tmp_path: Path) -> None:
    gate = ScriptedGate({"a": ASK_OVERRIDE}, [])
    error = gate_error(lambda: gate_all(gate, [named(tmp_path, "a")]))
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert error.details["interactive"] is False


def test_a_real_no_scan_on_external_with_only_a_yes_is_a_refusal(tmp_path: Path) -> None:
    item = named(tmp_path, "one", tier="external")
    gate = ScanGate(no_scan=True, load_scanner=never_loaded)
    asker = Answerer(True)
    error = gate_error(lambda: gate_all(gate, [item], asker))
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert asker.seen == []


@pytest.mark.parametrize("tier", [None, "", "Core", "core ", "domain", "always-on"])
def test_no_scan_on_a_tier_that_is_not_external_is_refused_even_with_an_override(
    tmp_path: Path, tier: str | None
) -> None:
    item = named(tmp_path, "one", tier=tier)
    override = Answerer(True)
    gate = ScanGate(no_scan=True, load_scanner=never_loaded)
    error = gate_error(lambda: gate_all(gate, [item], override=override))
    assert error.details["reason"] == "no_scan_refused_for_tier"
    assert override.seen == []


def test_a_revoked_item_with_no_tier_still_reports_revoked_first(tmp_path: Path) -> None:
    tree = good_skill(tmp_path)
    seen: list[str] = []

    def revoked(_item: object, digest: str) -> str | None:
        seen.append(digest)
        return "listed"

    outcome = ScanGate(no_scan=True, revoked=revoked).decide(candidate(tree, tier=None))
    assert (outcome.decision, outcome.reason) == ("deny", "revoked")
    assert seen == [strict_folder_hash(tree)]
