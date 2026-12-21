"""R-6b: with no scanner available the install gate denies `scanner_missing` at every tier.

An absent scanner used to be an allow with `W_UNSCANNED` (D-S03-24). That let a broken or
stripped install pass the gate without a scan, so the owner changed it (NEW-SCANNER-ABSENT): a
missing scanner is a denial at every tier, the tier-less and unknown spellings included. What
stays as it was: the revocation hook still runs first with the installer hash, `--no-scan` is
still an override-only ask on `external` and a refusal on every other tier, a present scanner
still decides, and a scanner that cannot be imported is still `scanner_broken`.
"""

from pathlib import Path

import pytest

from tests.install.skillstore.test_gate import (
    FakeScanner,
    Revoker,
    candidate,
    facts,
    good_skill,
    loader_of,
    never_loaded,
)
from tests.install.skillstore.test_gate_flow import gate_error, named
from tests.install.skillstore.test_hardening_e_gate import Answerer
from tests.install.support import fixtures
from yakiire.install import exitmap
from yakiire.install import gate as gate_module
from yakiire.install.gate import (
    UNSCANNED_WARNING,
    GatedItem,
    ScanGate,
    Scanner,
    gate_all,
    gate_then_apply,
)
from yakiire.install.skillstore.hashroles import strict_folder_hash

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

EVERY_TIER = ("external", "domain", "core", "always-on", None, "Core ", "")


def test_the_scanner_missing_reason_is_the_pinned_spelling() -> None:
    assert gate_module.SCANNER_MISSING == "scanner_missing"


@pytest.mark.parametrize("tier", EVERY_TIER)
def test_no_scanner_is_denied_as_scanner_missing_at_every_tier(
    tmp_path: Path, tier: str | None
) -> None:
    tree = good_skill(tmp_path)
    outcome = ScanGate(load_scanner=loader_of(None)).decide(candidate(tree, tier=tier))
    assert (outcome.decision, outcome.reason) == ("deny", "scanner_missing")
    assert outcome.warnings == ()
    assert outcome.scanned_hash is None
    assert dict(outcome.observed) == {
        "gate": "skipped",
        "source_sha256": strict_folder_hash(tree),
        "tier": tier,
    }


@pytest.mark.parametrize("tier", EVERY_TIER)
def test_no_scanner_on_a_plugin_is_denied_too(tmp_path: Path, tier: str | None) -> None:
    outcome = ScanGate(load_scanner=loader_of(None)).decide(
        candidate(good_skill(tmp_path), kind="plugin", tier=tier)
    )
    assert (outcome.decision, outcome.reason) == ("deny", "scanner_missing")


@pytest.mark.parametrize("tier", EVERY_TIER)
def test_a_revoked_hash_with_no_scanner_still_says_revoked_first(
    tmp_path: Path, tier: str | None
) -> None:
    tree = good_skill(tmp_path)
    digest = strict_folder_hash(tree)
    revoker = Revoker(digest)
    gate = ScanGate(load_scanner=loader_of(None), revoked=revoker)
    outcome = gate.decide(candidate(tree, tier=tier))
    assert (outcome.decision, outcome.reason) == ("deny", "revoked")
    assert revoker.calls == [("good", digest)]


@pytest.mark.parametrize("tier", EVERY_TIER)
def test_an_unrevoked_hash_with_no_scanner_asks_the_hook_then_denies(
    tmp_path: Path, tier: str | None
) -> None:
    tree = good_skill(tmp_path)
    revoker = Revoker("f" * 64)
    gate = ScanGate(load_scanner=loader_of(None), revoked=revoker)
    outcome = gate.decide(candidate(tree, tier=tier))
    assert outcome.reason == "scanner_missing"
    assert revoker.calls == [("good", strict_folder_hash(tree))]


@pytest.mark.parametrize("tier", ["external", "domain", None])
def test_gate_all_refuses_a_missing_scanner_even_when_asker_and_override_say_yes(
    tmp_path: Path, tier: str | None
) -> None:
    asker = Answerer(True)
    override = Answerer(True)
    gate = ScanGate(load_scanner=loader_of(None))
    item = named(tmp_path, "a", tier=tier)
    error = gate_error(lambda: gate_all(gate, [item], asker, override=override))
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert error.details["reason"] == "scanner_missing"
    assert error.details["decision"] == "deny"
    assert error.details["item"] == "a"
    assert asker.seen == []
    assert override.seen == []


def test_gate_then_apply_applies_nothing_when_the_scanner_is_missing(tmp_path: Path) -> None:
    applied: list[str] = []

    def apply(item: GatedItem) -> str:
        applied.append(item.candidate.name)
        return item.candidate.name

    gate = ScanGate(load_scanner=loader_of(None))
    items = [named(tmp_path, "a"), named(tmp_path, "b")]
    error = gate_error(
        lambda: gate_then_apply(gate, items, apply, Answerer(True), override=Answerer(True))
    )
    assert error.details["reason"] == "scanner_missing"
    assert applied == []


# --- what is unchanged ----------------------------------------------------------------------


def test_no_scan_on_external_is_still_an_override_only_ask(tmp_path: Path) -> None:
    tree = good_skill(tmp_path)
    outcome = ScanGate(no_scan=True, load_scanner=never_loaded).decide(
        candidate(tree, tier="external")
    )
    assert (outcome.decision, outcome.reason) == ("ask", "no_scan_requires_approval")
    assert outcome.requires_override
    assert outcome.warnings == (UNSCANNED_WARNING,)
    assert outcome.observed["source_sha256"] == strict_folder_hash(tree)


@pytest.mark.parametrize("tier", ["domain", "core", "always-on", None, "Core "])
def test_no_scan_on_any_other_tier_is_still_refused_for_the_tier(
    tmp_path: Path, tier: str | None
) -> None:
    outcome = ScanGate(no_scan=True, load_scanner=never_loaded).decide(
        candidate(good_skill(tmp_path), tier=tier)
    )
    assert (outcome.decision, outcome.reason) == ("deny", "no_scan_refused_for_tier")


def test_no_scan_with_a_scanner_absent_is_not_scanner_missing(tmp_path: Path) -> None:
    """The flag decides first: `--no-scan` never reaches the loader, so it cannot say missing."""
    outcome = ScanGate(no_scan=True, load_scanner=never_loaded).decide(
        candidate(good_skill(tmp_path), tier="external")
    )
    assert outcome.reason != "scanner_missing"


def test_the_unscanned_warning_stays_a_pinned_warning_code() -> None:
    assert UNSCANNED_WARNING == "W_UNSCANNED"
    assert UNSCANNED_WARNING in exitmap.WARNING_CODES


@pytest.mark.parametrize("tier", ["external", "domain", "core"])
def test_a_present_scanner_returning_safe_is_still_an_allow(tmp_path: Path, tier: str) -> None:
    scanner = FakeScanner(facts("SAFE"))
    outcome = ScanGate(load_scanner=loader_of(scanner)).decide(
        candidate(good_skill(tmp_path), tier=tier)
    )
    assert (outcome.decision, outcome.reason) == ("allow", "scanned")
    assert outcome.warnings == ()
    assert len(scanner.calls) == 1


def test_a_loader_that_cannot_import_is_still_scanner_broken(tmp_path: Path) -> None:
    def broken() -> Scanner | None:
        raise ImportError("no scanner dependency")

    outcome = ScanGate(load_scanner=broken).decide(candidate(good_skill(tmp_path)))
    assert (outcome.decision, outcome.reason) == ("deny", "scanner_broken")
