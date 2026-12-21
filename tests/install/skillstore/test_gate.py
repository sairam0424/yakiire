"""The install gate seam (S03 5.5 step 1, D-S03-24): the outcome, the candidate and ScanGate.

The scanner is replaced by a recording fake wherever a test is about the gate's own rules; the
real wave-A scanner is driven in `test_gate_flow.py`. The outcome carries the five fields of the
S12 `GateDecision` (spec lines 411-414) first, so the later binding is a thin adapter.
"""

import builtins
import dataclasses
import sys
from collections.abc import Mapping, MutableMapping, Sequence
from pathlib import Path
from types import ModuleType
from typing import cast

import pytest

from tests.install.skillstore import helpers
from tests.install.support import fixtures
from yakiire.core import folderhash
from yakiire.core.errors import YakiireError
from yakiire.core.folderhash import folder_hash
from yakiire.install import exitmap
from yakiire.install.errors import InstallError
from yakiire.install.gate import (
    UNSCANNED_WARNING,
    Decision,
    GateCandidate,
    GateOutcome,
    ScanFacts,
    ScanGate,
    Scanner,
    ScannerLoader,
    candidate_of,
    load_wave_a_scanner,
)
from yakiire.install.seam import CatalogItem, ItemKind
from yakiire.install.skillstore.hashroles import strict_folder_hash

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

HASH_A = "a" * 64
PROTECTED = ("always-on", "core", "domain")


def facts(
    level: str = "SAFE",
    *,
    complete: bool = True,
    digest: str | None = HASH_A,
    score: int = 0,
    findings: int = 0,
) -> ScanFacts:
    return ScanFacts(
        level=level, is_complete=complete, folder_hash=digest, score=score, findings=findings
    )


class FakeScanner:
    """A scanner that returns (or raises) what it is given and records every call."""

    def __init__(self, result: ScanFacts | Exception) -> None:
        self.result = result
        self.calls: list[tuple[str, Path]] = []

    def __call__(self, kind: str, tree: Path) -> ScanFacts:
        self.calls.append((kind, tree))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def loader_of(scanner: Scanner | None) -> ScannerLoader:
    return lambda: scanner


def never_loaded() -> Scanner | None:
    raise AssertionError("the scanner was loaded")


def candidate(
    tree: Path, *, kind: ItemKind = "skill", tier: str | None = "domain", name: str = "good"
) -> GateCandidate:
    return GateCandidate(
        kind=kind, name=name, origin="marketplace", tier=tier, tree=tree, version=None
    )


def good_skill(tmp_path: Path) -> Path:
    return helpers.build_good(tmp_path / "work")


class Revoker:
    """A revocation hook that lists some hashes and records every lookup."""

    def __init__(self, *listed: str) -> None:
        self.listed = set(listed)
        self.calls: list[tuple[str, str]] = []

    def __call__(self, item: object, digest: str) -> str | None:
        self.calls.append((getattr(item, "name", "?"), digest))
        return "listed in the ledger" if digest in self.listed else None


# --- the outcome ----------------------------------------------------------------------------


def test_gate_outcome_leads_with_the_s12_decision_fields() -> None:
    names = [field.name for field in dataclasses.fields(GateOutcome)]
    assert names[:5] == ["decision", "reason", "required", "observed", "scanned_hash"]


def test_gate_outcome_rejects_an_unknown_decision() -> None:
    with pytest.raises(ValueError, match="decision"):
        GateOutcome(cast("Decision", "maybe"), "why")


def test_gate_outcome_rejects_an_empty_reason() -> None:
    with pytest.raises(ValueError, match="reason"):
        GateOutcome("allow", "")


def test_gate_outcome_is_frozen() -> None:
    outcome = GateOutcome("allow", "scanned")
    field_name = "decision"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(outcome, field_name, "deny")


def test_gate_outcome_mappings_are_read_only() -> None:
    outcome = GateOutcome("ask", "why", required={"approval": "override"}, observed={"k": 1})
    with pytest.raises(TypeError):
        cast("MutableMapping[str, object]", outcome.required)["approval"] = "no"
    with pytest.raises(TypeError):
        cast("MutableMapping[str, object]", outcome.observed)["k"] = 2


def test_gate_outcome_copies_the_mappings_it_is_given() -> None:
    given: dict[str, object] = {"k": 1}
    outcome = GateOutcome("allow", "scanned", observed=given)
    given["k"] = 2
    assert outcome.observed["k"] == 1


def test_gate_outcome_copies_the_required_mapping_it_is_given() -> None:
    """`required` carries {approval: override}: a caller's later edit must not widen or drop it."""
    given: dict[str, int | str] = {"approval": "override"}
    outcome = GateOutcome("ask", "why", required=given)
    given["approval"] = "yes"
    given["extra"] = 1
    assert dict(outcome.required) == {"approval": "override"}
    assert outcome.requires_override


# --- the candidate --------------------------------------------------------------------------


def test_gate_candidate_of_a_catalog_item(tmp_path: Path) -> None:
    item = CatalogItem(
        kind="plugin", name="p", marketplace="mk", version="1.2.0", source_dir=tmp_path, tier="core"
    )
    got = candidate_of(item)
    assert (got.kind, got.name, got.origin, got.tier, got.tree, got.version) == (
        "plugin",
        "p",
        "mk",
        "core",
        tmp_path,
        "1.2.0",
    )


@dataclasses.dataclass(frozen=True)
class S12Candidate:
    """The eight fields of the S12 InstallCandidate: the gate needs only six of them."""

    kind: str
    name: str
    origin: str
    tier: str | None
    tree: Path
    version: str | None
    source: object
    provenance: object


def test_gate_accepts_an_s12_shaped_candidate(tmp_path: Path) -> None:
    stand_in = S12Candidate("skill", "good", "mk", "domain", good_skill(tmp_path), None, None, None)
    scanner = FakeScanner(facts())
    outcome = ScanGate(load_scanner=loader_of(scanner)).decide(stand_in)
    assert outcome.decision == "allow"
    assert scanner.calls == [("skill", stand_in.tree)]


def test_gate_a_kind_the_gate_does_not_know_is_denied(tmp_path: Path) -> None:
    stand_in = S12Candidate("theme", "t", "mk", "domain", tmp_path, None, None, None)
    outcome = ScanGate(load_scanner=never_loaded).decide(stand_in)
    assert (outcome.decision, outcome.reason) == ("deny", "unsupported_kind")


# --- the mapping of a scan, fail closed -----------------------------------------------------

LEVELS = [
    pytest.param(facts("SAFE"), "allow", "scanned", id="safe"),
    pytest.param(facts("CAUTION"), "allow", "scanned", id="caution"),
    pytest.param(facts("DO_NOT_INSTALL"), "deny", "do_not_install", id="do-not-install"),
    pytest.param(
        facts("DO_NOT_INSTALL", complete=False), "deny", "do_not_install", id="dni-incomplete"
    ),
    pytest.param(facts("SAFE", complete=False), "deny", "scan_incomplete", id="safe-incomplete"),
    pytest.param(
        facts("CAUTION", complete=False), "deny", "scan_incomplete", id="caution-incomplete"
    ),
    pytest.param(facts("SAFE", digest=None), "deny", "scan_incomplete", id="no-hash"),
    pytest.param(facts("SAFE", digest=""), "deny", "scan_incomplete", id="empty-hash"),
    pytest.param(facts("WEIRD"), "deny", "scan_unrecognised", id="unknown-level"),
    pytest.param(facts("safe"), "deny", "scan_unrecognised", id="lowercase-level"),
    pytest.param(facts(""), "deny", "scan_unrecognised", id="empty-level"),
]


@pytest.mark.parametrize(("scan", "decision", "reason"), LEVELS)
def test_gate_maps_a_scan_to_a_decision(
    tmp_path: Path, scan: ScanFacts, decision: str, reason: str
) -> None:
    outcome = ScanGate(load_scanner=loader_of(FakeScanner(scan))).decide(
        candidate(good_skill(tmp_path))
    )
    assert (outcome.decision, outcome.reason) == (decision, reason)


def test_gate_an_allow_carries_the_scanned_hash_and_a_note(tmp_path: Path) -> None:
    scan = facts("CAUTION", score=44, findings=3)
    outcome = ScanGate(load_scanner=loader_of(FakeScanner(scan))).decide(
        candidate(good_skill(tmp_path))
    )
    assert outcome.scanned_hash == HASH_A
    assert outcome.observed["source_sha256"] == HASH_A
    assert outcome.warnings == ()
    assert len(outcome.notes) == 1
    assert "CAUTION" in outcome.notes[0]
    assert "44" in outcome.notes[0]


def test_gate_a_safe_scan_has_a_note_too(tmp_path: Path) -> None:
    outcome = ScanGate(load_scanner=loader_of(FakeScanner(facts("SAFE")))).decide(
        candidate(good_skill(tmp_path))
    )
    assert len(outcome.notes) == 1
    assert "SAFE" in outcome.notes[0]


def test_gate_a_denied_scan_still_reports_the_scanned_hash(tmp_path: Path) -> None:
    outcome = ScanGate(load_scanner=loader_of(FakeScanner(facts("DO_NOT_INSTALL")))).decide(
        candidate(good_skill(tmp_path))
    )
    assert outcome.decision == "deny"
    assert outcome.scanned_hash == HASH_A


@pytest.mark.parametrize("error", [YakiireError("boom"), OSError("disk")])
def test_gate_a_scanner_that_raises_is_a_deny(tmp_path: Path, error: Exception) -> None:
    outcome = ScanGate(load_scanner=loader_of(FakeScanner(error))).decide(
        candidate(good_skill(tmp_path))
    )
    assert (outcome.decision, outcome.reason) == ("deny", "scan_failed")
    assert outcome.scanned_hash is None


def test_gate_an_unexpected_scanner_crash_is_not_swallowed(tmp_path: Path) -> None:
    gate = ScanGate(load_scanner=loader_of(FakeScanner(RuntimeError("bug"))))
    with pytest.raises(RuntimeError, match="bug"):
        gate.decide(candidate(good_skill(tmp_path)))


@pytest.mark.parametrize("kind", ["skill", "plugin"])
def test_gate_the_kind_picks_the_scan_and_the_tree_is_the_candidate_tree(
    tmp_path: Path, kind: ItemKind
) -> None:
    tree = good_skill(tmp_path)
    scanner = FakeScanner(facts())
    ScanGate(load_scanner=loader_of(scanner)).decide(candidate(tree, kind=kind))
    assert scanner.calls == [(kind, tree)]


# --- an absent or broken scanner ------------------------------------------------------------


def test_gate_an_absent_scanner_is_denied_as_scanner_missing(tmp_path: Path) -> None:
    # R-6b (NEW-SCANNER-ABSENT, owner-approved): this used to pin allow / scanner_absent.
    outcome = ScanGate(load_scanner=loader_of(None)).decide(candidate(good_skill(tmp_path)))
    assert (outcome.decision, outcome.reason) == ("deny", "scanner_missing")
    assert outcome.warnings == ()
    assert outcome.scanned_hash is None
    assert outcome.observed["gate"] == "skipped"


def test_gate_the_unscanned_warning_is_the_pinned_warning_code() -> None:
    assert UNSCANNED_WARNING == "W_UNSCANNED"
    assert UNSCANNED_WARNING in exitmap.WARNING_CODES


def test_gate_an_absent_scanner_hash_is_computed_by_the_installer(tmp_path: Path) -> None:
    tree = good_skill(tmp_path)
    outcome = ScanGate(load_scanner=loader_of(None)).decide(candidate(tree))
    assert outcome.observed["source_sha256"] == strict_folder_hash(tree) == folder_hash(tree)


def test_gate_a_broken_scanner_import_is_a_deny(tmp_path: Path) -> None:
    def broken() -> Scanner | None:
        raise ModuleNotFoundError("no rules", name="yakiire.security.rules")

    outcome = ScanGate(load_scanner=broken).decide(candidate(good_skill(tmp_path)))
    assert (outcome.decision, outcome.reason) == ("deny", "scanner_broken")


def _import_that_fails_for(monkeypatch: pytest.MonkeyPatch, missing: str) -> None:
    real_import = builtins.__import__

    def fake_import(
        name: str,
        globals: Mapping[str, object] | None = None,
        locals: Mapping[str, object] | None = None,
        fromlist: Sequence[str] = (),
        level: int = 0,
    ) -> ModuleType:
        if name == "yakiire.security":
            raise ModuleNotFoundError(f"No module named {missing!r}", name=missing)
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)


def test_gate_the_default_loader_reports_a_missing_security_package_as_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delitem(sys.modules, "yakiire.security.scanner", raising=False)
    _import_that_fails_for(monkeypatch, "yakiire.security")
    assert load_wave_a_scanner() is None


def test_gate_the_default_loader_raises_for_any_other_missing_module(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _import_that_fails_for(monkeypatch, "yakiire.security.rules")
    with pytest.raises(ModuleNotFoundError):
        load_wave_a_scanner()


# --- --no-scan: a loosening command, never a bypass -----------------------------------------


def test_gate_no_scan_never_loads_the_scanner(tmp_path: Path) -> None:
    gate = ScanGate(no_scan=True, load_scanner=never_loaded)
    outcome = gate.decide(candidate(good_skill(tmp_path), tier="external"))
    assert outcome.decision == "ask"


def test_gate_no_scan_on_an_external_item_asks_for_an_override(tmp_path: Path) -> None:
    outcome = ScanGate(no_scan=True).decide(candidate(good_skill(tmp_path), tier="external"))
    assert (outcome.decision, outcome.reason) == ("ask", "no_scan_requires_approval")
    assert dict(outcome.required) == {"approval": "override"}
    assert outcome.requires_override


def test_gate_no_scan_on_an_unknown_tier_is_refused(tmp_path: Path) -> None:
    outcome = ScanGate(no_scan=True).decide(candidate(good_skill(tmp_path), tier=None))
    assert (outcome.decision, outcome.reason) == ("deny", "no_scan_refused_for_tier")


def test_gate_no_scan_warns_unscanned_and_carries_the_installer_hash(tmp_path: Path) -> None:
    tree = good_skill(tmp_path)
    outcome = ScanGate(no_scan=True).decide(candidate(tree, tier="external"))
    assert outcome.warnings == (UNSCANNED_WARNING,)
    assert outcome.scanned_hash is None
    assert outcome.observed["gate"] == "skipped"
    assert outcome.observed["source_sha256"] == strict_folder_hash(tree)


@pytest.mark.parametrize("tier", PROTECTED)
def test_gate_no_scan_is_refused_for_a_protected_tier(tmp_path: Path, tier: str) -> None:
    gate = ScanGate(no_scan=True, load_scanner=never_loaded)
    outcome = gate.decide(candidate(good_skill(tmp_path), tier=tier))
    assert (outcome.decision, outcome.reason) == ("deny", "no_scan_refused_for_tier")
    assert outcome.observed["tier"] == tier


def test_gate_no_scan_on_a_skill_with_a_symlink_is_refused(tmp_path: Path) -> None:
    tree = good_skill(tmp_path)
    (tree / "link").symlink_to(tmp_path)
    with pytest.raises(InstallError) as caught:
        ScanGate(no_scan=True).decide(candidate(tree, tier="external"))
    assert caught.value.code == "E_SYMLINK_IN_SKILL"


def test_gate_no_scan_on_a_skill_over_a_size_cap_is_e_skill_too_large(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tree = helpers.build_good(tmp_path / "work", files={"a.txt": "a", "b.txt": "b"})
    monkeypatch.setattr(folderhash, "MAX_FILES", 2)
    with pytest.raises(InstallError) as caught:
        ScanGate(no_scan=True).decide(candidate(tree, tier="external"))
    assert caught.value.code == "E_SKILL_TOO_LARGE"
    assert caught.value.exit_code == 1


def test_gate_no_scan_on_a_plugin_hashes_the_folder(tmp_path: Path) -> None:
    tree = good_skill(tmp_path)
    outcome = ScanGate(no_scan=True).decide(candidate(tree, kind="plugin", tier="external"))
    assert outcome.observed["source_sha256"] == folder_hash(tree)


# --- revocation: at every tier, on every path -----------------------------------------------


def test_gate_a_revoked_scanned_hash_is_denied(tmp_path: Path) -> None:
    revoker = Revoker(HASH_A)
    gate = ScanGate(load_scanner=loader_of(FakeScanner(facts())), revoked=revoker)
    outcome = gate.decide(candidate(good_skill(tmp_path)))
    assert (outcome.decision, outcome.reason) == ("deny", "revoked")
    assert revoker.calls == [("good", HASH_A)]


def test_gate_a_clean_unrevoked_item_passes_the_hook(tmp_path: Path) -> None:
    revoker = Revoker("f" * 64)
    gate = ScanGate(load_scanner=loader_of(FakeScanner(facts())), revoked=revoker)
    assert gate.decide(candidate(good_skill(tmp_path))).decision == "allow"
    assert revoker.calls == [("good", HASH_A)]


def test_gate_a_revoked_hash_is_denied_when_the_scanner_is_absent(tmp_path: Path) -> None:
    tree = good_skill(tmp_path)
    digest = strict_folder_hash(tree)
    gate = ScanGate(load_scanner=loader_of(None), revoked=Revoker(digest))
    outcome = gate.decide(candidate(tree))
    assert (outcome.decision, outcome.reason) == ("deny", "revoked")


@pytest.mark.parametrize("tier", ["external", None])
def test_gate_no_scan_on_a_revoked_hash_is_denied_not_asked(
    tmp_path: Path, tier: str | None
) -> None:
    tree = good_skill(tmp_path)
    revoker = Revoker(strict_folder_hash(tree))
    outcome = ScanGate(no_scan=True, revoked=revoker).decide(candidate(tree, tier=tier))
    assert (outcome.decision, outcome.reason) == ("deny", "revoked")
    assert revoker.calls == [("good", strict_folder_hash(tree))]
