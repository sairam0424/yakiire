"""The one gated entry point to the stage copy and the swap (S03 D-1 option 2).

`install_gated` takes its source only from a `GateToken` and binds the stage to the hash the gate
named. The race tests drive the two seams of `stage_skill` (`after_gate`, `before_open`) and prove
that a changed copy is E_SECURITY_GATE (exit 3) with both hashes in the details, with no folder
placed and no stage left behind; the clean tests prove the guard compares the copy BEFORE
`yakiire-evals/` is pruned, because the installed hash of a skill with that folder differs from
the scanned one.
"""

import dataclasses
import inspect
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from tests.install.skillstore.write_helpers import CANONICAL, make_scope, new_jail, tmp_entries
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.skills import CASE_PATH, OVERLAY_PATH, build_healme
from yakiire.core.ids import new_ulid
from yakiire.install.errors import InstallError
from yakiire.install.fsjail import FsJail
from yakiire.install.gate import CandidateLike, GateCandidate, GatedItem, GateOutcome, ScanGate
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.gated_stage import GatedPlacement, install_gated
from yakiire.install.seam import ItemKind
from yakiire.install.skillstore.hashroles import strict_folder_hash
from yakiire.install.skillstore.stage import BeforeOpen
from yakiire.install.skillstore.swap import PhaseHook

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

TAMPERED_CASE = "y\n"
ZERO_HASH = "0" * 64


class HashingGate:
    """An InstallGate that allows every candidate at the strict hash of its tree."""

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        tree = candidate.tree
        return GateOutcome("allow", "scanned", scanned_hash=strict_folder_hash(tree))


@dataclass(frozen=True, slots=True)
class Scene:
    scope: Path
    jail: FsJail
    src: Path
    token: GateToken

    @property
    def dest(self) -> Path:
        return self.scope / ".agents" / "skills" / "healme"

    @property
    def stage_area(self) -> Path:
        return self.scope / ".yakiire"


def scene(tmp_path: Path, write_audit: WriteAudit, *, kind: ItemKind = "skill") -> Scene:
    scope = make_scope(tmp_path)
    src = build_healme(tmp_path / "work" / "src" / "healme")
    candidate = GateCandidate(kind, "healme", "market", "domain", src, None)
    (token,) = gate_to_tokens(HashingGate(), [candidate])
    return Scene(scope, new_jail(scope, write_audit), src, token)


def place(
    s: Scene,
    *,
    after_gate: Callable[[], None] | None = None,
    before_open: BeforeOpen | None = None,
    on_phase: PhaseHook | None = None,
) -> GatedPlacement:
    return install_gated(
        s.jail,
        s.token,
        s.token.source_sha256,
        skills_root=CANONICAL,
        stage_id=new_ulid(),
        after_gate=after_gate,
        before_open=before_open,
        on_phase=on_phase,
    )


def gate_error(run: Callable[[], object]) -> InstallError:
    with pytest.raises(InstallError) as caught:
        run()
    assert (caught.value.code, caught.value.exit_code) == ("E_SECURITY_GATE", 3)
    return caught.value


def tamper(src: Path) -> None:
    (src / CASE_PATH).write_text(TAMPERED_CASE)


def assert_nothing_placed(s: Scene) -> None:
    """No folder, no stage and no row-worthy residue: at most the empty stage area exists."""
    assert not s.dest.exists()
    assert tmp_entries(s.scope) == []
    left = sorted(p.relative_to(s.scope).as_posix() for p in s.scope.rglob("*"))
    assert left in ([], [".yakiire", ".yakiire/tmp"])


# --- the clean path --------------------------------------------------------------------------


@pytest.mark.parametrize("hook", ["none", "noop"])
def test_a_clean_install_is_placed_pruned_and_overlaid(
    hook: str, tmp_path: Path, write_audit: WriteAudit
) -> None:
    """The copy is compared to the scanned hash BEFORE the evals folder is dropped: comparing the
    pruned stage to the scanned hash would refuse this install."""
    s = scene(tmp_path, write_audit)
    after_gate = None if hook == "none" else (lambda: None)
    placement = place(s, after_gate=after_gate)
    assert placement.outcome.action == "created"
    assert placement.outcome.dest == s.dest
    assert placement.source_sha256 == s.token.source_sha256
    assert placement.installed_sha256 != placement.source_sha256
    assert placement.installed_sha256 == placement.outcome.installed_sha256
    assert (s.dest / "SKILL.md").is_file()
    assert (s.dest / OVERLAY_PATH).is_file()
    assert not (s.dest / "yakiire-evals").exists()
    assert strict_folder_hash(s.dest) == placement.installed_sha256
    assert strict_folder_hash(s.src) == s.token.source_sha256
    assert tmp_entries(s.scope) == []


def test_the_real_wave_a_gate_binds_the_stage_to_its_hash(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    s = scene(tmp_path, write_audit)
    candidate = GateCandidate("skill", "healme", "market", "domain", s.src, None)
    (token,) = gate_to_tokens(ScanGate(), [candidate])
    assert token.source_sha256 == strict_folder_hash(s.src)
    placement = install_gated(
        s.jail, token, token.source_sha256, skills_root=CANONICAL, stage_id=new_ulid()
    )
    assert placement.source_sha256 == token.source_sha256
    assert placement.outcome.action == "created"


@pytest.mark.parametrize(("recorded", "action"), [(True, "noop"), (False, "adopted")])
def test_a_second_install_of_the_same_skill_leaves_the_folder_alone(
    recorded: bool, action: str, tmp_path: Path, write_audit: WriteAudit
) -> None:
    s = scene(tmp_path, write_audit)
    first = place(s)
    inode = os.stat(s.dest).st_ino
    second = install_gated(
        s.jail,
        s.token,
        s.token.source_sha256,
        skills_root=CANONICAL,
        stage_id=new_ulid(),
        recorded_sha256=first.installed_sha256 if recorded else None,
    )
    assert second.outcome.action == action
    assert second.installed_sha256 == first.installed_sha256
    assert os.stat(s.dest).st_ino == inode
    assert tmp_entries(s.scope) == []


def test_the_hooks_of_the_copy_and_the_swap_are_passed_through(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    s = scene(tmp_path, write_audit)
    opened: list[str] = []
    phases: list[str] = []
    place(s, before_open=opened.append, on_phase=phases.append)
    assert "SKILL.md" in opened
    assert CASE_PATH in opened
    assert "checked" in phases


# --- a changed copy is refused ----------------------------------------------------------------


@pytest.mark.parametrize("seam", ["after_gate", "before_open"])
def test_a_tampered_copy_is_e_security_gate_and_nothing_is_placed(
    seam: str, tmp_path: Path, write_audit: WriteAudit
) -> None:
    s = scene(tmp_path, write_audit)

    def swap_case(rel: str) -> None:
        if rel == CASE_PATH:
            tamper(s.src)

    after_gate = (lambda: tamper(s.src)) if seam == "after_gate" else None
    before_open = swap_case if seam == "before_open" else None
    error = gate_error(lambda: place(s, after_gate=after_gate, before_open=before_open))
    assert error.details["reason"] == "scan_to_copy_race"
    assert error.details["scanned"] == s.token.source_sha256
    assert error.details["observed"] == strict_folder_hash(s.src)
    assert error.details["observed"] != error.details["scanned"]
    assert_nothing_placed(s)


def test_a_source_changed_between_the_gate_and_the_call_is_refused_before_the_copy(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    s = scene(tmp_path, write_audit)
    tamper(s.src)
    copied: list[str] = []
    error = gate_error(lambda: place(s, after_gate=lambda: copied.append("hook")))
    assert error.details["reason"] == "validate_to_scan_mismatch"
    assert error.details["scanned"] == s.token.source_sha256
    assert error.details["observed"] == strict_folder_hash(s.src)
    assert copied == []
    assert_nothing_placed(s)


@pytest.mark.parametrize("wrong", [ZERO_HASH, "", "x"])
def test_a_scanned_hash_that_is_not_the_tokens_is_refused_before_any_write(
    wrong: str, tmp_path: Path, write_audit: WriteAudit
) -> None:
    s = scene(tmp_path, write_audit)
    error = gate_error(
        lambda: install_gated(s.jail, s.token, wrong, skills_root=CANONICAL, stage_id=new_ulid())
    )
    assert error.details["reason"] == "token_hash_mismatch"
    assert not s.stage_area.exists()
    assert not s.dest.exists()


def test_the_uppercase_form_of_the_tokens_hash_is_not_the_tokens_hash(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    s = scene(tmp_path, write_audit)
    error = gate_error(
        lambda: install_gated(
            s.jail,
            s.token,
            s.token.source_sha256.upper(),
            skills_root=CANONICAL,
            stage_id=new_ulid(),
        )
    )
    assert error.details["reason"] == "token_hash_mismatch"
    assert not s.stage_area.exists()


# --- what is not gated is not staged -----------------------------------------------------------


def test_a_plugin_token_is_not_a_skill_to_stage(tmp_path: Path, write_audit: WriteAudit) -> None:
    s = scene(tmp_path, write_audit, kind="plugin")
    error = gate_error(lambda: place(s))
    assert error.details["reason"] == "not_gated"
    assert error.details["kind"] == "plugin"
    assert not s.stage_area.exists()
    assert not s.dest.exists()


def test_an_object_that_is_not_a_token_is_not_gated(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    s = scene(tmp_path, write_audit)
    duck = SimpleNamespace(candidate=s.token.candidate, source_sha256=s.token.source_sha256)
    error = gate_error(
        lambda: install_gated(
            s.jail,
            cast("GateToken", duck),
            s.token.source_sha256,
            skills_root=CANONICAL,
            stage_id=new_ulid(),
        )
    )
    assert error.details["reason"] == "not_gated"
    assert error.details["found"] == "SimpleNamespace"
    assert not s.stage_area.exists()


def test_a_token_whose_item_the_gate_denied_is_not_gated(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    s = scene(tmp_path, write_audit)
    denied = GatedItem(
        s.token.candidate, GateOutcome("deny", "do_not_install"), s.token.source_sha256, False
    )
    forged = dataclasses.replace(s.token, item=denied)
    error = gate_error(
        lambda: install_gated(
            s.jail, forged, forged.source_sha256, skills_root=CANONICAL, stage_id=new_ulid()
        )
    )
    assert error.details["reason"] == "not_gated"
    assert error.details["decision"] == "deny"
    assert not s.stage_area.exists()


def test_the_source_tree_can_only_come_from_the_token() -> None:
    names = set(inspect.signature(install_gated).parameters)
    assert names == {
        "jail",
        "token",
        "scanned_sha256",
        "skills_root",
        "stage_id",
        "recorded_sha256",
        "force",
        "on_phase",
        "after_gate",
        "before_open",
    }
