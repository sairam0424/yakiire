"""Wave 2 S12-C, unit U6: `lock check PATH`, through Typer's CliRunner.

The app under test is the unregistered one of `build_lock_app(deps)`, given a real home, a real
store and ledger, a scripted terminal that must stay untouched, a recording sink that must stay
empty, a fixed clock, and a folder of the test as the current folder. The skill folders are copies
of the two fixtures of `tests/fixtures/security`: `f01-clean` (scan SAFE, risk class R0) and
`f02-curlbash` (scan DO_NOT_INSTALL). What is pinned: the exit table (allow 0, deny 1, ask 3 with
`reason: security_refusal` on standard error and the decision on standard output, any refusal 2);
the golden text and the golden compact JSON line of the decision; an approval for exactly this hash
and tier is an allow and the same hash at another tier still asks; the scan reaches the gate
(a clean
folder is allowed where the provenance rule lets it); a revoked hash and a tampered ledger are
denies; the effective policy (user policy, project policy and its notes); a check that writes
nothing, in a populated home, in a home without a store and in a home that does not exist; an unsafe
home, a PATH that is not a folder, texts that hold control characters, a tier that is not a tier, an
unknown option; and the two pure renderers on a decision made of hostile text. The code under test
is imported inside the test bodies.
"""

import hashlib
import json
import shutil
import stat
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Final

import pytest
from typer.testing import CliRunner, Result

from tests.supplychain.ledger_support import edit_column
from tests.supplychain.lock_cli_support import FakeTerminal, RecordingSink, make_home

if TYPE_CHECKING:
    from yakiire.supplychain.baseline_event import LedgerHandle
    from yakiire.supplychain.ledger import LedgerEvent
    from yakiire.supplychain.lock_context import LockDeps

FIXTURES: Final = Path(__file__).resolve().parents[1] / "fixtures" / "security"
FIXED_MS: Final = 1_800_000_000_000
REFUSAL: Final = "reason: security_refusal"
GOLDEN_ASK_JSON: Final = (
    '{"decision":"ask","reason":"external_source_tofu","required":{"tier":"external",'
    '"min_provenance":0,"feed_max_age_hours":168,"approval":"exact_hash"},"observed":'
    '{"evaluated_at":"2027-01-15T08:00:00Z","tier":"external","kind":"skill",'
    '"recommendation":"SAFE","is_complete":true,"risk_class":"R0","provenance_level":0,'
    '"sanction":"unknown","revoked":false,"revocation_kind":null,"revocation_source":null,'
    '"feed":"none","feed_age_hours":null,"warnings":[],"approvals":0,"symlinks":0,'
    '"special_files":0},"scanned_hash":"%s"}\n'
)
GOLDEN_ASK_TEXT: Final = (
    "decision: ask\n"
    "reason: external_source_tofu\n"
    "required:\n"
    "  tier: external\n"
    "  min_provenance: 0\n"
    "  feed_max_age_hours: 168\n"
    "  approval: exact_hash\n"
    "observed:\n"
    "  evaluated_at: 2027-01-15T08:00:00Z\n"
    "  tier: external\n"
    "  kind: skill\n"
    "  recommendation: SAFE\n"
    "  is_complete: true\n"
    "  risk_class: R0\n"
    "  provenance_level: 0\n"
    "  sanction: unknown\n"
    "  revoked: false\n"
    "  revocation_kind: -\n"
    "  revocation_source: -\n"
    "  feed: none\n"
    "  feed_age_hours: -\n"
    "  warnings: -\n"
    "  approvals: 0\n"
    "  symlinks: 0\n"
    "  special_files: 0\n"
    "scanned_hash: %s\n"
)


# --- builders -----------------------------------------------------------------------------------


def _deps(tmp_path: Path) -> "LockDeps":
    import dataclasses

    from yakiire.core.clock import FixedClock
    from yakiire.supplychain.lock_context import default_deps

    cwd = tmp_path / "cwd"
    cwd.mkdir(exist_ok=True)
    return dataclasses.replace(
        default_deps(),
        clock=FixedClock(FIXED_MS),
        environ={},
        terminal=FakeTerminal(),
        sink=RecordingSink(),
        cwd=cwd,
    )


def _invoke(
    tmp_path: Path,
    args: Sequence[str],
    *,
    home: Path | None = None,
    deps: "LockDeps | None" = None,
) -> Result:
    from yakiire.supplychain.cli_lock import build_lock_app

    tail = [] if home is None else ["--home", str(home)]
    app = build_lock_app(_deps(tmp_path) if deps is None else deps)
    return CliRunner().invoke(app, [*args, *tail])


def _skill(tmp_path: Path, fixture: str = "f01-clean") -> Path:
    """A copy of a fixture; the current folder of the test exists from here on (not a change)."""
    (tmp_path / "cwd").mkdir(parents=True, exist_ok=True)
    target = tmp_path / "skills" / fixture
    shutil.copytree(FIXTURES / fixture, target)
    return target


def _digest(folder: Path) -> str:
    from yakiire.core.folderhash import tree_manifest

    return tree_manifest(folder).folder_hash


def _writable(home: Path) -> "LedgerHandle":
    from yakiire.core.clock import SystemClock
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.baseline_event import ledger_for

    clock = SystemClock()
    handle = ledger_for(home, clock, UlidGenerator(clock), write=True)
    assert handle is not None
    return handle


def _approve(home: Path, folder: Path, tier: str = "external") -> "LedgerEvent":
    handle = _writable(home)
    try:
        return handle.ledger.append(
            "approve",
            f"skill:{folder.name}@local",
            folder_hash=_digest(folder),
            tier=tier,
            actor="alice",
            detail={"note": "reviewed", "channel": "tty_challenge"},
        )
    finally:
        handle.close()


def _revoke_hash(home: Path, digest: str) -> None:
    from yakiire.core.clock import SystemClock
    from yakiire.supplychain.revocation import add_local_revocation

    handle = _writable(home)
    try:
        add_local_revocation(
            handle.conn,
            kind="skill_sha256",
            value=digest,
            asset_kind=None,
            reason="test revocation",
            reference=None,
            now_ms=SystemClock().now_ms(),
        )
    finally:
        handle.close()


def _write_policy(path: Path, **keys: object) -> None:
    from yakiire.supplychain.policy import POLICY_SCHEMA

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"schema": POLICY_SCHEMA, **keys}), encoding="utf-8")


def _snapshot(root: Path) -> list[tuple[str, int, int, str]]:
    rows: list[tuple[str, int, int, str]] = []
    for each in sorted(root.rglob("*")):
        info = each.lstat()
        digest = hashlib.sha256(each.read_bytes()).hexdigest() if each.is_file() else "-"
        rows.append(
            (str(each.relative_to(root)), stat.S_IMODE(info.st_mode), info.st_mtime_ns, digest)
        )
    return rows


def _reason_lines(result: Result) -> list[str]:
    return result.stderr.splitlines()


# --- the exit table -----------------------------------------------------------------------------


def test_an_ask_is_exit_3_with_the_decision_on_stdout_and_the_refusal_on_stderr(
    tmp_path: Path,
) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    result = _invoke(tmp_path, ["check", str(skill)], home=home)
    assert result.exit_code == 3
    assert result.stdout == GOLDEN_ASK_TEXT % _digest(skill)
    assert result.stderr == REFUSAL + "\n"


def test_an_ask_with_json_prints_the_golden_compact_line_and_the_refusal(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    result = _invoke(tmp_path, ["check", str(skill), "--json"], home=home)
    assert result.exit_code == 3
    assert result.stdout == GOLDEN_ASK_JSON % _digest(skill)
    assert result.stderr == REFUSAL + "\n"
    assert list(json.loads(result.stdout)) == [
        "decision",
        "reason",
        "required",
        "observed",
        "scanned_hash",
    ]


def test_an_approved_hash_at_the_same_tier_is_an_allow_exit_0(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    _approve(home, skill)
    result = _invoke(tmp_path, ["check", str(skill), "--json"], home=home)
    assert result.exit_code == 0, result.stderr
    document = json.loads(result.stdout)
    assert (document["decision"], document["reason"]) == ("allow", "approved_exact_hash")
    assert document["observed"]["approvals"] == 1
    assert document["scanned_hash"] == _digest(skill)
    assert result.stderr == ""


def test_the_same_hash_at_another_tier_still_asks(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    _approve(home, skill, tier="external")
    result = _invoke(tmp_path, ["check", str(skill), "--tier", "domain", "--json"], home=home)
    assert result.exit_code == 3
    document = json.loads(result.stdout)
    assert (document["decision"], document["reason"]) == (
        "ask",
        "provenance_shortfall_attestation_none",
    )
    assert document["observed"]["approvals"] == 0
    assert REFUSAL in _reason_lines(result)


def test_another_hash_at_the_approved_tier_still_asks(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    _approve(home, skill)
    (skill / "SKILL.md").write_text("changed after the approval\n", encoding="utf-8")
    result = _invoke(tmp_path, ["check", str(skill), "--json"], home=home)
    assert result.exit_code == 3
    assert json.loads(result.stdout)["reason"] == "external_source_tofu"


def test_the_scan_reaches_the_gate_so_a_clean_folder_can_be_allowed(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    _write_policy(home / "security" / "policy.json", min_provenance={"domain": 0})
    result = _invoke(tmp_path, ["check", str(skill), "--tier", "domain", "--json"], home=home)
    assert result.exit_code == 0, result.stderr
    document = json.loads(result.stdout)
    assert (document["decision"], document["reason"]) == ("allow", "evidence_sufficient")
    assert document["observed"]["recommendation"] == "SAFE"
    assert document["observed"]["is_complete"] is True


def test_a_folder_the_scan_rejects_is_a_deny_exit_1(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path, "f02-curlbash")
    result = _invoke(tmp_path, ["check", str(skill), "--json"], home=home)
    assert result.exit_code == 1
    document = json.loads(result.stdout)
    assert (document["decision"], document["reason"]) == ("deny", "scan_do_not_install")
    assert document["observed"]["recommendation"] == "DO_NOT_INSTALL"
    assert result.stderr == ""


def test_an_approval_never_turns_a_deny_into_an_allow(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path, "f02-curlbash")
    _approve(home, skill)
    result = _invoke(tmp_path, ["check", str(skill), "--json"], home=home)
    assert result.exit_code == 1
    assert json.loads(result.stdout)["reason"] == "scan_do_not_install"


def test_a_revoked_hash_in_the_store_is_a_deny_even_with_an_approval(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    _approve(home, skill)
    _revoke_hash(home, _digest(skill))
    result = _invoke(tmp_path, ["check", str(skill), "--json"], home=home)
    assert result.exit_code == 1
    document = json.loads(result.stdout)
    assert (document["decision"], document["reason"]) == ("deny", "revoked")
    assert document["observed"]["revoked"] is True
    assert document["observed"]["revocation_kind"] == "skill_sha256"


def test_a_tampered_ledger_makes_the_ask_a_deny_exit_1(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    event = _approve(home, skill)
    handle = _writable(home)
    try:
        edit_column(handle.conn, event.id, "actor", "mallory")
    finally:
        handle.close()
    result = _invoke(tmp_path, ["check", str(skill), "--json"], home=home)
    assert result.exit_code == 1
    document = json.loads(result.stdout)
    assert (document["decision"], document["reason"]) == ("deny", "ledger_tampered")


def test_the_tier_and_origin_options_are_used(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    result = _invoke(
        tmp_path,
        ["check", str(skill), "--tier", "core", "--origin", "acme", "--version", "1.2", "--json"],
        home=home,
    )
    document = json.loads(result.stdout)
    assert document["required"]["tier"] == "core"
    assert document["observed"]["tier"] == "core"
    assert (document["decision"], document["reason"]) == ("deny", "provenance_shortfall")
    assert result.exit_code == 1


def test_a_relative_path_is_taken_from_the_current_folder(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    deps = _deps(tmp_path)
    shutil.copytree(FIXTURES / "f01-clean", deps.cwd / "mine")
    result = _invoke(tmp_path, ["check", "mine", "--json"], home=home, deps=deps)
    assert result.exit_code == 3
    assert json.loads(result.stdout)["scanned_hash"] == _digest(deps.cwd / "mine")


# --- the policy ---------------------------------------------------------------------------------


def test_the_project_policy_can_forbid_a_hash(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    deps = _deps(tmp_path)
    _write_policy(
        deps.cwd / ".yakiire" / "security-policy.json",
        forbidden_indicators=[{"kind": "skill_sha256", "sha256": _digest(skill)}],
    )
    result = _invoke(tmp_path, ["check", str(skill), "--json"], home=home, deps=deps)
    assert result.exit_code == 1
    document = json.loads(result.stdout)
    assert (document["reason"], document["observed"]["sanction"]) == ("revoked", "forbidden")


def test_a_project_policy_that_loosens_is_ignored_with_a_note_on_stderr(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    deps = _deps(tmp_path)
    _write_policy(deps.cwd / ".yakiire" / "security-policy.json", min_provenance={"domain": 0})
    result = _invoke(tmp_path, ["check", str(skill), "--tier", "domain"], home=home, deps=deps)
    assert result.exit_code == 3
    lines = _reason_lines(result)
    assert any(line.startswith("note: ") and "min_provenance.domain" in line for line in lines)
    assert lines[-1] == REFUSAL


def test_an_invalid_policy_is_exit_2_with_reason_policy_invalid(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    (home / "security").mkdir()
    (home / "security" / "policy.json").write_text("{", encoding="utf-8")
    result = _invoke(tmp_path, ["check", str(skill)], home=home)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "reason: policy_invalid" in _reason_lines(result)


# --- a check writes nothing and asks nobody -----------------------------------------------------


@pytest.mark.parametrize("outcome", ["ask", "allow", "deny"])
def test_a_check_changes_nothing_in_a_home_with_a_store(tmp_path: Path, outcome: str) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path, "f02-curlbash" if outcome == "deny" else "f01-clean")
    if outcome == "allow":
        _approve(home, skill)
    else:
        other = _skill(tmp_path / "other")
        (other / "SKILL.md").write_text("another skill\n", encoding="utf-8")
        _approve(home, other)
    deps = _deps(tmp_path)
    before = _snapshot(tmp_path)
    result = _invoke(tmp_path, ["check", str(skill)], home=home, deps=deps)
    assert result.exit_code == {"ask": 3, "allow": 0, "deny": 1}[outcome]
    assert _snapshot(tmp_path) == before
    assert isinstance(deps.sink, RecordingSink) and deps.sink.events == []
    assert isinstance(deps.terminal, FakeTerminal) and deps.terminal.events == []


def test_a_check_makes_no_store_in_a_home_that_has_none(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    before = _snapshot(tmp_path)
    result = _invoke(tmp_path, ["check", str(skill)], home=home)
    assert result.exit_code == 3
    assert list(home.iterdir()) == []
    assert _snapshot(tmp_path) == before


def test_a_check_in_a_home_that_does_not_exist_creates_nothing(tmp_path: Path) -> None:
    home = tmp_path / "no-home-yet"
    skill = _skill(tmp_path)
    result = _invoke(tmp_path, ["check", str(skill), "--json"], home=home)
    assert result.exit_code == 3
    assert result.stdout == GOLDEN_ASK_JSON % _digest(skill)
    assert not home.exists()
    assert not (tmp_path / "cwd" / ".yakiire").exists()


def test_decide_with_a_read_ledger_makes_no_store_and_hands_the_scan_to_the_gate(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.lock_gate import decide, scan_candidate, valid_tier

    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    deps = _deps(tmp_path)
    scan, candidate = scan_candidate(
        skill, tier=valid_tier("external"), origin="local", version=None, deps=deps
    )
    decision = decide(candidate, scan, home=home, deps=deps, write_ledger=False)
    assert (decision.decision, decision.reason) == ("ask", "external_source_tofu")
    assert decision.observed["recommendation"] == "SAFE"
    assert decision.scanned_hash == _digest(skill)
    assert list(home.iterdir()) == []


# --- refusals -----------------------------------------------------------------------------------


def test_an_unsafe_home_is_exit_2_with_reason_unsafe_home_and_its_cause(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    home.chmod(0o755)
    skill = _skill(tmp_path)
    result = _invoke(tmp_path, ["check", str(skill)], home=home)
    assert result.exit_code == 2
    assert result.stdout == ""
    lines = _reason_lines(result)
    assert "reason: unsafe_home" in lines
    assert "detail: home_mode_open" in lines


@pytest.mark.parametrize("kind", ["missing", "file"])
def test_a_path_that_is_not_a_folder_is_exit_2_with_reason_bad_usage(
    tmp_path: Path, kind: str
) -> None:
    home = make_home(tmp_path)
    target = tmp_path / "nothing-here"
    if kind == "file":
        target.write_text("not a folder\n", encoding="utf-8")
    result = _invoke(tmp_path, ["check", str(target)], home=home)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "reason: bad_usage" in _reason_lines(result)
    assert list(home.iterdir()) == []


@pytest.mark.parametrize(
    "option", ["--origin", "--version", "--as"], ids=lambda option: option.lstrip("-")
)
@pytest.mark.parametrize("value", ["bad\x1b[31mtext", "tab\there", "x" * 201])
def test_a_text_option_with_a_control_character_or_too_long_is_refused_at_parse_time(
    tmp_path: Path, option: str, value: str
) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    before = _snapshot(tmp_path)
    result = _invoke(tmp_path, ["check", str(skill), option, value], home=home)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "reason: bad_text" in _reason_lines(result)
    assert "\x1b" not in result.stderr
    assert _snapshot(tmp_path) == before


def test_a_tier_that_is_not_one_of_the_four_is_exit_2_with_reason_bad_usage(
    tmp_path: Path,
) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    result = _invoke(tmp_path, ["check", str(skill), "--tier", "team"], home=home)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "reason: bad_usage" in _reason_lines(result)


def test_an_empty_origin_is_exit_2_with_reason_bad_usage(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    result = _invoke(tmp_path, ["check", str(skill), "--origin", "  "], home=home)
    assert result.exit_code == 2
    assert "reason: bad_usage" in _reason_lines(result)


@pytest.mark.parametrize("flag", ["--yes", "--force", "--output", "--approve"])
def test_an_unknown_option_is_exit_2_and_nothing_is_written(tmp_path: Path, flag: str) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    before = _snapshot(tmp_path)
    result = _invoke(tmp_path, ["check", str(skill), flag], home=home)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert _snapshot(tmp_path) == before


def test_a_failure_with_json_prints_the_error_object_and_the_text_lines(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    result = _invoke(tmp_path, ["check", str(tmp_path / "gone"), "--json"], home=home)
    assert result.exit_code == 2
    assert result.stdout.count("\n") == 1
    document = json.loads(result.stdout)
    assert (document["ok"], document["reason"]) == (False, "bad_usage")
    assert "reason: bad_usage" in _reason_lines(result)


# --- the --as echo ------------------------------------------------------------------------------


def test_as_is_echoed_in_the_text_output_only(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    skill = _skill(tmp_path)
    text = _invoke(tmp_path, ["check", str(skill), "--as", "alice"], home=home)
    document = _invoke(tmp_path, ["check", str(skill), "--as", "alice", "--json"], home=home)
    assert text.stdout == GOLDEN_ASK_TEXT % _digest(skill) + "as: alice\n"
    assert document.stdout == GOLDEN_ASK_JSON % _digest(skill)


# --- the renderers on hostile text --------------------------------------------------------------


def _hostile_decision() -> "object":
    from yakiire.supplychain.gate import GateDecision

    return GateDecision(
        decision="ask",
        reason="bad\x1b[31mreason",
        required={"tier": "ext\x07ernal", "min_provenance": 0},
        observed={"note": "caf\u00e9\x1b]0;title\x07", "warnings": ("a\x1bb",)},
        scanned_hash="ab\x1bcd",
    )


def test_the_text_form_shows_control_characters_as_escapes() -> None:
    from yakiire.supplychain.gate import GateDecision
    from yakiire.supplychain.lock_check_cmd import decision_text

    decision = _hostile_decision()
    assert isinstance(decision, GateDecision)
    shown = decision_text(decision, "al\x1bice")
    assert "\x1b" not in shown and "\x07" not in shown
    assert shown.count("\n") == len(shown.splitlines())
    assert shown.splitlines()[1].startswith("reason: bad")
    assert shown.splitlines()[-1].startswith("as: al")


def test_the_json_form_is_one_ascii_line_in_library_key_order() -> None:
    from yakiire.supplychain.gate import GateDecision
    from yakiire.supplychain.lock_check_cmd import decision_json

    decision = _hostile_decision()
    assert isinstance(decision, GateDecision)
    line = decision_json(decision)
    assert line.isascii()
    assert "\\u00e9" in line
    assert line.count("\n") == 1 and line.endswith("}\n")
    assert json.loads(line) == decision.to_dict()
