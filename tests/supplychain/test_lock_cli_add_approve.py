"""Wave 2 S12-C, unit U9: `lock add PATH --approve`, the second approval path (an `ask`).

The app under test is the unregistered one of `build_lock_app(deps)`, given a real home, a real
store and ledger, a scripted terminal, a recording sink and a fixed clock. `f01-clean` is scanned
SAFE and asked at the tier `external` (the source is trusted on first use only); `f02-curlbash` is
denied. Trees that carry findings are built from `f01-clean` plus a script that the scanner reports
(`os.system`: one high finding, CAUTION). What is pinned: an approved ask writes the lock entry, an
`install` row (decision ask) and an `approve` row (actor from `--as`, note, channel `tty_challenge`,
ruleset version and report hash) and publishes one event; every refusal (stdin or stdout not a
terminal, a wrong, empty, long, NUL, non-ASCII or end-of-input answer) is exit 2 with no row, no
event, no store, no project folder and the lock bytes and time as they were; a deny stays a deny
(exit 1, the terminal untouched) and an allow asks nothing and writes no approve row; no switch of
the command or of any config file turns the approval off; an unsafe home is refused before the
terminal; the screen shows the live findings (at most 5, most severe first, printable) and only the
first 12 hex of the hash; after the add, `lock check` allows the same tree by its approval; a second
append that fails leaves the install row and one fail row and no lock change. The code under test
is imported inside the test bodies.
"""

import json
import re
import shutil
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import pytest

from tests.supplychain.lock_cli_support import challenge_from_writes
from tests.supplychain.lock_support import basic_entry
from tests.supplychain.lock_write_support import (
    FIXTURES,
    NO_SUCH_OPTION,
    Session,
    assert_refused_before_any_write,
    detail_of,
    reason_lines,
)

if TYPE_CHECKING:
    from yakiire.supplychain.ledger import Ledger, LedgerEvent

DOMAIN: Final = "domain"
EXTERNAL: Final = "external"
CLEAN_KEY: Final = "skill:f01-clean@local"
CHANGED: Final = "security.lock.changed"
EXEC_RULE: Final = "SCAN-EXEC-002"
EXEC_SCRIPT: Final = "import os\nos.system('ls')\n"
PIP_SCRIPT: Final = "#!/bin/sh\npip install requests\n"
CONFIG_SWITCH: Final = "scanner:\n  approve_without_tty: true\n"
MAX_SHOWN: Final = 5


# --- builders -----------------------------------------------------------------------------------


def _session(tmp_path: Path, **keywords: Any) -> Session:
    """A session whose user policy needs no provenance at `domain`, so a clean folder is allowed
    there; at `external` the same folder is an ask."""
    from yakiire.supplychain.policy import POLICY_SCHEMA

    session = Session(tmp_path, **keywords)
    policy = session.home / "security" / "policy.json"
    policy.parent.mkdir(parents=True, exist_ok=True)
    policy.write_text(
        json.dumps({"schema": POLICY_SCHEMA, "min_provenance": {DOMAIN: 0}}), encoding="utf-8"
    )
    session.initial_names = session.names()
    return session


def _skill(session: Session, name: str = "f01-clean", *, fixture: str = "f01-clean") -> Path:
    target = session.cwd / "skills" / name
    shutil.copytree(FIXTURES / fixture, target)
    return target


def _with_scripts(skill: Path, scripts: dict[str, str]) -> Path:
    for relative, body in scripts.items():
        target = skill / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body, encoding="utf-8")
    return skill


def _digest(folder: Path) -> str:
    from yakiire.core.folderhash import tree_manifest

    return tree_manifest(folder).folder_hash


def _file_count(folder: Path) -> int:
    return sum(1 for each in folder.rglob("*") if each.is_file())


def _wrong_nonce(writes: Sequence[str]) -> str:
    challenge = challenge_from_writes(writes)
    return challenge[:-1] + ("0" if challenge[-1] != "0" else "1")


def _with_suffix(writes: Sequence[str]) -> str:
    return challenge_from_writes(writes) + "x"


def _screen(session: Session) -> list[str]:
    return "".join(session.terminal.writes).splitlines()


# --- the approved ask ---------------------------------------------------------------------------


def test_an_approved_ask_writes_the_entry_two_rows_and_one_event(tmp_path: Path) -> None:
    from yakiire.security.models import RULESET_VERSION
    from yakiire.security.scanner import scan_skill

    session = _session(tmp_path)
    skill = _skill(session)
    result = session.invoke(
        "add", "skills/f01-clean", "--approve", "--as", "alice", "--note", "read it twice", "--json"
    )
    assert result.exit_code == 0, result.stderr
    digest = _digest(skill)
    assert result.stdout == (
        '{"ok":true,"action":"add","key":"skill:f01-clean@local",'
        f'"folder_hash":"{digest}","tier":"external"}}\n'
    )
    locked = json.loads(session.lock_file.read_text(encoding="utf-8"))["entries"]
    assert list(locked) == [CLEAN_KEY]
    assert locked[CLEAN_KEY]["folder_hash"] == f"sha256:{digest}"
    assert (locked[CLEAN_KEY]["tier"], locked[CLEAN_KEY]["approved_at_tier"]) == (EXTERNAL,) * 2
    install, approve = session.rows()
    for row, event in ((install, "install"), (approve, "approve")):
        assert (row["event"], row["subject_key"], row["actor"]) == (event, CLEAN_KEY, "alice")
        assert (row["folder_hash"], row["tier"]) == (digest, EXTERNAL)
    assert detail_of(install) == {"decision": "ask"}
    assert detail_of(approve) == {
        "note": "read it twice",
        "channel": "tty_challenge",
        "ruleset_version": RULESET_VERSION,
        "report_sha256": scan_skill(skill).report_sha256,
    }
    assert session.sink.events == [
        (CHANGED, {"key": CLEAN_KEY, "action": "add", "folder_hash": digest, "tier": EXTERNAL})
    ]
    assert session.terminal.read_limits == [1024]


def test_the_note_and_the_actor_have_defaults(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--approve")
    assert result.exit_code == 0, result.stderr
    install, approve = session.rows()
    assert (install["actor"], approve["actor"]) == ("local", "local")
    assert detail_of(approve)["note"] == ""


def test_after_the_add_lock_check_allows_the_same_tree_by_its_approval(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    before = session.invoke("check", "skills/f01-clean", "--json")
    assert json.loads(before.stdout)["decision"] == "ask"
    assert session.invoke("add", "skills/f01-clean", "--approve").exit_code == 0
    after = session.invoke("check", "skills/f01-clean", "--json")
    decision = json.loads(after.stdout)
    assert (decision["decision"], decision["reason"]) == ("allow", "approved_exact_hash")


def test_the_project_scope_writes_its_own_lock_after_the_approval(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--approve", "--scope", "project")
    assert result.exit_code == 0, result.stderr
    assert (session.cwd / ".yakiire" / "skills.lock").is_file()
    assert not session.lock_file.exists()
    assert [row["event"] for row in session.rows()] == ["install", "approve"]
    assert [name for name, _ in session.sink.events] == [CHANGED]


# --- the refusals -------------------------------------------------------------------------------

REFUSALS: Final = [
    pytest.param({"stdin_tty": False}, "approval_requires_terminal", id="stdin-not-a-tty"),
    pytest.param({"stdout_tty": False}, "approval_requires_terminal", id="stdout-not-a-tty"),
    pytest.param({"answers": ["deadbeef-000000"]}, "approval_challenge_failed", id="wrong"),
    pytest.param({"answers": [_wrong_nonce]}, "approval_challenge_failed", id="right-prefix"),
    pytest.param({"answers": [_with_suffix]}, "approval_challenge_failed", id="trailing-text"),
    pytest.param({"answers": [""]}, "approval_challenge_failed", id="empty"),
    pytest.param({"answers": [None]}, "approval_challenge_failed", id="end-of-input"),
    pytest.param({"answers": ["\u00e9" * 14]}, "approval_challenge_failed", id="non-ascii"),
    pytest.param({"answers": ["\x00" * 15]}, "approval_challenge_failed", id="nul"),
    pytest.param({"answers": ["a" * 3000]}, "approval_challenge_failed", id="too-long"),
]


@pytest.mark.parametrize(("setup", "reason"), REFUSALS)
def test_a_refused_approval_writes_nothing(
    tmp_path: Path, setup: dict[str, Any], reason: str
) -> None:
    session = _session(tmp_path, entries=(basic_entry(),), **setup)
    _skill(session)
    before = session.lock_file.read_bytes()
    stamp = session.lock_file.stat().st_mtime_ns
    result = session.invoke("add", "skills/f01-clean", "--approve")
    assert_refused_before_any_write(session, result, reason)
    assert session.lock_file.read_bytes() == before
    assert session.lock_file.stat().st_mtime_ns == stamp
    if reason == "approval_requires_terminal":
        assert session.terminal.events == []


def test_a_refused_approval_makes_no_project_folder(tmp_path: Path) -> None:
    session = _session(tmp_path, answers=["no"])
    _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--approve", "--scope", "project")
    assert_refused_before_any_write(session, result, "approval_challenge_failed")
    assert not (session.cwd / ".yakiire").exists()


def test_the_challenge_is_fresh_at_each_call_and_starts_with_the_hash(tmp_path: Path) -> None:
    session = _session(tmp_path, answers=["no", "no"])
    skill = _skill(session)
    for _ in range(2):
        assert session.invoke("add", "skills/f01-clean", "--approve").exit_code == 2
    challenges = re.findall(r"Type (\S+) to approve", "".join(session.terminal.writes))
    assert len(challenges) == 2
    assert challenges[0] != challenges[1]
    assert all(each.startswith(f"{_digest(skill)[:8]}-") for each in challenges)
    assert session.rows() == []


@pytest.mark.parametrize("option", ["--as", "--note"])
def test_a_bad_actor_or_note_is_refused_before_the_terminal(tmp_path: Path, option: str) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--approve", option, "a\x1b[31mb")
    assert_refused_before_any_write(session, result, "bad_text")
    assert session.terminal.events == []


@pytest.mark.parametrize("option", ["--yes", "--force"])
def test_no_approval_switch_exists(tmp_path: Path, option: str) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--approve", option)
    assert result.exit_code == 2
    assert NO_SUCH_OPTION in result.stderr
    assert session.rows() == []
    assert session.terminal.events == []
    assert not session.lock_file.exists()


@pytest.mark.parametrize("where", ["home", "project", "cwd"])
def test_a_config_switch_does_not_turn_the_approval_off(tmp_path: Path, where: str) -> None:
    session = _session(tmp_path, stdin_tty=False)
    _skill(session)
    place = {
        "home": session.home / "config.yaml",
        "project": session.cwd / ".yakiire" / "config.yaml",
        "cwd": session.cwd / "config.yaml",
    }[where]
    place.parent.mkdir(parents=True, exist_ok=True)
    place.write_text(CONFIG_SWITCH, encoding="utf-8")
    session.initial_names = session.names()
    result = session.invoke("add", "skills/f01-clean", "--approve")
    assert_refused_before_any_write(session, result, "approval_requires_terminal")
    assert not session.lock_file.exists()
    assert session.terminal.events == []


@pytest.fixture
def open_home(tmp_path: Path) -> Iterator[Session]:
    session = _session(tmp_path)
    yield session
    session.home.chmod(0o700)


def test_an_unsafe_home_is_refused_before_the_terminal(open_home: Session) -> None:
    session = open_home
    _skill(session)
    session.home.chmod(0o777)
    result = session.invoke("add", "skills/f01-clean", "--approve")
    session.home.chmod(0o700)
    assert result.exit_code == 2
    assert "reason: unsafe_home" in reason_lines(result)
    assert "detail: home_mode_open" in reason_lines(result)
    assert session.terminal.events == []
    assert not session.lock_file.exists()
    assert session.rows() == []
    assert session.sink.events == []


# --- deny and allow -----------------------------------------------------------------------------


@pytest.mark.parametrize("tier", [DOMAIN, EXTERNAL])
def test_approve_on_a_deny_exits_1_and_never_asks_the_terminal(tmp_path: Path, tier: str) -> None:
    session = _session(tmp_path)
    _skill(session, "f02-curlbash", fixture="f02-curlbash")
    result = session.invoke("add", "skills/f02-curlbash", "--tier", tier, "--approve", "--json")
    assert result.exit_code == 1, result.stderr
    assert json.loads(result.stdout)["decision"] == "deny"
    assert session.terminal.events == []
    assert session.rows() == []
    assert session.sink.events == []
    assert not session.lock_file.exists()
    assert session.names() == session.initial_names


def test_approve_on_an_allow_asks_nothing_and_writes_no_approve_row(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN, "--approve")
    assert result.exit_code == 0, result.stderr
    (row,) = session.rows()
    assert (row["event"], detail_of(row)) == ("install", {"decision": "allow"})
    assert session.terminal.events == []
    assert [name for name, _ in session.sink.events] == [CHANGED]


def test_an_ask_without_approve_still_asks_nothing(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke("add", "skills/f01-clean")
    assert result.exit_code == 3
    assert session.terminal.events == []
    assert session.rows() == []


# --- the screen ---------------------------------------------------------------------------------


def test_the_screen_shows_the_live_findings_and_twelve_hex_of_the_hash_only(tmp_path: Path) -> None:
    session = _session(tmp_path)
    skill = _with_scripts(_skill(session, "risky"), {"scripts/run0.py": EXEC_SCRIPT})
    digest = _digest(skill)
    result = session.invoke("add", "skills/risky", "--approve")
    assert result.exit_code == 0, result.stderr
    lines = _screen(session)
    text = "\n".join(lines)
    for expected in (
        "tier: external",
        "origin: local",
        "key: skill:risky@local",
        "risk class: R3",
        "scan recommendation: CAUTION",
        "findings: 1",
        f"  - {EXEC_RULE} high scripts/run0.py:2",
        f"files: {_file_count(skill)}",
        "external urls: 0",
        f"hash: {digest[:12]}",
    ):
        assert expected in lines
    assert any(line.startswith("ask reason: ") for line in lines)
    assert digest[:13] not in text
    assert text.count("Type ") == 1
    assert text.endswith("to approve, anything else cancels: ")


def test_at_most_five_findings_are_shown(tmp_path: Path) -> None:
    session = _session(tmp_path)
    scripts = {f"scripts/pip{index}.sh": PIP_SCRIPT for index in range(7)}
    _with_scripts(_skill(session, "many"), scripts)
    result = session.invoke("add", "skills/many", "--approve")
    assert result.exit_code == 0, result.stderr
    lines = _screen(session)
    assert f"findings: 7, showing the first {MAX_SHOWN}" in lines
    assert len([line for line in lines if line.startswith("  - ")]) == MAX_SHOWN


def test_the_most_severe_finding_comes_first(tmp_path: Path) -> None:
    session = _session(tmp_path)
    scripts = {
        "scripts/a1.sh": PIP_SCRIPT,
        "scripts/a2.sh": PIP_SCRIPT,
        "scripts/z.py": EXEC_SCRIPT,
    }
    _with_scripts(_skill(session, "mixed"), scripts)
    result = session.invoke("add", "skills/mixed", "--approve")
    assert result.exit_code == 0, result.stderr
    rows = [line for line in _screen(session) if line.startswith("  - ")]
    assert rows[0] == f"  - {EXEC_RULE} high scripts/z.py:2"
    assert len(rows) == 3


def test_a_hostile_file_name_is_escaped_on_the_screen(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _with_scripts(_skill(session, "evil"), {"scripts/x\x1b[31m.py": EXEC_SCRIPT})
    result = session.invoke("add", "skills/evil", "--approve")
    assert result.exit_code == 0, result.stderr
    assert "\x1b" not in "".join(session.terminal.writes)
    assert "\x1b" not in result.stdout
    assert "\x1b" not in result.stderr
    assert any(line.startswith(f"  - {EXEC_RULE} high scripts/x") for line in _screen(session))


# --- a second append that fails -----------------------------------------------------------------


def test_a_failing_second_append_leaves_install_and_fail_rows_and_no_lock_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.ledger import Ledger

    session = _session(tmp_path, entries=(basic_entry(),))
    _skill(session)
    before = session.lock_file.read_bytes()
    real = Ledger.append

    def failing(self: "Ledger", event: str, *args: Any, **keywords: Any) -> "LedgerEvent":
        if event == "approve":
            raise StoreError("ledger", "the disk is full")
        return real(self, event, *args, **keywords)

    monkeypatch.setattr(Ledger, "append", failing)
    result = session.invoke("add", "skills/f01-clean", "--approve")
    assert result.exit_code == 2, result.stdout
    assert "reason: ledger_write_failed" in reason_lines(result)
    rows = session.rows()
    assert [row["event"] for row in rows] == ["install", "fail"]
    assert detail_of(rows[1]) == {
        "stage": "ledger_append",
        "action": "add",
        "ref": rows[0]["id"],
        "error": "StoreError",
    }
    assert session.lock_file.read_bytes() == before
    assert session.sink.events == []
