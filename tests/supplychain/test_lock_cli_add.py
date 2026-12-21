"""Wave 2 S12-C, unit U8: `lock add PATH` (allow, deny and an unanswered ask), through CliRunner.

The app under test is the unregistered one of `build_lock_app(deps)`, given a real home, a real
store and ledger, a scripted terminal that must stay untouched, a recording sink and a fixed clock.
The skill folders are copies of the fixtures of `tests/fixtures/security`: `f01-clean` (scan SAFE,
risk class R0, allowed at the tier `domain` once the user policy needs no provenance there, asked
at the tier `external`) and `f02-curlbash` (scan DO_NOT_INSTALL, denied). What is pinned: the lock
bytes of an allow (the format of the golden lock, rebuilt here from the scan and the options), the
one `install` row with `{"decision": "allow"}`, the one `security.lock.changed` event, the mode of
the lock file under three umasks, one scan and one hash, a deny and an unanswered ask that write
nothing (not even the project folder), an approval already in the ledger that turns an ask into an
allow, the source path rule (an absolute path outside the root, `.`, the root, a link, a link on
the way, a `..` segment: exit 2 with no scan and no row), a plugin key, a bad commit, an unsafe
home refused before the scan, hostile names escaped, a ledger that fails and a lock write that
fails, an existing key replaced, and an unknown option. The code under test is imported inside the
test bodies.
"""

import json
import os
import shutil
import stat
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import pytest

from tests.supplychain.lock_support import HEX_A, basic_entry, umask
from tests.supplychain.lock_write_support import (
    FIXTURES,
    NO_SUCH_OPTION,
    Session,
    assert_refused_before_any_write,
    detail_of,
    reason_lines,
    seed_row,
    write_lock,
)

if TYPE_CHECKING:
    from yakiire.security.models import ScanResult

DOMAIN: Final = "domain"
CLEAN_KEY: Final = "skill:f01-clean@local"
ASK_REASON: Final = "reason: security_refusal"
CHANGED: Final = "security.lock.changed"


# --- builders -----------------------------------------------------------------------------------


def _session(tmp_path: Path, **keywords: Any) -> Session:
    """A session whose user policy needs no provenance at `domain`, so a clean folder is allowed."""
    from yakiire.supplychain.policy import POLICY_SCHEMA

    session = Session(tmp_path, **keywords)
    policy = session.home / "security" / "policy.json"
    policy.parent.mkdir(parents=True, exist_ok=True)
    policy.write_text(
        json.dumps({"schema": POLICY_SCHEMA, "min_provenance": {DOMAIN: 0}}), encoding="utf-8"
    )
    session.initial_names = session.names()
    return session


def _skill(session: Session, name: str = "f01-clean", *, fixture: str | None = None) -> Path:
    target = session.cwd / "skills" / name
    shutil.copytree(FIXTURES / (name if fixture is None else fixture), target)
    return target


def _digest(folder: Path) -> str:
    from yakiire.core.folderhash import tree_manifest

    return tree_manifest(folder).folder_hash


def _scan(folder: Path) -> "ScanResult":
    from yakiire.security.scanner import scan_skill

    return scan_skill(folder)


def _scans(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """Count the scans without changing them: the spy calls the real scanner."""
    import yakiire.security.scanner as scanner

    real = scanner.scan_skill
    calls: list[Path] = []

    def spy(folder: Path, *args: Any, **keywords: Any) -> "ScanResult":
        calls.append(Path(folder))
        return real(folder, *args, **keywords)

    monkeypatch.setattr(scanner, "scan_skill", spy)
    return calls


def _expected_lock_text(
    folder: Path,
    *,
    key: str = CLEAN_KEY,
    name: str = "f01-clean",
    origin: str = "local",
    tier: str = DOMAIN,
    source: dict[str, str] | None = None,
) -> str:
    """The golden lock of one entry, restated in plain JSON from the scan and the options."""
    scan = _scan(folder)
    entry = {
        "approved_at_tier": tier,
        "external_urls": list(scan.features.external_urls),
        "file_count": sum(1 for each in folder.rglob("*") if each.is_file()),
        "folder_hash": f"sha256:{_digest(folder)}",
        "has_scripts": scan.features.has_scripts,
        "kind": "skill",
        "name": name,
        "origin": origin,
        "provenance": {"basis": "tofu", "level": 0},
        "risk_class": scan.features.risk_class,
        "scan": {
            "complete": True,
            "mode": "static",
            "recommendation": "SAFE",
            "report_sha256": f"sha256:{scan.report_sha256}",
            "ruleset_version": "1.0.0",
            "tool": "yakiire-scan",
            "version": "1.0.0",
        },
        "source": source if source is not None else {"path": "skills/f01-clean", "type": "path"},
        "tier": tier,
        "total_bytes": sum(each.stat().st_size for each in folder.rglob("*") if each.is_file()),
    }
    document = {"entries": {key: entry}, "hashAlgorithm": "adr-skill-sha256-v1", "lockVersion": 1}
    return json.dumps(document, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def _approve_row(home: Path, folder: Path, tier: str) -> None:
    from yakiire.core.clock import SystemClock
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.baseline_event import ledger_for

    clock = SystemClock()
    handle = ledger_for(home, clock, UlidGenerator(clock), write=True)
    assert handle is not None
    try:
        handle.ledger.append(
            "approve",
            CLEAN_KEY,
            folder_hash=_digest(folder),
            tier=tier,
            actor="alice",
            detail={"note": "reviewed", "channel": "tty_challenge"},
        )
    finally:
        handle.close()


def _tree(home: Path) -> list[str]:
    """Every path under `home`, relative and sorted: a refusal must leave it exactly as it was."""
    return sorted(str(each.relative_to(home)) for each in home.rglob("*"))


# --- the allow path -----------------------------------------------------------------------------


def test_an_allow_writes_the_golden_lock_one_install_row_and_one_event(tmp_path: Path) -> None:
    session = _session(tmp_path)
    skill = _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN, "--json")
    assert result.exit_code == 0, result.stderr
    digest = _digest(skill)
    assert result.stdout == (
        '{"ok":true,"action":"add","key":"skill:f01-clean@local",'
        f'"folder_hash":"{digest}","tier":"domain"}}\n'
    )
    assert session.lock_file.read_text(encoding="utf-8") == _expected_lock_text(skill)
    (row,) = session.rows()
    assert (row["event"], row["subject_key"], row["actor"]) == ("install", CLEAN_KEY, "local")
    assert (row["folder_hash"], row["tier"]) == (digest, DOMAIN)
    assert detail_of(row) == {"decision": "allow"}
    assert session.sink.events == [
        (
            CHANGED,
            {"key": CLEAN_KEY, "action": "add", "folder_hash": digest, "tier": DOMAIN},
        )
    ]
    assert session.terminal.events == []


def test_the_text_output_names_the_key_the_tier_and_the_short_hash(tmp_path: Path) -> None:
    session = _session(tmp_path)
    skill = _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN)
    assert result.exit_code == 0, result.stderr
    assert result.stdout == f"added: {CLEAN_KEY}\ntier: domain\nhash: {_digest(skill)[:12]}\n"


@pytest.mark.parametrize(("mask", "mode"), [(0o022, 0o644), (0o002, 0o664), (0o000, 0o666)])
def test_the_lock_mode_is_0666_minus_the_umask(tmp_path: Path, mask: int, mode: int) -> None:
    session = _session(tmp_path)
    _skill(session)
    with umask(mask):
        result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN)
    assert result.exit_code == 0, result.stderr
    assert stat.S_IMODE(session.lock_file.stat().st_mode) == mode


def test_the_tree_is_scanned_once_and_the_entry_holds_the_hash_the_gate_evaluated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path)
    skill = _skill(session)
    calls = _scans(monkeypatch)
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN)
    assert result.exit_code == 0, result.stderr
    assert len(calls) == 1
    checked = session.invoke("check", "skills/f01-clean", "--tier", DOMAIN, "--json")
    scanned = json.loads(checked.stdout)["scanned_hash"]
    locked = json.loads(session.lock_file.read_text(encoding="utf-8"))["entries"][CLEAN_KEY]
    assert locked["folder_hash"] == f"sha256:{scanned}" == f"sha256:{_digest(skill)}"
    assert locked["approved_at_tier"] == DOMAIN


def test_the_tier_of_the_entry_is_the_tier_of_the_option(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    _approve_row(session.home, session.cwd / "skills" / "f01-clean", "external")
    result = session.invoke("add", "skills/f01-clean", "--tier", "external")
    assert result.exit_code == 0, result.stderr
    locked = json.loads(session.lock_file.read_text(encoding="utf-8"))["entries"][CLEAN_KEY]
    assert (locked["tier"], locked["approved_at_tier"]) == ("external", "external")


def test_the_key_the_origin_the_commit_and_the_url_are_recorded(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    commit = "0123456789abcdef0123456789abcdef01234567"
    result = session.invoke(
        "add",
        "skills/f01-clean",
        "--tier",
        DOMAIN,
        "--key",
        "skill:renamed@acme",
        "--commit",
        commit,
        "--source-url",
        "https://example.test/skills",
        "--json",
    )
    assert result.exit_code == 0, result.stderr
    locked = json.loads(session.lock_file.read_text(encoding="utf-8"))["entries"]
    assert list(locked) == ["skill:renamed@acme"]
    entry = locked["skill:renamed@acme"]
    assert (entry["name"], entry["origin"]) == ("renamed", "acme")
    assert entry["source"] == {
        "commit": commit,
        "path": "skills/f01-clean",
        "type": "path",
        "url": "https://example.test/skills",
    }


def test_an_origin_that_is_not_the_origin_of_the_key_is_a_usage_error(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke(
        "add", "skills/f01-clean", "--tier", DOMAIN, "--key", "skill:x@acme", "--origin", "other"
    )
    assert_refused_before_any_write(session, result, "bad_usage")


def test_an_existing_key_is_replaced(tmp_path: Path) -> None:
    old = basic_entry(name="f01-clean", folder_hash=HEX_A, approved_at_tier=DOMAIN, tier=DOMAIN)
    session = _session(tmp_path, entries=(old,))
    skill = _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN)
    assert result.exit_code == 0, result.stderr
    assert session.lock_file.read_text(encoding="utf-8") == _expected_lock_text(skill)
    assert [row["event"] for row in session.rows()] == ["install"]
    assert [name for name, _ in session.sink.events] == [CHANGED]


def test_the_project_scope_writes_the_project_lock_and_makes_the_folder_after_the_decision(
    tmp_path: Path,
) -> None:
    session = _session(tmp_path)
    skill = _skill(session)
    assert not (session.cwd / ".yakiire").exists()
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN, "--scope", "project")
    assert result.exit_code == 0, result.stderr
    project_lock = session.cwd / ".yakiire" / "skills.lock"
    assert project_lock.read_text(encoding="utf-8") == _expected_lock_text(skill)
    assert not session.lock_file.exists()
    assert [row["event"] for row in session.rows()] == ["install"]


def test_approve_on_an_allow_changes_nothing(tmp_path: Path) -> None:
    session = _session(tmp_path)
    skill = _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN, "--approve")
    assert result.exit_code == 0, result.stderr
    assert session.lock_file.read_text(encoding="utf-8") == _expected_lock_text(skill)
    assert [row["event"] for row in session.rows()] == ["install"]
    assert session.terminal.events == []


# --- deny, ask --------------------------------------------------------------------------------


def test_a_deny_is_exit_1_with_the_decision_and_writes_nothing(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session, "f02-curlbash")
    tree = _tree(session.home)
    result = session.invoke("add", "skills/f02-curlbash", "--tier", DOMAIN, "--json")
    assert result.exit_code == 1, result.stderr
    assert json.loads(result.stdout)["decision"] == "deny"
    assert _tree(session.home) == tree
    assert not session.lock_file.exists()
    assert session.rows() == []
    assert session.sink.events == []
    assert session.terminal.events == []


def test_an_ask_without_approve_is_exit_3_and_writes_nothing(tmp_path: Path) -> None:
    session = _session(tmp_path)
    skill = _skill(session)
    tree = _tree(session.home)
    result = session.invoke("add", "skills/f01-clean", "--json", "--scope", "project")
    assert result.exit_code == 3, result.stderr
    assert _tree(session.home) == tree
    assert ASK_REASON in reason_lines(result)
    decision = json.loads(result.stdout)
    assert (decision["decision"], decision["reason"]) == ("ask", "external_source_tofu")
    assert decision["scanned_hash"] == _digest(skill)
    assert not session.lock_file.exists()
    assert session.rows() == []
    assert session.sink.events == []
    assert session.terminal.events == []
    assert not (session.cwd / ".yakiire").exists()


def test_an_ask_prints_the_text_decision_on_standard_output(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke("add", "skills/f01-clean")
    assert result.exit_code == 3
    assert result.stdout.startswith("decision: ask\nreason: external_source_tofu\n")
    assert ASK_REASON in reason_lines(result)


def test_approve_on_an_ask_is_refused_until_the_approval_path_exists(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--approve")
    assert result.exit_code == 2
    assert "reason: bad_usage" in reason_lines(result)
    assert not session.lock_file.exists()
    assert session.rows() == []
    assert session.sink.events == []
    assert session.terminal.events == []


def test_an_approval_already_in_the_ledger_turns_an_ask_into_an_allow(tmp_path: Path) -> None:
    session = _session(tmp_path)
    skill = _skill(session)
    _approve_row(session.home, skill, "external")
    result = session.invoke("add", "skills/f01-clean", "--tier", "external")
    assert result.exit_code == 0, result.stderr
    assert [row["event"] for row in session.rows()] == ["approve", "install"]
    assert detail_of(session.rows()[1]) == {"decision": "allow"}
    assert CLEAN_KEY in session.lock_file.read_text(encoding="utf-8")
    assert [name for name, _ in session.sink.events] == [CHANGED]


def test_an_approval_at_another_tier_does_not_turn_an_ask_into_an_allow(tmp_path: Path) -> None:
    session = _session(tmp_path)
    skill = _skill(session)
    _approve_row(session.home, skill, "core")
    result = session.invoke("add", "skills/f01-clean", "--tier", "external")
    assert result.exit_code == 3
    assert [row["event"] for row in session.rows()] == ["approve"]
    assert not session.lock_file.exists()


# --- the source path rule -----------------------------------------------------------------------


def _outside(session: Session, tmp_path: Path) -> str:
    target = tmp_path / "outside" / "f01-clean"
    shutil.copytree(FIXTURES / "f01-clean", target)
    return str(target)


def _dot(session: Session, tmp_path: Path) -> str:
    _skill(session)
    return "."


def _root(session: Session, tmp_path: Path) -> str:
    _skill(session)
    return str(session.cwd)


def _linked(session: Session, tmp_path: Path) -> str:
    skill = _skill(session)
    (session.cwd / "link").symlink_to(skill, target_is_directory=True)
    return "link"


def _linked_parent(session: Session, tmp_path: Path) -> str:
    _skill(session)
    (session.cwd / "linkdir").symlink_to(session.cwd / "skills", target_is_directory=True)
    return "linkdir/f01-clean"


def _dotdot(session: Session, tmp_path: Path) -> str:
    _skill(session)
    return "skills/../skills/f01-clean"


@pytest.mark.parametrize(
    "prepare", [_outside, _dot, _root, _linked, _linked_parent, _dotdot], ids=lambda f: f.__name__
)
def test_a_path_that_cannot_be_locked_is_refused_before_any_scan_or_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prepare: Callable[[Session, Path], str]
) -> None:
    session = _session(tmp_path)
    text = prepare(session, tmp_path)
    calls = _scans(monkeypatch)
    result = session.invoke("add", text, "--tier", DOMAIN)
    assert_refused_before_any_write(session, result, "source_path_unsupported")
    assert calls == []
    assert not session.lock_file.exists()


def test_an_absolute_path_inside_the_root_is_recorded_relative(tmp_path: Path) -> None:
    session = _session(tmp_path)
    skill = _skill(session)
    result = session.invoke("add", str(skill), "--tier", DOMAIN)
    assert result.exit_code == 0, result.stderr
    locked = json.loads(session.lock_file.read_text(encoding="utf-8"))["entries"][CLEAN_KEY]
    assert locked["source"] == {"path": "skills/f01-clean", "type": "path"}


def test_a_path_that_is_not_a_folder_is_a_usage_error(tmp_path: Path) -> None:
    session = _session(tmp_path)
    (session.cwd / "file.txt").write_text("x", encoding="utf-8")
    result = session.invoke("add", "file.txt", "--tier", DOMAIN)
    assert_refused_before_any_write(session, result, "bad_usage")


# --- refused texts and homes --------------------------------------------------------------------


def test_a_plugin_key_is_refused_without_a_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path)
    _skill(session)
    calls = _scans(monkeypatch)
    result = session.invoke(
        "add", "skills/f01-clean", "--tier", DOMAIN, "--key", "plugin:f01-clean@local"
    )
    assert_refused_before_any_write(session, result, "plugin_unsupported")
    assert calls == []


@pytest.mark.parametrize(
    "commit",
    ["abc", "A" * 40, "0" * 39, "0" * 41, "g" * 40, "0123456789abcdef0123456789abcdef0123456\x1b"],
)
def test_a_commit_that_is_not_40_lowercase_hex_is_bad_text(tmp_path: Path, commit: str) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN, "--commit", commit)
    assert_refused_before_any_write(session, result, "bad_text")


@pytest.mark.parametrize("option", ["--as", "--note", "--source-url", "--key", "--origin"])
def test_a_text_option_with_a_control_character_is_bad_text(tmp_path: Path, option: str) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN, option, "a\x1b[31mb")
    assert_refused_before_any_write(session, result, "bad_text")
    assert "\x1b" not in result.stderr


def test_a_tier_that_is_not_a_tier_is_a_usage_error(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--tier", "root")
    assert_refused_before_any_write(session, result, "bad_usage")


def test_hostile_folder_names_are_escaped_in_every_message(tmp_path: Path) -> None:
    session = _session(tmp_path)
    folder = session.cwd / "skills" / "evil\x1b[31mname"
    shutil.copytree(FIXTURES / "f01-clean", folder)
    result = session.invoke("add", f"skills/{folder.name}", "--tier", DOMAIN)
    assert_refused_before_any_write(session, result, "bad_text")
    assert "\x1b" not in result.stderr
    assert "\x1b" not in result.stdout


@pytest.fixture
def open_home(tmp_path: Path) -> Iterator[Session]:
    session = _session(tmp_path)
    yield session
    session.home.chmod(0o700)


def test_an_unsafe_home_is_refused_before_the_scan(
    open_home: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = open_home
    _skill(session)
    calls = _scans(monkeypatch)
    session.home.chmod(0o777)
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN)
    assert result.exit_code == 2
    assert "reason: unsafe_home" in reason_lines(result)
    assert "detail: home_mode_open" in reason_lines(result)
    assert calls == []
    assert not session.lock_file.exists()
    assert session.sink.events == []


def test_no_approval_switch_exists(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    for option in ("--yes", "--force"):
        result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN, option)
        assert result.exit_code == 2
        assert NO_SUCH_OPTION in result.stderr
    assert not session.lock_file.exists()
    assert session.rows() == []


# --- failures of the write ---------------------------------------------------------------------


def test_a_ledger_that_fails_leaves_the_lock_bytes_as_they_were(tmp_path: Path) -> None:
    other = basic_entry()
    session = _session(tmp_path, entries=(other,))
    _skill(session)
    seed_row(session.home)
    before = session.lock_file.read_bytes()
    rows_before = len(session.rows())
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN)
    assert result.exit_code == 2, result.stdout
    assert any(line.startswith("reason: ledger") for line in reason_lines(result))
    assert session.lock_file.read_bytes() == before
    assert len(session.rows()) == rows_before
    assert session.sink.events == []


def test_a_failed_lock_write_leaves_the_install_row_and_one_fail_row_and_no_event(
    tmp_path: Path,
) -> None:
    session = _session(tmp_path)
    _skill(session)
    folder = session.cwd / ".yakiire"
    project_lock = folder / "skills.lock"
    write_lock(project_lock, basic_entry())
    before = project_lock.read_bytes()
    folder.chmod(0o500)
    try:
        if os.access(folder, os.W_OK):
            pytest.skip("this user can write to a read-only folder (root)")
        result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN, "--scope", "project")
    finally:
        folder.chmod(0o700)
    assert result.exit_code == 2, result.stdout
    assert "reason: lock_write_failed" in reason_lines(result)
    assert project_lock.read_bytes() == before
    rows = session.rows()
    assert [row["event"] for row in rows] == ["install", "fail"]
    assert detail_of(rows[1]) == {
        "stage": "lock_write",
        "action": "add",
        "ref": rows[0]["id"],
        "error": "PermissionError",
    }
    assert str(tmp_path) not in rows[1]["detail_json"]
    assert session.sink.events == []


def test_the_lock_of_another_entry_stays_when_a_key_is_added(tmp_path: Path) -> None:
    session = _session(tmp_path, entries=(basic_entry(),))
    _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN)
    assert result.exit_code == 0, result.stderr
    keys = list(json.loads(session.lock_file.read_text(encoding="utf-8"))["entries"])
    assert keys == ["skill:basic@local", CLEAN_KEY]
