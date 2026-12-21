"""Wave 2 S12-C, unit U7: `lock remove KEY`, through Typer's CliRunner.

Same harness as the approval tests (`lock_write_support.Session`). Remove tightens, so it needs no
terminal: every test here runs with a terminal that is not one and a script with no answers, and
asserts that it stayed untouched. What is pinned: the `remove` row, the golden
`security.lock.changed` event after the lock and the ledger both succeeded, the other entries
byte-identical, the empty lock left valid; an unknown key, a bad text, an unsafe home, an unknown
option and a tampered ledger end in exit 2 with the lock as it was; a lock that cannot be written
after the row leaves the `remove` row, one `fail` row and no event; the guard of the change under
the flock; and the S12G-10 known limit, which is documented and not fixed: a remove does not cancel
an earlier approval, so the gate still allows the same hash at the same tier. The code under test
is imported inside the test bodies.
"""

import os
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from tests.supplychain.lock_cli_support import GOLDEN_LOCK_CHANGED
from tests.supplychain.lock_support import BASIC_KEY, HEX_A, HEX_B, basic_entry, lock_of
from tests.supplychain.lock_write_support import (
    NO_SUCH_OPTION,
    Session,
    assert_refused_before_any_write,
    detail_of,
    reason_lines,
    seed_row,
    skill_entry,
    write_lock,
)

if TYPE_CHECKING:
    from yakiire.supplychain.lockfile import LockEntry

OTHER_KEY = "skill:other@local"


def other_entry() -> "LockEntry":
    return basic_entry(name="other", folder_hash=HEX_A)


def no_terminal_session(tmp_path: Path, *entries: "LockEntry") -> Session:
    return Session(tmp_path, entries=entries, stdin_tty=False, stdout_tty=False, answers=())


# --- the happy path ----------------------------------------------------------------------------


def test_a_remove_writes_the_row_and_the_golden_event_and_keeps_the_others_byte_identical(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.lockfile import dump_lock

    session = no_terminal_session(tmp_path, basic_entry(), other_entry())
    result = session.invoke("remove", BASIC_KEY, "--as", "alice")
    assert result.exit_code == 0, result.stderr
    assert result.stderr == ""
    assert result.stdout.startswith(f"removed: {BASIC_KEY}\ntier: external\nhash: ")
    assert session.lock_file.read_bytes() == dump_lock(lock_of(other_entry())).encode("utf-8")
    (row,) = session.rows()
    assert (row["event"], row["subject_key"], row["actor"]) == ("remove", BASIC_KEY, "alice")
    assert (row["folder_hash"], row["tier"]) == (basic_entry().folder_hash, "external")
    assert detail_of(row) == {}
    assert session.sink.events == [
        ("security.lock.changed", {**GOLDEN_LOCK_CHANGED, "action": "remove"})
    ]
    assert list(session.sink.events[0][1]) == ["key", "action", "folder_hash", "tier"]
    assert session.terminal.events == []


def test_removing_the_last_entry_leaves_a_valid_empty_lock(tmp_path: Path) -> None:
    from yakiire.supplychain.lockfile import load_lock

    session = no_terminal_session(tmp_path, basic_entry())
    result = session.invoke("remove", BASIC_KEY, "--json")
    assert result.exit_code == 0, result.stderr
    assert result.stdout == (
        '{"ok":true,"action":"remove","key":"skill:basic@local","folder_hash":"'
        + basic_entry().folder_hash
        + '","tier":"external"}\n'
    )
    assert dict(load_lock(session.lock_file).entries) == {}


def test_the_project_scope_removes_from_the_project_lock_only(tmp_path: Path) -> None:
    from yakiire.supplychain.lockfile import load_lock

    session = no_terminal_session(tmp_path, basic_entry())
    project = session.cwd / ".yakiire" / "skills.lock"
    write_lock(project, basic_entry(), other_entry())
    result = session.invoke("remove", OTHER_KEY, "--scope", "project")
    assert result.exit_code == 0, result.stderr
    assert sorted(load_lock(project).entries) == [BASIC_KEY]
    assert sorted(load_lock(session.lock_file).entries) == [BASIC_KEY]


# --- refusals ----------------------------------------------------------------------------------


def test_an_unknown_key_is_refused_and_the_lock_is_not_touched(tmp_path: Path) -> None:
    session = no_terminal_session(tmp_path, other_entry())
    before = (session.lock_file.read_bytes(), session.lock_file.stat().st_mtime_ns)
    result = session.invoke("remove", BASIC_KEY)
    assert_refused_before_any_write(session, result, "unknown_key")
    assert (session.lock_file.read_bytes(), session.lock_file.stat().st_mtime_ns) == before


def test_a_project_without_a_lock_has_nothing_to_remove_and_gets_no_folder(
    tmp_path: Path,
) -> None:
    session = no_terminal_session(tmp_path)
    result = session.invoke("remove", BASIC_KEY, "--scope", "project")
    assert result.exit_code == 2
    assert "reason: unknown_key" in reason_lines(result)
    assert not (session.cwd / ".yakiire").exists()
    assert session.rows() == []
    assert session.sink.events == []


@pytest.mark.parametrize("key", ["basic@local", "skill:basic@local\n", "skill:../x@local", "x:y@z"])
def test_a_key_that_is_not_a_lock_key_is_bad_text(tmp_path: Path, key: str) -> None:
    session = no_terminal_session(tmp_path, basic_entry())
    assert_refused_before_any_write(session, session.invoke("remove", key), "bad_text")


@pytest.mark.parametrize("text", ["a\x1bb", "a\nb", "a\u202eb", "x" * 201], ids=repr)
def test_a_bad_actor_text_is_rejected_at_parse_time(tmp_path: Path, text: str) -> None:
    session = no_terminal_session(tmp_path, basic_entry())
    result = session.invoke("remove", BASIC_KEY, "--as", text)
    assert_refused_before_any_write(session, result, "bad_text")


@pytest.mark.parametrize("option", ["--yes", "--force", "--no-input", "--hash", "--note"])
def test_there_is_no_such_option_and_nothing_is_written(tmp_path: Path, option: str) -> None:
    session = no_terminal_session(tmp_path, basic_entry())
    args = ["remove", BASIC_KEY, option] + (
        [] if option in {"--yes", "--force", "--no-input"} else ["x"]
    )
    result = session.invoke(*args)
    assert result.exit_code == 2
    assert NO_SUCH_OPTION in result.stderr
    assert session.names() == session.initial_names
    assert session.sink.events == []


def test_an_unsafe_home_is_refused_before_anything_is_read(tmp_path: Path) -> None:
    session = no_terminal_session(tmp_path, basic_entry())
    session.home.chmod(0o777)
    result = session.invoke("remove", BASIC_KEY)
    assert result.exit_code == 2
    assert "reason: unsafe_home" in reason_lines(result)
    assert "detail: home_mode_open" in reason_lines(result)
    assert session.names() == session.initial_names
    assert session.sink.events == []


def test_a_tampered_ledger_stops_the_remove_and_the_lock_keeps_the_entry(tmp_path: Path) -> None:
    session = no_terminal_session(tmp_path, basic_entry())
    seed_row(session.home)
    before = session.lock_file.read_bytes()
    result = session.invoke("remove", BASIC_KEY)
    assert result.exit_code == 2
    assert "reason: ledger_tampered" in reason_lines(result)
    assert session.lock_file.read_bytes() == before
    assert session.sink.events == []
    assert [row["event"] for row in session.rows()] == ["scan"]


# --- the lock cannot be written ----------------------------------------------------------------


def test_a_lock_that_cannot_be_written_leaves_the_row_one_fail_row_and_no_event(
    tmp_path: Path,
) -> None:
    session = no_terminal_session(tmp_path)
    path = session.cwd / ".yakiire" / "skills.lock"
    write_lock(path, basic_entry(), other_entry())
    before = path.read_bytes()
    path.parent.chmod(0o500)
    try:
        if os.access(path.parent, os.W_OK):
            pytest.skip("this user can write to a read-only folder (root)")
        result = session.invoke("remove", BASIC_KEY, "--scope", "project")
    finally:
        path.parent.chmod(0o700)
    assert result.exit_code == 2
    assert "reason: lock_write_failed" in reason_lines(result)
    first, second = session.rows()
    assert (first["event"], second["event"]) == ("remove", "fail")
    assert detail_of(second) == {
        "stage": "lock_write",
        "action": "remove",
        "ref": first["id"],
        "error": "PermissionError",
    }
    assert (second["subject_key"], second["folder_hash"], second["tier"]) == (
        BASIC_KEY,
        basic_entry().folder_hash,
        "external",
    )
    assert session.sink.events == []
    assert path.read_bytes() == before


# --- the change under the flock ----------------------------------------------------------------


def test_the_change_refuses_an_entry_that_vanished_or_changed_since_it_was_read() -> None:
    from yakiire.supplychain.lock_errors import HashMismatch, UnknownKey
    from yakiire.supplychain.lock_write_cmd import removal

    change = removal(BASIC_KEY, basic_entry())
    with pytest.raises(UnknownKey):
        change(lock_of(other_entry()))
    with pytest.raises(HashMismatch):
        change(lock_of(basic_entry(folder_hash=HEX_B)))
    with pytest.raises(HashMismatch):
        change(lock_of(basic_entry(approved_at_tier="domain")))
    assert sorted(change(lock_of(basic_entry(), other_entry())).entries) == [OTHER_KEY]


# --- the known limit ---------------------------------------------------------------------------


def test_known_limit_remove_does_not_cancel_the_approval(tmp_path: Path) -> None:
    """S12G-10, DOCUMENTED and NOT fixed: this pins today's behaviour on purpose.

    `gate.py` is an existing file with no owner row, and it reads an approval by folder hash and
    tier only, so a `remove` (or a `revoke`) does not cancel an `approve` row written earlier: the
    same folder at the same tier is allowed again after the remove. When the gate learns to honour
    `remove` rows, this is the test to change, together with the help text that states the limit.
    """
    import json

    skill, entry = skill_entry(tmp_path, "external")
    session = Session(tmp_path, entries=(entry,))
    assert session.approve(key=entry.key, hash_hex=entry.folder_hash).exit_code == 0
    assert session.invoke("remove", entry.key).exit_code == 0
    assert [row["event"] for row in session.rows()] == ["approve", "remove"]
    check = session.invoke("check", str(skill), "--json")
    assert check.exit_code == 0, check.stderr
    document = json.loads(check.stdout)
    assert (document["decision"], document["reason"]) == ("allow", "approved_exact_hash")
