"""Wave 2 S12-C, unit U7: `lock approve KEY --hash HEX`, through Typer's CliRunner.

The app under test is the unregistered one of `build_lock_app(deps)`, given a real home, a real
store and ledger, a scripted terminal, a recording sink, a fixed clock and a folder of the test as
the current folder. What is pinned: the happy path (exactly one `approve` row with the recorded
channel, the golden `security.lock.changed` event after it, the lock file untouched in bytes,
modification time and neighbours); every refusal before the write (no terminal on either side,
a wrong, empty, missing, non-ASCII, over-long or stale answer, an unknown key, a hash that is not
the hash of the entry, a text with control characters, an unsafe home, an unknown option such as
`--yes`) leaves no row, no event and no store; a project or home `config.yaml` and environment
names that sound like a switch do not turn the approval off; the tier comes from the entry and not
from an option; a tampered ledger and a failed mirror write end in the documented errors without an
event; the screen holds no control byte and only 12 hex of the hash; and the approval is what the
gate then reads (`lock check` allows the same hash at the same tier and still asks at another).
The code under test is imported inside the test bodies.
"""

import dataclasses
import json
import os
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.lock_cli_support import GOLDEN_LOCK_CHANGED, Answer, challenge_from_writes
from tests.supplychain.lock_support import BASIC_KEY, HEX_A, basic_entry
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

CONFIG_SWITCH: Final = "scanner:\n  approve_without_tty: true\n"


# --- the happy path ----------------------------------------------------------------------------


def test_an_approval_writes_one_row_then_the_golden_event_and_leaves_the_lock_alone(
    tmp_path: Path,
) -> None:
    session = Session(tmp_path, entries=(basic_entry(),))
    before = (session.lock_file.read_bytes(), session.lock_file.stat().st_mtime_ns)
    result = session.approve("--as", "alice", "--note", "reviewed by hand")
    assert result.exit_code == 0, result.stderr
    assert result.stderr == ""
    assert result.stdout.startswith(f"approved: {BASIC_KEY}\ntier: external\nhash: ")
    (row,) = session.rows()
    assert (row["event"], row["subject_key"], row["actor"]) == ("approve", BASIC_KEY, "alice")
    assert (row["folder_hash"], row["tier"]) == (basic_entry().folder_hash, "external")
    assert detail_of(row) == {
        "note": "reviewed by hand",
        "channel": "tty_challenge",
        "ruleset_version": "1.0.0",
    }
    assert session.sink.events == [
        ("security.lock.changed", {**GOLDEN_LOCK_CHANGED, "action": "approve"})
    ]
    assert list(session.sink.events[0][1]) == ["key", "action", "folder_hash", "tier"]
    assert (session.lock_file.read_bytes(), session.lock_file.stat().st_mtime_ns) == before


def test_the_report_hash_is_recorded_when_the_entry_carries_one(tmp_path: Path) -> None:
    scan = dataclasses.replace(basic_entry().scan, report_sha256=HEX_A)
    session = Session(tmp_path, entries=(basic_entry(scan=scan),))
    assert session.approve().exit_code == 0
    (row,) = session.rows()
    assert detail_of(row) == {
        "note": "",
        "channel": "tty_challenge",
        "ruleset_version": "1.0.0",
        "report_sha256": HEX_A,
    }


def test_the_hash_may_carry_the_sha256_scheme_and_json_prints_one_line(tmp_path: Path) -> None:
    session = Session(tmp_path, entries=(basic_entry(),))
    result = session.approve("--json", hash_hex="sha256:" + basic_entry().folder_hash)
    assert result.exit_code == 0, result.stderr
    assert result.stdout == (
        '{"ok":true,"action":"approve","key":"skill:basic@local","folder_hash":"'
        + basic_entry().folder_hash
        + '","tier":"external"}\n'
    )
    assert len(session.rows()) == 1


@pytest.mark.parametrize(
    ("environ", "expected"),
    [({}, "local"), ({"YAKIIRE_ACTOR": "bob"}, "bob")],
    ids=["default", "environment"],
)
def test_the_actor_is_the_option_the_environment_or_local_never_the_os_user(
    tmp_path: Path, environ: dict[str, str], expected: str
) -> None:
    session = Session(tmp_path, entries=(basic_entry(),), environ=environ)
    assert session.approve().exit_code == 0
    assert [row["actor"] for row in session.rows()] == [expected]


def test_the_tier_of_the_row_and_the_event_is_the_tier_of_the_entry(tmp_path: Path) -> None:
    entry = basic_entry(approved_at_tier="domain")
    session = Session(tmp_path, entries=(entry,))
    result = session.approve("--tier", "external")
    assert result.exit_code == 2
    assert NO_SUCH_OPTION in result.stderr
    assert session.rows() == []
    assert session.approve().exit_code == 0
    (row,) = session.rows()
    assert row["tier"] == "domain"
    assert session.sink.events[0][1]["tier"] == "domain"


def test_the_project_scope_reads_the_project_lock(tmp_path: Path) -> None:
    session = Session(tmp_path)
    write_lock(session.cwd / ".yakiire" / "skills.lock", basic_entry())
    refused = session.approve()
    assert refused.exit_code == 2
    assert "reason: unknown_key" in reason_lines(refused)
    assert session.rows() == []
    result = session.approve("--scope", "project")
    assert result.exit_code == 0, result.stderr
    assert len(session.rows()) == 1


# --- the screen --------------------------------------------------------------------------------


def test_the_screen_says_which_lock_it_read_and_that_it_is_not_a_new_scan(tmp_path: Path) -> None:
    """In project scope the lock file belongs to the repository, so the screen names the scope and
    says that its facts are the entry as recorded: a cloned repository cannot pass them off as the
    result of a scan (M1 of the independent read of the approval path)."""
    session = Session(tmp_path)
    write_lock(session.cwd / ".yakiire" / "skills.lock", basic_entry())

    result = session.approve("--scope", "project")

    assert result.exit_code == 0, result.stderr
    lines = "".join(session.terminal.writes).splitlines()
    assert "scope: project" in lines
    assert "scope: user" not in lines
    assert lines.index("scope: project") < lines.index(
        "source: the entry in skills.lock as recorded, not a new scan"
    )
    assert lines.index(
        "source: the entry in skills.lock as recorded, not a new scan"
    ) < lines.index("risk class: R2")


def test_the_screen_has_no_control_byte_and_only_twelve_hex_of_the_hash(tmp_path: Path) -> None:
    session = Session(tmp_path, entries=(basic_entry(),))
    assert session.approve().exit_code == 0
    shown = "".join(session.terminal.writes)
    digest = basic_entry().folder_hash
    assert [char for char in shown if ord(char) < 32 and char != "\n"] == []
    assert f"hash: {digest[:12]}\n" in shown
    assert digest not in shown
    assert digest[:13] not in shown
    for line in (
        "tier: external",
        "origin: local",
        f"key: {BASIC_KEY}",
        "scope: user",
        "source: the entry in skills.lock as recorded, not a new scan",
        "risk class: R2",
        "scan recommendation: SAFE",
        "findings: not stored in the lock",
        "files: 3",
        "external urls: 0",
    ):
        assert line in shown.splitlines()
    assert re.search(
        rf"Type {digest[:8]}-[0-9a-f]{{6}} to approve, anything else cancels: $", shown
    )
    assert session.terminal.read_limits == [1024]


def test_the_screen_shows_hostile_text_as_escapes() -> None:
    from yakiire.supplychain.lock_write_cmd import approval_subject
    from yakiire.supplychain.render import approval_screen

    entry = basic_entry(origin="lo\x1b[31mcal\u202e", name="ba\x07sic")
    shown = "\n".join(approval_screen(approval_subject(entry), "12345678-abcdef"))
    assert not {"\x1b", "\x07", "\u202e"} & set(shown)
    assert "origin: lo" in shown


# --- refusals before any write -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("stdin_tty", "stdout_tty"),
    [(False, True), (True, False), (False, False)],
    ids=["stdin", "stdout", "both"],
)
def test_without_a_terminal_on_both_sides_nothing_is_shown_read_or_stored(
    tmp_path: Path, stdin_tty: bool, stdout_tty: bool
) -> None:
    session = Session(
        tmp_path, entries=(basic_entry(),), stdin_tty=stdin_tty, stdout_tty=stdout_tty
    )
    result = session.approve()
    assert_refused_before_any_write(session, result, "approval_requires_terminal")
    assert session.terminal.events == []


def _flipped(writes: Sequence[str]) -> str:
    challenge = challenge_from_writes(writes)
    return challenge[:-1] + ("0" if challenge[-1] != "0" else "1")


WRONG_ANSWERS: Final[list[tuple[str, Answer]]] = [
    ("wrong", "deadbeef-000000"),
    ("empty", ""),
    ("eof", None),
    ("non-ascii", "ünïcödé-ñandú"),
    ("too-long", "a" * 2000),
    ("nul", "\x00"),
    ("stale-nonce", _flipped),
    ("prefix-only", lambda writes: challenge_from_writes(writes).split("-")[0]),
    ("yes", "yes"),
]


@pytest.mark.parametrize(
    "answer", [item[1] for item in WRONG_ANSWERS], ids=[i[0] for i in WRONG_ANSWERS]
)
def test_a_wrong_answer_is_a_failed_challenge_and_writes_nothing(
    tmp_path: Path, answer: Answer
) -> None:
    session = Session(tmp_path, entries=(basic_entry(),), answers=[answer])
    result = session.approve()
    assert_refused_before_any_write(session, result, "approval_challenge_failed")
    assert "".join(session.terminal.writes).count("Type ") == 1
    assert len(session.terminal.read_limits) == 1


@pytest.mark.parametrize(
    ("key", "digest", "reason"),
    [
        ("skill:nope@local", None, "unknown_key"),
        (BASIC_KEY, "0" * 64, "hash_mismatch"),
        (BASIC_KEY, "sha256:" + "0" * 64, "hash_mismatch"),
        (BASIC_KEY, "A" * 64, "bad_usage"),
        (BASIC_KEY, "abc123", "bad_usage"),
        ("basic@local", None, "bad_text"),
        ("skill:basic@local\n", None, "bad_text"),
        ("skill:../x@local", None, "bad_text"),
    ],
    ids=[
        "unknown",
        "mismatch",
        "mismatch-scheme",
        "uppercase",
        "short",
        "shape",
        "newline",
        "dots",
    ],
)
def test_a_key_or_hash_that_does_not_fit_the_entry_is_refused_before_the_terminal(
    tmp_path: Path, key: str, digest: str | None, reason: str
) -> None:
    session = Session(tmp_path, entries=(basic_entry(),))
    result = session.approve(key=key, hash_hex=digest)
    assert_refused_before_any_write(session, result, reason)
    assert session.terminal.events == []


def test_the_hash_is_required(tmp_path: Path) -> None:
    session = Session(tmp_path, entries=(basic_entry(),))
    result = session.invoke("approve", BASIC_KEY)
    assert_refused_before_any_write(session, result, "bad_usage")
    assert session.terminal.events == []


def test_a_failure_with_json_prints_the_error_object_and_the_text_lines(tmp_path: Path) -> None:
    session = Session(tmp_path, entries=(basic_entry(),))
    result = session.approve("--json", hash_hex="0" * 64)
    assert result.exit_code == 2
    assert json.loads(result.stdout) == {
        "ok": False,
        "reason": "hash_mismatch",
        "error": "--hash: the hash does not match the entry",
    }
    assert "reason: hash_mismatch" in reason_lines(result)


@pytest.mark.parametrize("option", ["--as", "--note"])
@pytest.mark.parametrize(
    "text", ["a\x1bb", "a\nb", "a\x00b", "a\u202eb", "a\u2028b", "x" * 201], ids=repr
)
def test_a_control_character_or_a_long_text_is_rejected_at_parse_time(
    tmp_path: Path, option: str, text: str
) -> None:
    session = Session(tmp_path, entries=(basic_entry(),))
    result = session.approve(option, text)
    assert_refused_before_any_write(session, result, "bad_text")
    assert session.terminal.events == []


def test_a_hostile_actor_in_the_environment_is_refused(tmp_path: Path) -> None:
    session = Session(tmp_path, entries=(basic_entry(),), environ={"YAKIIRE_ACTOR": "a\x1b[2Jb"})
    result = session.approve()
    assert_refused_before_any_write(session, result, "bad_text")
    assert session.terminal.events == []


@pytest.mark.parametrize("option", ["--yes", "--force", "--no-input", "--approve", "--output"])
def test_there_is_no_option_that_skips_the_approval(tmp_path: Path, option: str) -> None:
    session = Session(tmp_path, entries=(basic_entry(),))
    result = session.approve(option)
    assert result.exit_code == 2
    assert NO_SUCH_OPTION in result.stderr
    assert session.rows() == []
    assert session.sink.events == []
    assert session.terminal.events == []
    assert session.names() == session.initial_names


def test_an_unsafe_home_is_refused_before_the_terminal_is_asked(tmp_path: Path) -> None:
    session = Session(tmp_path, entries=(basic_entry(),))
    session.home.chmod(0o777)
    result = session.approve()
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "reason: unsafe_home" in reason_lines(result)
    assert "detail: home_mode_open" in reason_lines(result)
    assert session.terminal.events == []
    assert session.sink.events == []
    assert session.names() == session.initial_names


# --- nothing a project or a name can switch off ------------------------------------------------


@pytest.mark.parametrize("where", ["home", "cwd", "cwd-folder"])
def test_a_config_file_with_the_switch_does_not_turn_the_approval_off(
    tmp_path: Path, where: str
) -> None:
    session = Session(tmp_path, entries=(basic_entry(),), stdin_tty=False)
    folder = {"home": session.home, "cwd": session.cwd, "cwd-folder": session.cwd / ".yakiire"}[
        where
    ]
    folder.mkdir(exist_ok=True)
    (folder / "config.yaml").write_text(CONFIG_SWITCH, encoding="utf-8")
    result = session.approve()
    assert result.exit_code == 2
    assert "reason: approval_requires_terminal" in reason_lines(result)
    assert session.rows() == []
    assert session.sink.events == []
    assert session.terminal.events == []


def test_a_config_file_does_not_make_a_wrong_answer_right(tmp_path: Path) -> None:
    session = Session(tmp_path, entries=(basic_entry(),), answers=["no"])
    (session.home / "config.yaml").write_text(CONFIG_SWITCH, encoding="utf-8")
    (session.cwd / "config.yaml").write_text(CONFIG_SWITCH, encoding="utf-8")
    result = session.approve()
    assert result.exit_code == 2
    assert "reason: approval_challenge_failed" in reason_lines(result)
    assert session.rows() == []


@pytest.mark.parametrize(
    "name",
    [
        "YAKIIRE_YES",
        "YAKIIRE_ASSUME_YES",
        "YAKIIRE_APPROVE",
        "CI",
        "YES",
        "FORCE",
        "NONINTERACTIVE",
    ],
)
def test_an_environment_name_does_not_skip_the_terminal_rule(tmp_path: Path, name: str) -> None:
    session = Session(tmp_path, entries=(basic_entry(),), stdout_tty=False, environ={name: "1"})
    result = session.approve()
    assert_refused_before_any_write(session, result, "approval_requires_terminal")


# --- the ledger fails --------------------------------------------------------------------------


def test_a_tampered_ledger_is_ledger_tampered_and_nothing_is_published(tmp_path: Path) -> None:
    session = Session(tmp_path, entries=(basic_entry(),))
    seed_row(session.home)
    result = session.approve()
    assert result.exit_code == 2
    assert "reason: ledger_tampered" in reason_lines(result)
    assert session.sink.events == []
    assert [row["event"] for row in session.rows()] == ["scan"]


def test_a_ledger_mirror_that_cannot_be_written_is_ledger_write_failed_and_publishes_nothing(
    tmp_path: Path,
) -> None:
    """The read-only `security` folder stops the append before its commit: no row, no event.

    The variant where the row is committed and only its mirror line fails cannot be made to happen
    through the command line without replacing the ledger; it is pinned on the transaction itself
    (`test_lock_cli_txn.py`, a ledger that raises after it stored the row).
    """
    session = Session(tmp_path, entries=(basic_entry(),))
    folder = session.home / "security"
    folder.mkdir(mode=0o700)
    folder.chmod(0o500)
    try:
        if os.access(folder, os.W_OK):
            pytest.skip("this user can write to a read-only folder (root)")
        result = session.approve()
    finally:
        folder.chmod(0o700)
    assert result.exit_code == 2
    assert "reason: ledger_write_failed" in reason_lines(result)
    assert session.sink.events == []
    assert session.rows() == []


# --- what the gate reads -----------------------------------------------------------------------


def test_the_approval_is_what_the_gate_allows_at_the_same_tier_and_asks_at_another(
    tmp_path: Path,
) -> None:
    skill, entry = skill_entry(tmp_path, "domain")
    session = Session(tmp_path, entries=(entry,))
    asked = session.invoke("check", str(skill), "--tier", "domain", "--json")
    assert asked.exit_code == 3
    approved = session.approve(key=entry.key, hash_hex=entry.folder_hash)
    assert approved.exit_code == 0, approved.stderr
    same = session.invoke("check", str(skill), "--tier", "domain", "--json")
    assert same.exit_code == 0, same.stderr
    document = json.loads(same.stdout)
    assert (document["decision"], document["reason"]) == ("allow", "approved_exact_hash")
    other = session.invoke("check", str(skill), "--tier", "external", "--json")
    assert other.exit_code == 3
