"""Wave 2 S12-C, unit U5: the read side of the lock command, through Typer's CliRunner.

The app under test is the unregistered one of `build_lock_app(deps)`; the parts it is given are the
real ones (a real home, a real store, a real ledger and ledger copy) with a scripted terminal and a
recording sink, and a folder of the test as the current folder. What is pinned: the golden text and
the golden compact JSON line of `lock status` for the one-entry lock and for the empty one; a
revoked entry shown as revoked; a read that creates and changes nothing, in a missing home and in a
home without a store; an unsafe home refused with `unsafe_home` and its cause; a corrupt lock; the
ledger commands on a clean, an edited, a thinned, a wrong-anchor and an unreadable store; control
characters printed as escapes; the policy commands (valid, invalid without the value, unreadable,
merged with a project policy); an unknown option as exit 2; and an error that is not ours printed
without a traceback or a message. The code under test is imported inside the test bodies.
"""

import dataclasses
import hashlib
import json
import stat
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Final

import pytest
from typer.testing import CliRunner, Result

from tests.supplychain.ledger_support import edit_column, fill
from tests.supplychain.lock_cli_support import BASIC_HEX, FakeTerminal, RecordingSink, make_home
from tests.supplychain.lock_support import BASIC_KEY, SENTINEL, basic_entry, lock_of
from tests.supplychain.policy_support import spec_document

if TYPE_CHECKING:
    from yakiire.supplychain.baseline_event import LedgerHandle
    from yakiire.supplychain.ledger import LedgerEvent
    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.lockfile import LockEntry
    from yakiire.supplychain.views import RevocationKind

GENESIS: Final = "0" * 64
OTHER_HEX: Final = "b" * 64
OTHER_KEY: Final = "skill:other@local"
GOLDEN_STATUS_TEXT: Final = (
    "scope: user\n"
    "entries: 1\n"
    "skill:basic@local  locked\n"
    "  approved_at_tier: external\n"
    f"  folder_hash: sha256:{BASIC_HEX}\n"
    "  risk_class: R2\n"
    "  recommendation: SAFE\n"
    "  provenance_level: 0\n"
)
GOLDEN_STATUS_JSON: Final = (
    '{"ok":true,"scope":"user","entries":[{"key":"skill:basic@local","state":"locked",'
    f'"approved_at_tier":"external","folder_hash":"sha256:{BASIC_HEX}","risk_class":"R2",'
    '"recommendation":"SAFE","provenance_level":0}]}\n'
)
READ_COMMANDS: Final = (
    ("status",),
    ("ledger", "show"),
    ("ledger", "verify"),
    ("policy", "show"),
)


# --- builders -----------------------------------------------------------------------------------


def _deps(tmp_path: Path) -> "LockDeps":
    from yakiire.supplychain.lock_context import default_deps

    cwd = tmp_path / "cwd"
    cwd.mkdir(exist_ok=True)
    return dataclasses.replace(
        default_deps(), environ={}, terminal=FakeTerminal(), sink=RecordingSink(), cwd=cwd
    )


def _invoke(tmp_path: Path, args: Sequence[str], *, home: Path | None = None) -> Result:
    from yakiire.supplychain.cli_lock import build_lock_app

    tail = [] if home is None else ["--home", str(home)]
    return CliRunner().invoke(build_lock_app(_deps(tmp_path)), [*args, *tail])


def _write_lock(path: Path, *entries: "LockEntry") -> None:
    from yakiire.supplychain.lockfile import dump_lock

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dump_lock(lock_of(*entries)), encoding="utf-8")


@contextmanager
def _writable(home: Path) -> Iterator["LedgerHandle"]:
    from yakiire.core.clock import SystemClock
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.baseline_event import ledger_for

    clock = SystemClock()
    handle = ledger_for(home, clock, UlidGenerator(clock), write=True)
    assert handle is not None
    try:
        yield handle
    finally:
        handle.close()


def _populate(home: Path, count: int = 3) -> "list[LedgerEvent]":
    with _writable(home) as handle:
        return fill(handle.ledger, count)


def _revoke(home: Path, kind: "RevocationKind", value: str, asset_kind: str | None) -> None:
    from yakiire.core.clock import SystemClock
    from yakiire.supplychain.revocation import add_local_revocation

    with _writable(home) as handle:
        add_local_revocation(
            handle.conn,
            kind=kind,
            value=value,
            asset_kind=asset_kind,
            reason="test revocation",
            reference=None,
            now_ms=SystemClock().now_ms(),
        )


def _tree(folder: Path) -> list[tuple[str, int, str]]:
    rows: list[tuple[str, int, str]] = []
    for each in sorted(folder.rglob("*")):
        digest = hashlib.sha256(each.read_bytes()).hexdigest() if each.is_file() else "-"
        rows.append((str(each.relative_to(folder)), stat.S_IMODE(each.lstat().st_mode), digest))
    return rows


def _event_line(event: "LedgerEvent") -> str:
    assert event.folder_hash is not None and event.tier is not None
    parts = [
        event.id,
        event.ts,
        event.event,
        event.subject_key,
        event.actor,
        event.tier,
        event.folder_hash[:12],
    ]
    return "  ".join(parts)


def _mirror(home: Path) -> Path:
    return home / "security" / "ledger.jsonl"


# --- lock status --------------------------------------------------------------------------------


def test_status_prints_the_golden_text_for_the_one_entry_lock(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    _write_lock(home / "skills.lock", basic_entry())
    result = _invoke(tmp_path, ["status"], home=home)
    assert result.exit_code == 0
    assert result.stdout == GOLDEN_STATUS_TEXT
    assert result.stderr == ""


def test_status_prints_the_golden_compact_json_line(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    _write_lock(home / "skills.lock", basic_entry())
    result = _invoke(tmp_path, ["status", "--json"], home=home)
    assert result.exit_code == 0
    assert result.stdout == GOLDEN_STATUS_JSON
    assert result.stderr == ""


def test_status_of_an_empty_lock_says_nothing_is_locked(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    text = _invoke(tmp_path, ["status"], home=home)
    document = _invoke(tmp_path, ["status", "--json"], home=home)
    assert text.exit_code == 0
    assert text.stdout == "scope: user\nentries: 0\nnothing is locked\n"
    assert document.stdout == '{"ok":true,"scope":"user","entries":[]}\n'
    assert not (home / "skills.lock").exists()


def test_status_lists_the_entries_sorted_by_key(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    _write_lock(
        home / "skills.lock", basic_entry(name="zed"), basic_entry(), basic_entry(name="alpha")
    )
    result = _invoke(tmp_path, ["status", "--json"], home=home)
    keys = [row["key"] for row in json.loads(result.stdout)["entries"]]
    assert keys == ["skill:alpha@local", BASIC_KEY, "skill:zed@local"]


def test_status_marks_a_revoked_skill_hash_and_only_that_entry(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    _write_lock(
        home / "skills.lock", basic_entry(), basic_entry(name="other", folder_hash=OTHER_HEX)
    )
    _revoke(home, "skill_sha256", BASIC_HEX, None)
    result = _invoke(tmp_path, ["status", "--json"], home=home)
    states = {row["key"]: row["state"] for row in json.loads(result.stdout)["entries"]}
    assert states == {BASIC_KEY: "revoked", OTHER_KEY: "locked"}
    assert f"{BASIC_KEY}  revoked" in _invoke(tmp_path, ["status"], home=home).stdout


def test_status_marks_an_entry_revoked_by_name(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    _write_lock(
        home / "skills.lock", basic_entry(), basic_entry(name="other", folder_hash=OTHER_HEX)
    )
    _revoke(home, "name", "other", "skill")
    result = _invoke(tmp_path, ["status", "--json"], home=home)
    states = {row["key"]: row["state"] for row in json.loads(result.stdout)["entries"]}
    assert states == {BASIC_KEY: "locked", OTHER_KEY: "revoked"}


def test_status_of_a_missing_home_is_empty_and_creates_nothing(tmp_path: Path) -> None:
    home = tmp_path / "no-home-yet"
    result = _invoke(tmp_path, ["status"], home=home)
    assert result.exit_code == 0
    assert result.stdout == "scope: user\nentries: 0\nnothing is locked\n"
    assert not home.exists()


def test_status_reads_the_project_lock_and_makes_no_project_folder(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    folder = tmp_path / "cwd" / ".yakiire"
    empty = _invoke(tmp_path, ["status", "--scope", "project", "--json"], home=home)
    assert empty.stdout == '{"ok":true,"scope":"project","entries":[]}\n'
    assert not folder.exists()
    _write_lock(folder / "skills.lock", basic_entry())
    shown = _invoke(tmp_path, ["status", "--scope", "project", "--json"], home=home)
    assert json.loads(shown.stdout)["scope"] == "project"
    assert [row["key"] for row in json.loads(shown.stdout)["entries"]] == [BASIC_KEY]


def test_status_refuses_a_scope_that_is_not_user_or_project(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    result = _invoke(tmp_path, ["status", "--scope", "team"], home=home)
    assert result.exit_code == 2
    assert "reason: bad_usage" in result.stderr.splitlines()


def test_a_corrupt_lock_is_exit_2_with_reason_lock_corrupt(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    (home / "skills.lock").write_text("this is not a lock\n", encoding="utf-8")
    result = _invoke(tmp_path, ["status"], home=home)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "reason: lock_corrupt" in result.stderr.splitlines()


# --- reads change nothing -----------------------------------------------------------------------


@pytest.mark.parametrize("args", READ_COMMANDS, ids=" ".join)
def test_a_read_changes_nothing_in_a_populated_home(tmp_path: Path, args: tuple[str, ...]) -> None:
    home = make_home(tmp_path)
    _write_lock(home / "skills.lock", basic_entry())
    _populate(home)
    _revoke(home, "skill_sha256", BASIC_HEX, None)
    before = _tree(home)
    result = _invoke(tmp_path, args, home=home)
    assert result.exit_code == 0, result.stderr
    assert _tree(home) == before


@pytest.mark.parametrize("args", READ_COMMANDS[:3], ids=" ".join)
def test_a_read_makes_no_store_in_a_home_that_has_none(
    tmp_path: Path, args: tuple[str, ...]
) -> None:
    home = make_home(tmp_path)
    result = _invoke(tmp_path, args, home=home)
    assert result.exit_code == 0, result.stderr
    assert list(home.iterdir()) == []


@pytest.mark.parametrize("args", READ_COMMANDS, ids=" ".join)
def test_a_read_of_a_missing_home_creates_nothing(tmp_path: Path, args: tuple[str, ...]) -> None:
    home = tmp_path / "no-home-yet"
    result = _invoke(tmp_path, args, home=home)
    assert result.exit_code == 0, result.stderr
    assert not home.exists()


# --- an unsafe home -----------------------------------------------------------------------------


@pytest.mark.parametrize("args", READ_COMMANDS, ids=" ".join)
def test_an_unsafe_home_is_exit_2_with_reason_unsafe_home_and_its_cause(
    tmp_path: Path, args: tuple[str, ...]
) -> None:
    home = make_home(tmp_path)
    home.chmod(0o755)
    result = _invoke(tmp_path, args, home=home)
    assert result.exit_code == 2
    assert result.stdout == ""
    lines = result.stderr.splitlines()
    assert "reason: unsafe_home" in lines
    assert "detail: home_mode_open" in lines


def test_an_unsafe_home_with_json_prints_the_error_object_and_the_text_lines(
    tmp_path: Path,
) -> None:
    home = make_home(tmp_path)
    home.chmod(0o777)
    result = _invoke(tmp_path, ["status", "--json"], home=home)
    assert result.exit_code == 2
    assert result.stdout.count("\n") == 1
    document = json.loads(result.stdout)
    assert (document["ok"], document["reason"], document["detail"]) == (
        False,
        "unsafe_home",
        "home_mode_open",
    )
    assert list(document) == ["ok", "reason", "error", "detail"]
    assert "reason: unsafe_home" in result.stderr.splitlines()


# --- lock ledger verify -------------------------------------------------------------------------


def test_ledger_verify_of_a_clean_chain_is_exit_0_with_rows_and_head(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    events = _populate(home)
    result = _invoke(tmp_path, ["ledger", "verify"], home=home)
    assert result.exit_code == 0
    assert result.stdout == f"chain: ok\nrows 3 head {events[-1].hash}\n"
    document = _invoke(tmp_path, ["ledger", "verify", "--json"], home=home)
    assert document.stdout == (f'{{"ok":true,"chain":"ok","rows":3,"head":"{events[-1].hash}"}}\n')


def test_ledger_verify_of_a_home_without_a_store_is_an_empty_chain(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    result = _invoke(tmp_path, ["ledger", "verify"], home=home)
    assert result.exit_code == 0
    assert result.stdout == f"chain: ok\nrows 0 head {GENESIS}\n"


def test_ledger_verify_of_an_edited_row_is_exit_1_naming_the_row(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    events = _populate(home)
    with _writable(home) as handle:
        edit_column(handle.conn, events[1].id, "actor", "mallory")
    result = _invoke(tmp_path, ["ledger", "verify"], home=home)
    assert result.exit_code == 1
    lines = result.stdout.splitlines()
    assert lines[0] == "chain: tampered"
    assert lines[1].startswith("reason: ")
    assert f"bad_id: {events[1].id}" in lines
    document = json.loads(_invoke(tmp_path, ["ledger", "verify", "--json"], home=home).stdout)
    assert (document["ok"], document["chain"], document["bad_id"]) == (
        False,
        "tampered",
        events[1].id,
    )


def test_ledger_verify_of_a_deleted_ledger_copy_line_is_exit_1(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    _populate(home)
    lines = _mirror(home).read_bytes().split(b"\n")
    _mirror(home).write_bytes(b"\n".join(lines[:1] + lines[2:]))
    result = _invoke(tmp_path, ["ledger", "verify"], home=home)
    assert result.exit_code == 1
    assert result.stdout.startswith("chain: tampered\n")


def test_ledger_verify_with_the_saved_head_passes_and_with_another_fails(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    events = _populate(home)
    right = _invoke(tmp_path, ["ledger", "verify", "--anchor", events[-1].hash], home=home)
    wrong = _invoke(tmp_path, ["ledger", "verify", "--anchor", "f" * 64], home=home)
    assert right.exit_code == 0
    assert wrong.exit_code == 1
    assert "reason: anchor_mismatch" in wrong.stdout.splitlines()


def test_ledger_verify_of_a_home_without_a_store_fails_an_anchor_it_cannot_match(
    tmp_path: Path,
) -> None:
    home = make_home(tmp_path)
    result = _invoke(tmp_path, ["ledger", "verify", "--anchor", "f" * 64], home=home)
    assert result.exit_code == 1
    assert "reason: anchor_mismatch" in result.stdout.splitlines()


def test_ledger_verify_refuses_an_anchor_that_is_not_64_hex_characters(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    result = _invoke(tmp_path, ["ledger", "verify", "--anchor", "not-hex"], home=home)
    assert result.exit_code == 2
    assert "reason: bad_usage" in result.stderr.splitlines()


def test_ledger_verify_of_an_unreadable_store_is_exit_2(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    (home / "yakiire.db").write_bytes(b"this is not a database file\n" * 40)
    result = _invoke(tmp_path, ["ledger", "verify"], home=home)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "reason: store_error" in result.stderr.splitlines()


# --- lock ledger show ---------------------------------------------------------------------------


def test_ledger_show_lists_the_events_oldest_first_after_the_chain_line(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    events = _populate(home)
    result = _invoke(tmp_path, ["ledger", "show"], home=home)
    assert result.exit_code == 0
    assert result.stdout == "chain: ok\n" + "".join(f"{_event_line(e)}\n" for e in events)


def test_ledger_show_limit_keeps_the_newest_events(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    events = _populate(home, 5)
    result = _invoke(tmp_path, ["ledger", "show", "--limit", "2"], home=home)
    assert result.stdout == "chain: ok\n" + "".join(f"{_event_line(e)}\n" for e in events[-2:])
    document = json.loads(_invoke(tmp_path, ["ledger", "show", "--json"], home=home).stdout)
    assert [row["id"] for row in document["events"]] == [e.id for e in events]
    assert (document["ok"], document["chain"], document["rows"]) == (True, "ok", 5)


def test_ledger_show_default_limit_is_twenty(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    events = _populate(home, 22)
    document = json.loads(_invoke(tmp_path, ["ledger", "show", "--json"], home=home).stdout)
    assert [row["id"] for row in document["events"]] == [e.id for e in events[-20:]]


@pytest.mark.parametrize("limit", ["0", "-3"])
def test_ledger_show_refuses_a_limit_below_one(tmp_path: Path, limit: str) -> None:
    home = make_home(tmp_path)
    result = _invoke(tmp_path, ["ledger", "show", "--limit", limit], home=home)
    assert result.exit_code == 2
    assert "reason: bad_usage" in result.stderr.splitlines()


def test_ledger_show_without_a_store_says_so(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    result = _invoke(tmp_path, ["ledger", "show"], home=home)
    assert result.exit_code == 0
    assert result.stdout == "chain: ok\nno events\n"


def test_ledger_show_of_a_tampered_chain_names_the_row_and_still_lists_events(
    tmp_path: Path,
) -> None:
    home = make_home(tmp_path)
    events = _populate(home)
    with _writable(home) as handle:
        edit_column(handle.conn, events[1].id, "actor", "mallory")
    result = _invoke(tmp_path, ["ledger", "show"], home=home)
    assert result.exit_code == 0
    lines = result.stdout.splitlines()
    assert lines[0] == f"chain: tampered at {events[1].id}"
    assert lines[1:] == [_event_line(e) for e in events]


def test_ledger_show_prints_control_characters_as_escapes(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    _populate(home, 1)
    original = _mirror(home).read_bytes()
    edited = original.replace(b"skill:s0@local", b"skill:\\u001b[31ms0@local")
    edited = edited.replace(b'"actor":"local"', b'"actor":"ev\\u0007il"')
    assert edited.count(b"\\u001b") == 1 and edited.count(b"\\u0007") == 1
    _mirror(home).write_bytes(edited)
    text = _invoke(tmp_path, ["ledger", "show"], home=home)
    document = _invoke(tmp_path, ["ledger", "show", "--json"], home=home)
    for shown in (text.stdout, document.stdout):
        assert "\x1b" not in shown and "\x07" not in shown
    assert "skill:\\x1b[31ms0@local" in text.stdout
    assert "ev\\x07il" in text.stdout
    row = json.loads(document.stdout)["events"][0]
    assert row["subject_key"] == "skill:\\x1b[31ms0@local"
    assert row["actor"] == "ev\\x07il"


def test_ledger_show_marks_a_line_of_the_ledger_copy_it_cannot_read(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    events = _populate(home, 2)
    with _mirror(home).open("ab") as copy:
        copy.write(b"this line is not json\n")
    result = _invoke(tmp_path, ["ledger", "show"], home=home)
    assert result.exit_code == 0
    assert result.stdout.splitlines()[-3:] == [
        _event_line(events[0]),
        _event_line(events[1]),
        "(unreadable ledger copy line 3)",
    ]


# --- lock policy --------------------------------------------------------------------------------


def _policy_file(tmp_path: Path, document: object, name: str = "policy.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_policy_check_of_a_valid_file_is_exit_0(tmp_path: Path) -> None:
    path = _policy_file(tmp_path, spec_document())
    text = _invoke(tmp_path, ["policy", "check", str(path)])
    document = _invoke(tmp_path, ["policy", "check", str(path), "--json"])
    assert (text.exit_code, text.stdout, text.stderr) == (0, "policy: valid\n", "")
    assert (document.exit_code, document.stdout) == (0, '{"ok":true,"valid":true}\n')


def test_policy_check_of_an_invalid_file_is_exit_1_and_never_shows_the_value(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.policy import POLICY_SCHEMA

    path = _policy_file(tmp_path, {"schema": POLICY_SCHEMA, "fail_on": SENTINEL})
    result = _invoke(tmp_path, ["policy", "check", str(path)])
    assert result.exit_code == 1
    assert result.stdout == "policy: invalid\n"
    assert "reason: policy_invalid" in result.stderr.splitlines()
    assert "fail_on" in result.stderr
    assert SENTINEL not in result.stdout + result.stderr
    document = _invoke(tmp_path, ["policy", "check", str(path), "--json"])
    assert document.exit_code == 1
    assert json.loads(document.stdout)["reason"] == "policy_invalid"
    assert SENTINEL not in document.stdout + document.stderr


def test_policy_check_of_a_file_that_is_not_json_is_exit_1(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    path.write_text("{ not json", encoding="utf-8")
    result = _invoke(tmp_path, ["policy", "check", str(path)])
    assert result.exit_code == 1
    assert "reason: policy_invalid" in result.stderr.splitlines()


def test_policy_check_of_a_file_that_cannot_be_read_is_exit_2(tmp_path: Path) -> None:
    good = _policy_file(tmp_path, spec_document())
    link = tmp_path / "link.json"
    link.symlink_to(good)
    folder = tmp_path / "folder.json"
    folder.mkdir()
    for target in (tmp_path / "missing.json", folder, link):
        result = _invoke(tmp_path, ["policy", "check", str(target)])
        assert result.exit_code == 2, target
        assert "reason: bad_usage" in result.stderr.splitlines()
        assert result.stdout == ""


def test_policy_check_reads_only_its_file_so_it_takes_no_home(tmp_path: Path) -> None:
    path = _policy_file(tmp_path, spec_document())
    result = _invoke(tmp_path, ["policy", "check", str(path), "--home", str(tmp_path)])
    assert result.exit_code == 2


def test_policy_show_without_any_file_prints_the_default_policy(tmp_path: Path) -> None:
    from yakiire.supplychain.policy import POLICY_SCHEMA

    home = make_home(tmp_path)
    result = _invoke(tmp_path, ["policy", "show"], home=home)
    assert result.exit_code == 0
    assert json.loads(result.stdout) == {"schema": POLICY_SCHEMA}
    assert result.stderr == ""


def test_policy_show_merges_the_project_policy_and_notes_what_it_ignored(tmp_path: Path) -> None:
    from yakiire.supplychain.policy import POLICY_SCHEMA, dump_policy, load_policy

    home = make_home(tmp_path)
    user_file = home / "security" / "policy.json"
    user_file.parent.mkdir()
    user_file.write_text(json.dumps(spec_document()), encoding="utf-8")
    project = tmp_path / "cwd" / ".yakiire" / "security-policy.json"
    project.parent.mkdir(parents=True)
    project.write_text(
        json.dumps({"schema": POLICY_SCHEMA, "tenant_domains": ["example.com"]}), encoding="utf-8"
    )
    result = _invoke(tmp_path, ["policy", "show"], home=home)
    assert result.exit_code == 0
    assert result.stdout == dump_policy(load_policy(user_file)) + "\n"
    note = "note: project policy: tenant_domains ignored: only the user policy may set it"
    assert result.stderr.splitlines() == [note]
    document = json.loads(_invoke(tmp_path, ["policy", "show", "--json"], home=home).stdout)
    assert list(document) == ["ok", "policy", "warnings"]
    assert document["warnings"] == [note.removeprefix("note: ")]


def test_policy_show_with_an_invalid_user_policy_is_exit_2(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    user_file = home / "security" / "policy.json"
    user_file.parent.mkdir()
    user_file.write_text("[]", encoding="utf-8")
    result = _invoke(tmp_path, ["policy", "show"], home=home)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "reason: policy_invalid" in result.stderr.splitlines()


# --- usage and internal errors ------------------------------------------------------------------


@pytest.mark.parametrize("args", READ_COMMANDS, ids=" ".join)
def test_an_unknown_option_is_exit_2_and_writes_nothing(
    tmp_path: Path, args: tuple[str, ...]
) -> None:
    home = make_home(tmp_path)
    _write_lock(home / "skills.lock", basic_entry())
    _populate(home)
    before = _tree(home)
    for option in ("--yes", "--force", "--output"):
        result = _invoke(tmp_path, [*args, option], home=home)
        assert result.exit_code == 2, option
    assert _tree(home) == before


def test_an_unknown_option_of_policy_check_is_exit_2(tmp_path: Path) -> None:
    path = _policy_file(tmp_path, spec_document())
    assert _invoke(tmp_path, ["policy", "check", str(path), "--yes"]).exit_code == 2


class _ExplodingEnvironment(Mapping[str, str]):
    """An environment whose every read fails with an error that is not one of ours."""

    def __getitem__(self, key: str) -> str:
        raise RuntimeError(SENTINEL)

    def __iter__(self) -> Iterator[str]:
        raise RuntimeError(SENTINEL)

    def __len__(self) -> int:
        raise RuntimeError(SENTINEL)


@pytest.mark.parametrize("args", READ_COMMANDS, ids=" ".join)
def test_an_error_that_is_not_ours_prints_its_type_only(
    tmp_path: Path, args: tuple[str, ...]
) -> None:
    from yakiire.supplychain.cli_lock import build_lock_app

    deps = dataclasses.replace(_deps(tmp_path), environ=_ExplodingEnvironment())
    result = CliRunner().invoke(build_lock_app(deps), [*args])
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr.splitlines() == [
        "error: internal error (RuntimeError)",
        "reason: internal_error",
    ]
    assert SENTINEL not in result.stdout + result.stderr
    assert "Traceback" not in result.stdout + result.stderr
