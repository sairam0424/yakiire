"""Wave 2 S12-C, unit U13: `lock revoke`, through Typer's CliRunner and the two seams below it.

Same harness as the other write commands (`lock_write_support.Session`). Revoke tightens, so every
test runs with a terminal that is not one and no answers: nothing is asked. What is pinned: each of
the five selectors writes one store row (the right kind) and one `revoke` ledger row, and lists the
entries of the user lock that it now revokes; zero or two selectors, `--kind` out of place, a bad
text and an unknown option are exit 2 with nothing written (not even the store); `lock check` and
`lock status` see the revocation; `--import` applies, is a no-op the second time, and is rejected
with a `fail` row for a lower serial, a reused serial and a feed from the future; the managed
settings golden, which writes no file and needs `--import`; the order of the write (store first,
ledger second, no rollback) at the function seam and through a tampered ledger; the home is checked
before the feed file is read; and no `security.*` event is ever published. The code under test is
imported inside the test bodies.
"""

import dataclasses
import hashlib
import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from typer.testing import Result

from tests.supplychain.lock_cli_support import BASIC_HEX, ProbeLedger, real_ledger
from tests.supplychain.lock_support import BASIC_KEY, HEX_A, basic_entry
from tests.supplychain.lock_write_support import (
    FIXED_MS,
    NO_SUCH_OPTION,
    PLAIN_HELP_ENV,
    Session,
    assert_refused_before_any_write,
    detail_of,
    reason_lines,
    seed_row,
    skill_entry,
)
from tests.supplychain.store_support import entry_dict, feed_text
from tests.supplychain.store_support import skill_entry as feed_skill_entry

if TYPE_CHECKING:
    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.lockfile import LockEntry

OTHER_KEY = "skill:other@local"
REASON = "stolen key"
REF = "https://x.example/1"
PLUGIN = "evil@market"
EMPTY_MATCHES = "entries of the user skills.lock now revoked: none\n"
MANAGED_GOLDEN = '{\n  "enabledPlugins": {\n    "evil@market": false\n  }\n}\n'


def other_entry() -> "LockEntry":
    return basic_entry(name="other", folder_hash=HEX_A)


def session_with_entries(tmp_path: Path) -> Session:
    return Session(
        tmp_path,
        entries=(basic_entry(), other_entry()),
        stdin_tty=False,
        stdout_tty=False,
        answers=(),
    )


def revoke(session: Session, *args: str) -> Result:
    return session.invoke("revoke", *args)


def stored_revocations(home: Path) -> list[tuple[object, ...]]:
    """The rows of `sec_revocation`, read-only; none when no store exists."""
    from yakiire.core.clock import SystemClock
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.baseline_event import ledger_for

    clock = SystemClock()
    handle = ledger_for(home, clock, UlidGenerator(clock), write=False)
    if handle is None:
        return []
    try:
        return [tuple(row) for row in handle.conn.execute(_SELECT)]
    finally:
        handle.close()


_SELECT = (
    "SELECT kind, value, asset_kind, status, source, reason, reference "
    "FROM sec_revocation ORDER BY kind, value"
)


def write_feed(session: Session, text: str, name: str = "feed.json") -> Path:
    path = session.cwd / name
    path.write_text(text, encoding="utf-8")
    return path


def full_feed(serial: int = 7, generated_at: str = "2026-12-16T09:00:00Z") -> str:
    return feed_text(
        serial=serial,
        generated_at=generated_at,
        entries=[
            feed_skill_entry(BASIC_HEX, id="skill-basic-1"),
            entry_dict("name", {"asset_kind": "plugin", "name": PLUGIN}, id="plugin-evil-1"),
            entry_dict(
                "name",
                {"asset_kind": "plugin", "name": "old@market"},
                id="plugin-old-1",
                status="withdrawn",
            ),
            entry_dict("name", {"asset_kind": "skill", "name": "free-money"}, id="skill-name-1"),
        ],
    )


def make_deps(tmp_path: Path) -> "LockDeps":
    from yakiire.core.clock import FixedClock
    from yakiire.supplychain.lock_context import default_deps

    return dataclasses.replace(default_deps(), clock=FixedClock(FIXED_MS), environ={}, cwd=tmp_path)


def tree_outside_home(session: Session) -> list[str]:
    """Every path under the session's folder except the home, to prove that no file appears."""
    root = session.home.parent
    return sorted(
        str(path.relative_to(root))
        for path in root.rglob("*")
        if path != session.home and session.home not in path.parents
    )


# --- each selector writes one store row and one ledger row ---------------------------------------

SELECTOR_CASES = [
    pytest.param(
        ["--hash", BASIC_HEX],
        ("skill_sha256", BASIC_HEX, None),
        f"revoke:skill_sha256:{BASIC_HEX}",
        {},
        id="hash",
    ),
    pytest.param(
        ["--hash", f"sha256:{BASIC_HEX}"],
        ("skill_sha256", BASIC_HEX, None),
        f"revoke:skill_sha256:{BASIC_HEX}",
        {},
        id="hash-with-scheme",
    ),
    pytest.param(
        ["--name", "evil", "--kind", "skill"],
        ("name", "evil", "skill"),
        "revoke:name:evil",
        {"asset_kind": "skill"},
        id="name-skill",
    ),
    pytest.param(
        ["--name", PLUGIN, "--kind", "plugin"],
        ("name", PLUGIN, "plugin"),
        f"revoke:name:{PLUGIN}",
        {"asset_kind": "plugin"},
        id="name-plugin",
    ),
    pytest.param(
        ["--publisher", "mallory.example"],
        ("publisher", "mallory.example", None),
        "revoke:publisher:mallory.example",
        {},
        id="publisher",
    ),
    pytest.param(
        ["--signer", "sigstore:mallory"],
        ("signer", "sigstore:mallory", None),
        "revoke:signer:sigstore:mallory",
        {},
        id="signer",
    ),
]


@pytest.mark.parametrize(("selector", "stored", "subject", "extra"), SELECTOR_CASES)
def test_each_selector_writes_one_revocation_row_and_one_revoke_row(
    tmp_path: Path,
    selector: list[str],
    stored: tuple[str, str, str | None],
    subject: str,
    extra: dict[str, str],
) -> None:
    session = session_with_entries(tmp_path)
    result = revoke(session, *selector, "--reason", REASON, "--ref", REF, "--as", "alice")
    assert result.exit_code == 0, result.stderr
    assert result.stderr == ""
    assert stored_revocations(session.home) == [(*stored, "active", "local", REASON, REF)]
    (row,) = session.rows()
    assert (row["event"], row["subject_key"], row["actor"]) == ("revoke", subject, "alice")
    assert (row["folder_hash"], row["tier"]) == (None, None)
    kind, value, _ = stored
    assert detail_of(row) == {"kind": kind, "value": value, "reason": REASON, "ref": REF, **extra}
    assert session.sink.events == []
    assert session.terminal.events == []


def test_the_lock_entries_that_now_match_are_printed_and_the_lock_is_untouched(
    tmp_path: Path,
) -> None:
    session = session_with_entries(tmp_path)
    before = (session.lock_file.read_bytes(), session.lock_file.stat().st_mtime_ns)
    result = revoke(session, "--hash", BASIC_HEX, "--reason", REASON)
    assert result.exit_code == 0, result.stderr
    assert result.stdout == (
        f"revoked: skill_sha256 {BASIC_HEX}\n"
        "entries of the user skills.lock now revoked: 1\n"
        f"  {BASIC_KEY}\n"
    )
    assert (session.lock_file.read_bytes(), session.lock_file.stat().st_mtime_ns) == before
    assert session.sink.events == []


def test_a_publisher_revocation_matches_every_entry_of_that_origin(tmp_path: Path) -> None:
    session = session_with_entries(tmp_path)
    result = revoke(session, "--publisher", "local", "--reason", REASON, "--json")
    assert result.exit_code == 0, result.stderr
    assert result.stdout == (
        '{"ok":true,"action":"revoke","kind":"publisher","value":"local","asset_kind":null,'
        f'"matches":["{BASIC_KEY}","{OTHER_KEY}"]}}\n'
    )
    assert session.sink.events == []


def test_a_name_revocation_matches_the_kind_it_was_given_and_no_other(tmp_path: Path) -> None:
    session = session_with_entries(tmp_path)
    wrong = revoke(session, "--name", "basic", "--kind", "plugin", "--reason", REASON)
    assert wrong.exit_code == 0, wrong.stderr
    assert wrong.stdout.endswith(EMPTY_MATCHES)
    right = revoke(session, "--name", "basic", "--kind", "skill", "--reason", REASON)
    assert right.stdout == (
        "revoked: name basic (skill)\n"
        "entries of the user skills.lock now revoked: 1\n"
        f"  {BASIC_KEY}\n"
    )
    assert session.sink.events == []


def test_a_user_lock_that_cannot_be_read_is_a_note_and_the_revocation_stands(
    tmp_path: Path,
) -> None:
    session = Session(tmp_path, stdin_tty=False, stdout_tty=False, answers=())
    session.lock_file.write_text("this is not a lock file\n", encoding="utf-8")
    result = revoke(session, "--hash", BASIC_HEX, "--reason", REASON)
    assert result.exit_code == 0, result.stderr
    assert "note: the user skills.lock could not be read (lock_corrupt)" in result.stderr
    assert len(stored_revocations(session.home)) == 1
    assert [row["event"] for row in session.rows()] == ["revoke"]


def test_the_project_lock_is_not_consulted(tmp_path: Path) -> None:
    from tests.supplychain.lock_write_support import write_lock

    session = Session(tmp_path, stdin_tty=False, stdout_tty=False, answers=())
    write_lock(session.cwd / ".yakiire" / "skills.lock", basic_entry())
    result = revoke(session, "--hash", BASIC_HEX, "--reason", REASON)
    assert result.exit_code == 0, result.stderr
    assert result.stdout.endswith(EMPTY_MATCHES)


# --- the gate and status see the revocation ------------------------------------------------------


def test_a_later_check_denies_a_revoked_hash_even_with_an_approval_and_status_shows_it(
    tmp_path: Path,
) -> None:
    skill, entry = skill_entry(tmp_path, "external")
    session = Session(tmp_path, entries=(entry,))
    assert session.approve(key=entry.key, hash_hex=entry.folder_hash).exit_code == 0
    before = session.invoke("check", str(skill), "--json")
    assert before.exit_code == 0, before.stderr
    assert json.loads(before.stdout)["reason"] == "approved_exact_hash"
    assert f"{entry.key}  locked" in session.invoke("status").stdout
    done = revoke(session, "--hash", entry.folder_hash, "--reason", REASON)
    assert done.exit_code == 0, done.stderr
    check = session.invoke("check", str(skill), "--json")
    assert check.exit_code == 1, check.stderr
    document = json.loads(check.stdout)
    assert (document["decision"], document["reason"]) == ("deny", "revoked")
    assert document["observed"]["revocation_kind"] == "skill_sha256"
    assert document["observed"]["revocation_source"] == "local"
    assert f"{entry.key}  revoked" in session.invoke("status").stdout
    assert [name for name, _ in session.sink.events] == ["security.lock.changed"]


# --- exactly one selector, and the texts ---------------------------------------------------------

BAD_SELECTORS = [
    pytest.param([], id="none"),
    pytest.param(["--kind", "skill"], id="kind-alone"),
    pytest.param(["--name", "x"], id="name-without-kind"),
    pytest.param(["--name", "x", "--kind", "bogus"], id="name-with-a-bad-kind"),
    pytest.param(["--hash", BASIC_HEX, "--kind", "skill"], id="kind-with-hash"),
    pytest.param(["--hash", BASIC_HEX, "--name", "x", "--kind", "skill"], id="hash-and-name"),
    pytest.param(["--hash", BASIC_HEX, "--publisher", "p"], id="hash-and-publisher"),
    pytest.param(["--hash", BASIC_HEX, "--signer", "s"], id="hash-and-signer"),
    pytest.param(["--publisher", "p", "--signer", "s"], id="publisher-and-signer"),
    pytest.param(["--name", "x", "--kind", "skill", "--signer", "s"], id="name-and-signer"),
    pytest.param(["--import", "feed.json", "--hash", BASIC_HEX], id="import-and-hash"),
    pytest.param(["--import", "feed.json", "--publisher", "p"], id="import-and-publisher"),
    pytest.param(["--hash", "abc"], id="a-short-hash"),
    pytest.param(["--hash", "G" * 64], id="a-hash-that-is-not-hex"),
    pytest.param(["--publisher", ""], id="an-empty-publisher"),
    pytest.param(["--signer", "  "], id="a-blank-signer"),
    pytest.param(["--name", "", "--kind", "skill"], id="an-empty-name"),
]


@pytest.mark.parametrize("selector", BAD_SELECTORS)
def test_zero_or_two_selectors_and_bad_values_are_usage_errors_with_nothing_written(
    tmp_path: Path, selector: list[str]
) -> None:
    session = session_with_entries(tmp_path)
    result = revoke(session, *selector, "--reason", REASON)
    assert_refused_before_any_write(session, result, "bad_usage")
    assert stored_revocations(session.home) == []


def test_the_reason_is_required_and_is_three_to_two_hundred_characters(tmp_path: Path) -> None:
    session = session_with_entries(tmp_path)
    missing = revoke(session, "--hash", BASIC_HEX)
    assert_refused_before_any_write(session, missing, "bad_usage")
    for text in ("ab", "x" * 201, ""):
        result = revoke(session, "--hash", BASIC_HEX, "--reason", text)
        assert_refused_before_any_write(session, result, "bad_text")
    assert revoke(session, "--hash", BASIC_HEX, "--reason", "abc").exit_code == 0
    assert revoke(session, "--hash", HEX_A, "--reason", "x" * 200).exit_code == 0
    assert revoke(session, "--publisher", "p" * 200, "--reason", REASON).exit_code == 0


@pytest.mark.parametrize(
    "option", ["--reason", "--ref", "--as", "--name", "--publisher", "--signer"]
)
@pytest.mark.parametrize("text", ["a\x1b[31mb", "a\nb", "a\u202eb", "a\x00b"], ids=repr)
def test_a_control_character_in_any_text_is_refused_and_never_echoed(
    tmp_path: Path, option: str, text: str
) -> None:
    session = session_with_entries(tmp_path)
    selectors = {
        "--name": ["--name", text, "--kind", "skill"],
        "--publisher": ["--publisher", text],
        "--signer": ["--signer", text],
    }
    args = selectors.get(option, ["--hash", BASIC_HEX])
    args = [*args, "--reason", text] if option == "--reason" else [*args, "--reason", REASON]
    if option in {"--ref", "--as"}:
        args = [*args, option, text]
    result = revoke(session, *args)
    assert_refused_before_any_write(session, result, "bad_text")
    assert "\x1b" not in result.stdout + result.stderr
    assert "\x00" not in result.stdout + result.stderr
    assert "\u202e" not in result.stdout + result.stderr


def test_a_hostile_actor_in_the_environment_is_refused_before_anything_is_written(
    tmp_path: Path,
) -> None:
    session = Session(
        tmp_path,
        entries=(basic_entry(),),
        stdin_tty=False,
        stdout_tty=False,
        answers=(),
        environ={"YAKIIRE_ACTOR": "a\x1b[31mb"},
    )
    result = revoke(session, "--hash", BASIC_HEX, "--reason", REASON)
    assert_refused_before_any_write(session, result, "bad_text")


@pytest.mark.parametrize("option", ["--yes", "--force", "--scope", "--approve", "--output"])
def test_there_is_no_such_option_and_nothing_is_written(tmp_path: Path, option: str) -> None:
    session = session_with_entries(tmp_path)
    result = revoke(session, "--hash", BASIC_HEX, "--reason", REASON, option, "user")
    assert result.exit_code == 2
    assert NO_SUCH_OPTION in result.stderr
    assert session.names() == session.initial_names
    assert session.sink.events == []


def test_the_help_lists_the_selectors_and_not_a_scope(tmp_path: Path) -> None:
    session = session_with_entries(tmp_path)
    result = session.invoke("revoke", "--help", env=PLAIN_HELP_ENV)
    assert result.exit_code == 0, result.stderr
    for option in (
        "--hash",
        "--name",
        "--kind",
        "--publisher",
        "--signer",
        "--import",
        "--reason",
        "--ref",
        "--emit-managed-settings",
        "--as",
        "--home",
        "--json",
    ):
        assert option in result.stdout
    assert "--scope" not in result.stdout
    assert "--yes" not in result.stdout


# --- the home comes first ------------------------------------------------------------------------


def test_an_unsafe_home_is_refused_before_the_feed_file_is_read_or_the_store_opened(
    tmp_path: Path,
) -> None:
    session = session_with_entries(tmp_path)
    session.home.chmod(0o777)
    result = revoke(session, "--import", "missing-feed.json", "--reason", REASON)
    assert result.exit_code == 2
    assert "reason: unsafe_home" in reason_lines(result)
    assert "detail: home_mode_open" in reason_lines(result)
    assert session.names() == session.initial_names
    assert session.sink.events == []
    plain = revoke(session, "--hash", BASIC_HEX, "--reason", REASON)
    assert "reason: unsafe_home" in reason_lines(plain)
    assert session.names() == session.initial_names


# --- --import ------------------------------------------------------------------------------------


def test_an_import_applies_the_feed_and_writes_one_revoke_row(tmp_path: Path) -> None:
    session = session_with_entries(tmp_path)
    text = full_feed()
    write_feed(session, text)
    result = revoke(session, "--import", "feed.json", "--reason", REASON, "--as", "alice")
    assert result.exit_code == 0, result.stderr
    assert result.stdout == (
        "imported: serial 7, 4 entries\n"
        "entries of the user skills.lock now revoked: 1\n"
        f"  {BASIC_KEY}\n"
    )
    stored = stored_revocations(session.home)
    assert [(kind, value, source) for kind, value, _, _, source, _, _ in stored] == [
        ("name", "evil@market", "import"),
        ("name", "free-money", "import"),
        ("name", "old@market", "import"),
        ("skill_sha256", BASIC_HEX, "import"),
    ]
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    (row,) = session.rows()
    assert (row["event"], row["subject_key"], row["actor"]) == (
        "revoke",
        f"revoke:import:{digest}",
        "alice",
    )
    assert detail_of(row) == {
        "import_sha256": digest,
        "serial": 7,
        "entries": 4,
        "reason": REASON,
        "ref": None,
    }
    assert session.sink.events == []


def test_the_same_feed_again_is_a_no_op_with_no_new_row(tmp_path: Path) -> None:
    session = session_with_entries(tmp_path)
    write_feed(session, full_feed())
    first = revoke(session, "--import", "feed.json", "--reason", REASON)
    again = revoke(session, "--import", "feed.json", "--reason", REASON, "--json")
    assert (first.exit_code, again.exit_code) == (0, 0)
    document = json.loads(again.stdout)
    assert (document["status"], document["serial"], document["entries"]) == ("noop", 7, 4)
    assert document["action"] == "revoke_import"
    assert [row["event"] for row in session.rows()] == ["revoke"]
    text_again = revoke(session, "--import", "feed.json", "--reason", REASON)
    assert text_again.stdout.startswith("unchanged: serial 7 was already imported\n")


REJECTED_FEEDS = [
    pytest.param(6, "2026-12-16T09:00:00Z", True, "feed_serial_rollback", 8, id="lower-serial"),
    pytest.param(8, "2026-12-16T09:00:00Z", False, "feed_serial_reused", 8, id="reused-serial"),
    pytest.param(9, "2027-02-01T00:00:00Z", True, "feed_from_future", None, id="from-the-future"),
]


@pytest.mark.parametrize(
    ("serial", "generated", "same", "library_reason", "stored"), REJECTED_FEEDS
)
def test_a_rejected_feed_writes_a_fail_row_and_exits_two_with_the_library_reason(
    tmp_path: Path,
    serial: int,
    generated: str,
    same: bool,
    library_reason: str,
    stored: int | None,
) -> None:
    session = session_with_entries(tmp_path)
    write_feed(session, full_feed(serial=8), "first.json")
    assert revoke(session, "--import", "first.json", "--reason", REASON).exit_code == 0
    rows_before = stored_revocations(session.home)
    changed = full_feed(serial=serial, generated_at=generated)
    if not same:
        changed = feed_text(serial=serial, entries=[feed_skill_entry(HEX_A, id="skill-other-1")])
    write_feed(session, changed, "second.json")
    result = revoke(session, "--import", "second.json", "--reason", REASON, "--json")
    assert result.exit_code == 2, result.stderr
    assert "reason: feed_rejected" in reason_lines(result)
    assert f"detail: {library_reason}" in reason_lines(result)
    assert json.loads(result.stdout)["detail"] == library_reason
    assert stored_revocations(session.home) == rows_before
    first, second = session.rows()
    assert (first["event"], second["event"]) == ("revoke", "fail")
    assert second["subject_key"] == "feed:import"
    assert detail_of(second) == {
        "reason": library_reason,
        "serial": serial,
        "stored_serial": stored,
    }
    assert session.sink.events == []


@pytest.mark.parametrize("content", ["not json", "{}", "[]"], ids=repr)
def test_a_feed_that_is_not_valid_is_refused_and_the_store_is_not_even_opened(
    tmp_path: Path, content: str
) -> None:
    session = session_with_entries(tmp_path)
    write_feed(session, content)
    result = revoke(session, "--import", "feed.json", "--reason", REASON)
    assert_refused_before_any_write(session, result, "revocation_feed_invalid")


def test_a_missing_or_oversized_feed_file_is_a_typed_refusal_with_nothing_written(
    tmp_path: Path,
) -> None:
    session = session_with_entries(tmp_path)
    missing = revoke(session, "--import", "nowhere.json", "--reason", REASON)
    assert missing.exit_code == 2
    assert "internal error" not in missing.stderr
    write_feed(session, " " * (1024 * 1024 + 1), "big.json")
    big = revoke(session, "--import", "big.json", "--reason", REASON)
    assert big.exit_code == 2
    assert "internal error" not in big.stderr
    assert session.names() == session.initial_names
    assert session.sink.events == []


def test_an_absolute_feed_path_works_too(tmp_path: Path) -> None:
    session = session_with_entries(tmp_path)
    path = write_feed(session, full_feed())
    result = revoke(session, "--import", str(path), "--reason", REASON)
    assert result.exit_code == 0, result.stderr


# --- --emit-managed-settings ---------------------------------------------------------------------


def test_emit_managed_settings_prints_only_the_golden_json_and_writes_no_file(
    tmp_path: Path,
) -> None:
    session = session_with_entries(tmp_path)
    write_feed(session, full_feed())
    before = tree_outside_home(session)
    result = revoke(session, "--import", "feed.json", "--reason", REASON, "--emit-managed-settings")
    assert result.exit_code == 0, result.stderr
    assert result.stdout == MANAGED_GOLDEN
    assert result.stderr.startswith("imported: serial 7, 4 entries\n")
    assert tree_outside_home(session) == before
    assert [row["event"] for row in session.rows()] == ["revoke"]
    assert session.sink.events == []


def test_emit_managed_settings_with_json_is_one_key_of_the_one_line_object(
    tmp_path: Path,
) -> None:
    session = session_with_entries(tmp_path)
    write_feed(session, full_feed())
    result = revoke(
        session, "--import", "feed.json", "--reason", REASON, "--emit-managed-settings", "--json"
    )
    assert result.exit_code == 0, result.stderr
    assert result.stdout.count("\n") == 1
    document = json.loads(result.stdout)
    assert document["managed_settings"] == {"enabledPlugins": {PLUGIN: False}}


@pytest.mark.parametrize(
    "selector",
    [
        ["--hash", BASIC_HEX],
        ["--name", PLUGIN, "--kind", "plugin"],
        ["--publisher", "mallory.example"],
        ["--signer", "sigstore:mallory"],
    ],
    ids=["hash", "name", "publisher", "signer"],
)
def test_emit_managed_settings_without_import_is_a_usage_error_and_writes_nothing(
    tmp_path: Path, selector: list[str]
) -> None:
    session = session_with_entries(tmp_path)
    before = tree_outside_home(session)
    result = revoke(session, *selector, "--reason", REASON, "--emit-managed-settings")
    assert_refused_before_any_write(session, result, "bad_usage")
    assert stored_revocations(session.home) == []
    assert tree_outside_home(session) == before


def test_a_rejected_feed_prints_no_managed_settings(tmp_path: Path) -> None:
    session = session_with_entries(tmp_path)
    write_feed(session, full_feed(serial=8))
    assert revoke(session, "--import", "feed.json", "--reason", REASON).exit_code == 0
    write_feed(session, full_feed(serial=3))
    result = revoke(session, "--import", "feed.json", "--reason", REASON, "--emit-managed-settings")
    assert result.exit_code == 2
    assert result.stdout == ""


# --- the order: store first, ledger second, never a rollback -------------------------------------


def test_a_ledger_failure_after_the_commit_leaves_the_revocation(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.lock_errors import LedgerWriteFailed
    from yakiire.supplychain.lock_revoke_cmd import Target, record_revocation

    ledger, store = real_ledger(tmp_path)
    probe = ProbeLedger(ledger, fail_before={0: StoreError("ledger", "the mirror failed")})
    with pytest.raises(LedgerWriteFailed):
        record_revocation(
            store.conn,
            probe,
            make_deps(tmp_path),
            target=Target("skill_sha256", BASIC_HEX),
            reason=REASON,
            reference=None,
            actor="alice",
        )
    assert probe.calls == [("revoke", f"revoke:skill_sha256:{BASIC_HEX}")]
    rows = store.conn.execute(_SELECT).fetchall()
    assert [(row[0], row[1], row[3], row[4]) for row in rows] == [
        ("skill_sha256", BASIC_HEX, "active", "local")
    ]


def test_the_revocation_is_stored_before_the_ledger_is_asked(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_revoke_cmd import Target, record_revocation

    ledger, store = real_ledger(tmp_path)
    seen: list[int] = []

    def before(index: int) -> None:
        seen.append(len(store.conn.execute(_SELECT).fetchall()))

    probe = ProbeLedger(ledger, before=before)
    record_revocation(
        store.conn,
        probe,
        make_deps(tmp_path),
        target=Target("publisher", "mallory.example"),
        reason=REASON,
        reference=None,
        actor="alice",
    )
    assert seen == [1]


def test_a_ledger_failure_after_an_applied_import_leaves_the_imported_entries(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.lock_errors import LedgerWriteFailed
    from yakiire.supplychain.lock_revoke_cmd import import_revocations
    from yakiire.supplychain.revocation import parse_feed

    ledger, store = real_ledger(tmp_path)
    probe = ProbeLedger(ledger, fail_before={0: StoreError("ledger", "the mirror failed")})
    with pytest.raises(LedgerWriteFailed):
        import_revocations(
            store.conn,
            probe,
            make_deps(tmp_path),
            feed=parse_feed(full_feed()),
            reason=REASON,
            reference=None,
            actor="alice",
        )
    assert len(store.conn.execute(_SELECT).fetchall()) == 4


def test_a_tampered_ledger_ends_in_exit_two_and_the_revocation_stays(tmp_path: Path) -> None:
    session = session_with_entries(tmp_path)
    seed_row(session.home)
    result = revoke(session, "--hash", BASIC_HEX, "--reason", REASON)
    assert result.exit_code == 2
    assert "reason: ledger_tampered" in reason_lines(result)
    assert [row[:2] for row in stored_revocations(session.home)] == [("skill_sha256", BASIC_HEX)]
    assert [row["event"] for row in session.rows()] == ["scan"]
    assert session.sink.events == []


def test_a_rejected_feed_whose_fail_row_cannot_be_written_is_a_ledger_error(
    tmp_path: Path,
) -> None:
    session = session_with_entries(tmp_path)
    write_feed(session, full_feed(serial=8))
    assert revoke(session, "--import", "feed.json", "--reason", REASON).exit_code == 0
    seed_row(session.home)
    write_feed(session, full_feed(serial=3))
    result = revoke(session, "--import", "feed.json", "--reason", REASON)
    assert result.exit_code == 2
    assert "reason: ledger_tampered" in reason_lines(result)
    assert session.sink.events == []
