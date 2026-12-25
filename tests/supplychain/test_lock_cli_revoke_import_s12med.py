"""`lock revoke --import` only tightens: a withdrawn entry never lifts an active revocation.

S12 stream-close read finding D-2, through Typer's CliRunner and the harness of the write commands:
an import revokes the basic skill and a later feed with a higher serial withdraws it. The row stays
active, and the command says how many entries it did not apply: as the last `note:` line (on
standard error with `--emit-managed-settings`), as the `--json` key `withdrawn_kept` and as the same
key of the `revoke` ledger row. None of the three appears when nothing was kept. The code under test
is imported inside the test bodies.
"""

import hashlib
import json
from pathlib import Path
from typing import Final

from typer.testing import Result

from tests.supplychain.lock_cli_support import BASIC_HEX
from tests.supplychain.lock_support import BASIC_KEY, basic_entry
from tests.supplychain.lock_write_support import Session, detail_of
from tests.supplychain.store_support import entry_dict, feed_text, skill_entry

REASON: Final = "stolen key"
PLUGIN: Final = "evil@market"
NOTE: Final = (
    "note: withdrawn entries not applied: 1 "
    "(a feed can only add revocations; an active revocation stays active)\n"
)
MATCHED: Final = f"entries of the user skills.lock now revoked: 1\n  {BASIC_KEY}\n"
MANAGED: Final = '{\n  "enabledPlugins": {\n    "evil@market": false\n  }\n}\n'
_SELECT: Final = "SELECT kind, source, status FROM sec_revocation ORDER BY kind, value, source"


def session_with_entry(tmp_path: Path) -> Session:
    return Session(
        tmp_path, entries=(basic_entry(),), stdin_tty=False, stdout_tty=False, answers=()
    )


def import_file(session: Session, text: str, *extra: str) -> Result:
    (session.cwd / "feed.json").write_text(text, encoding="utf-8")
    return session.invoke("revoke", "--import", "feed.json", "--reason", REASON, *extra)


def feed(serial: int, status: str, *, plugin: bool = False) -> str:
    """A feed with the basic skill hash in `status`, and an active plugin name when asked."""
    entries = [skill_entry(BASIC_HEX, id="skill-basic-1", status=status)]
    if plugin:
        target = {"asset_kind": "plugin", "name": PLUGIN}
        entries.append(entry_dict("name", target, id="plugin-evil-1"))
    return feed_text(serial=serial, entries=entries)


def stored(home: Path) -> list[tuple[object, ...]]:
    """Kind, source and status of the rows of `sec_revocation`, read-only."""
    from yakiire.core.clock import SystemClock
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.baseline_event import ledger_for

    clock = SystemClock()
    handle = ledger_for(home, clock, UlidGenerator(clock), write=False)
    assert handle is not None
    try:
        return [tuple(row) for row in handle.conn.execute(_SELECT)]
    finally:
        handle.close()


def test_a_higher_serial_cannot_withdraw_an_imported_revocation(tmp_path: Path) -> None:
    session = session_with_entry(tmp_path)
    assert import_file(session, feed(1, "active")).exit_code == 0
    withdrawing = feed(2, "withdrawn")
    result = import_file(session, withdrawing)
    assert result.exit_code == 0, result.stderr
    assert result.stdout == "imported: serial 2, 1 entries\n" + MATCHED + NOTE
    assert result.stderr == ""
    assert stored(session.home) == [("skill_sha256", "import", "active")]
    _, row = session.rows()
    assert detail_of(row) == {
        "import_sha256": hashlib.sha256(withdrawing.encode("utf-8")).hexdigest(),
        "serial": 2,
        "entries": 1,
        "reason": REASON,
        "ref": None,
        "withdrawn_kept": 1,
    }


def test_json_has_the_count_and_nothing_goes_to_standard_error(tmp_path: Path) -> None:
    session = session_with_entry(tmp_path)
    assert import_file(session, feed(1, "active")).exit_code == 0
    result = import_file(session, feed(2, "withdrawn"), "--json")
    assert result.exit_code == 0, result.stderr
    document = json.loads(result.stdout)
    assert document["withdrawn_kept"] == 1
    assert (document["status"], document["entries"]) == ("applied", 1)
    assert document["matches"] == [BASIC_KEY]
    assert result.stderr == ""


def test_with_managed_settings_the_note_is_last_on_standard_error_only(tmp_path: Path) -> None:
    session = session_with_entry(tmp_path)
    assert import_file(session, feed(1, "active", plugin=True)).exit_code == 0
    result = import_file(session, feed(2, "withdrawn", plugin=True), "--emit-managed-settings")
    assert result.exit_code == 0, result.stderr
    assert result.stdout == MANAGED
    assert result.stderr == "imported: serial 2, 2 entries\n" + MATCHED + NOTE


def test_the_note_comes_after_the_note_of_a_lock_that_cannot_be_read(tmp_path: Path) -> None:
    session = session_with_entry(tmp_path)
    assert import_file(session, feed(1, "active")).exit_code == 0
    session.lock_file.write_text("not a lock", encoding="utf-8")
    result = import_file(session, feed(2, "withdrawn"))
    assert result.exit_code == 0, result.stderr
    lines = result.stdout.splitlines(keepends=True)
    assert lines[-2].startswith("note: the user skills.lock could not be read (")
    assert lines[-1] == NOTE


def test_a_withdrawal_that_lifts_nothing_is_applied_with_no_note_and_no_key(
    tmp_path: Path,
) -> None:
    session = session_with_entry(tmp_path)
    first = import_file(session, feed(1, "withdrawn"))
    again = import_file(session, feed(2, "withdrawn"), "--json")
    assert (first.exit_code, again.exit_code) == (0, 0)
    assert "withdrawn entries" not in first.stdout + first.stderr + again.stderr
    assert "withdrawn_kept" not in json.loads(again.stdout)
    assert ["withdrawn_kept" in detail_of(row) for row in session.rows()] == [False, False]
    assert stored(session.home) == [("skill_sha256", "import", "withdrawn")]


def test_the_same_withdrawing_feed_again_is_unchanged_with_no_note(tmp_path: Path) -> None:
    session = session_with_entry(tmp_path)
    assert import_file(session, feed(1, "active")).exit_code == 0
    assert import_file(session, feed(2, "withdrawn")).exit_code == 0
    text = import_file(session, feed(2, "withdrawn"))
    document = json.loads(import_file(session, feed(2, "withdrawn"), "--json").stdout)
    assert text.stdout == "unchanged: serial 2 was already imported\n" + MATCHED
    assert (document["status"], "withdrawn_kept" in document) == ("noop", False)
    assert len(session.rows()) == 2


def test_a_local_revocation_is_not_touched_by_a_withdrawing_feed(tmp_path: Path) -> None:
    session = session_with_entry(tmp_path)
    local = session.invoke("revoke", "--hash", BASIC_HEX, "--reason", REASON)
    assert local.exit_code == 0, local.stderr
    result = import_file(session, feed(1, "withdrawn"))
    assert result.exit_code == 0, result.stderr
    assert result.stdout == "imported: serial 1, 1 entries\n" + MATCHED
    assert stored(session.home) == [
        ("skill_sha256", "import", "withdrawn"),
        ("skill_sha256", "local", "active"),
    ]
