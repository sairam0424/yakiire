"""The ledger redacts what a person types into the `ref` field and as their name (the actor).

Both are stored in `sec_ledger` and in the mirror and shown by `lock ledger show`, so both are
redacted before the row is hashed. The token is assembled at run time.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.ledger_support import (
    SUBJECT,
    make_store,
    mirror_lines,
    open_ledger,
    stored_rows,
)
from tests.supplychain.lock_cli_support import BASIC_HEX
from tests.supplychain.lock_support import basic_entry
from tests.supplychain.lock_write_support import Session
from tests.supplychain.store_support import feed_text, skill_entry

REASON: Final = "stolen key"
MARKER: Final = "<redacted>"


def _token() -> str:
    return "gh" + "p_" + "a1B2" * 9


def _files_holding(folder: Path, token: str) -> list[str]:
    """Every file under `folder` (database, write-ahead log, mirror, lock) that holds `token`."""
    return sorted(
        path.name
        for path in folder.rglob("*")
        if path.is_file() and token.encode() in path.read_bytes()
    )


def _assert_nowhere(session: Session, token: str) -> None:
    assert _files_holding(session.home, token) == []
    for extra in ((), ("--json",)):
        shown = session.invoke("ledger", "show", *extra)
        assert shown.exit_code == 0, shown.output
        assert token not in shown.output
    assert MARKER in session.invoke("ledger", "show", "--json").output


def _quiet_session(tmp_path: Path, environ: dict[str, str] | None = None) -> Session:
    return Session(tmp_path, stdin_tty=False, stdout_tty=False, answers=(), environ=environ)


def test_append_redacts_the_ref_and_the_actor_before_the_row_is_hashed(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    token = _token()
    detail = {"ref": f"see {token}"}
    ledger = open_ledger(store)

    event = ledger.append(
        "revoke", SUBJECT, folder_hash=None, tier=None, actor=token, detail=detail
    )

    assert (event.actor, event.detail["ref"]) == (MARKER, f"see {MARKER}")
    assert detail == {"ref": f"see {token}"}  # the caller's mapping is not changed
    (row,) = stored_rows(store.conn)
    assert token not in f"{row['actor']} {row['detail_json']}"
    assert token.encode() not in b"".join(mirror_lines(store.mirror))
    assert ledger.verify_chain().ok


def test_a_token_in_the_ref_of_a_revocation_is_stored_and_shown_nowhere(tmp_path: Path) -> None:
    session = _quiet_session(tmp_path)
    token = _token()

    done = session.invoke(
        "revoke", "--hash", BASIC_HEX, "--reason", REASON, "--ref", f"see {token}"
    )

    assert done.exit_code == 0, done.output
    _assert_nowhere(session, token)


def test_a_token_in_the_ref_of_a_feed_import_is_stored_and_shown_nowhere(tmp_path: Path) -> None:
    session = _quiet_session(tmp_path)
    token = _token()
    feed = feed_text(entries=[skill_entry(BASIC_HEX, id="skill-basic-1")])
    (session.cwd / "feed.json").write_text(feed, encoding="utf-8")

    done = session.invoke(
        "revoke", "--import", "feed.json", "--reason", REASON, "--ref", f"see {token}"
    )

    assert done.exit_code == 0, done.output
    _assert_nowhere(session, token)


@pytest.mark.parametrize("source", ["--as", "YAKIIRE_ACTOR"])
def test_a_token_given_as_the_actor_of_a_revocation_is_stored_and_shown_nowhere(
    tmp_path: Path, source: str
) -> None:
    token = _token()
    named = ("--as", token) if source == "--as" else ()
    session = _quiet_session(tmp_path, environ={} if named else {source: token})

    done = session.invoke("revoke", "--hash", BASIC_HEX, "--reason", REASON, *named)

    assert done.exit_code == 0, done.output
    _assert_nowhere(session, token)


def test_a_token_given_as_the_actor_of_an_approval_is_stored_and_shown_nowhere(
    tmp_path: Path,
) -> None:
    session = Session(tmp_path, entries=(basic_entry(),))
    token = _token()

    done = session.approve("--as", token)

    assert done.exit_code == 0, done.output
    _assert_nowhere(session, token)


def test_an_ordinary_name_and_reference_are_stored_as_typed(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    actor = "Ada Lovelace <ada@example.com>"
    reference = "https://example.com/advisories/SEC-1234"

    event = open_ledger(store).append(
        "revoke", SUBJECT, folder_hash=None, tier=None, actor=actor, detail={"ref": reference}
    )

    assert (event.actor, event.detail["ref"]) == (actor, reference)
