"""`lock add` and `lock revoke` refuse a name, origin, address or feed value a named rule matches.

Each of them ends up in `skills.lock`, which is meant to be committed, or in the ledger, which keeps
it for good. Nothing is written and the value is not repeated. The tokens are assembled at run time.
"""

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest
from typer.testing import Result

from tests.supplychain.lock_write_support import (
    FIXTURES,
    Session,
    assert_refused_before_any_write,
)
from tests.supplychain.store_support import entry_dict, feed_text, skill_entry

CLEAN: Final = "skills/f01-clean"
REASON: Final = "stolen key"
FULL_WIDTH_OFFSET: Final = 0xFEE0


def _token() -> str:
    return "gh" + "p_" + "a1B2" * 9


def _add_session(tmp_path: Path, folder: str = CLEAN) -> Session:
    session = Session(tmp_path)
    shutil.copytree(FIXTURES / "f01-clean", session.cwd / folder)
    return session


def _assert_refused(session: Session, result: Result, label: str, token: str) -> None:
    assert_refused_before_any_write(session, result, "bad_usage")
    assert f"{label}: looks like a secret" in result.stderr
    assert token not in result.output
    assert session.terminal.writes == []
    assert not (session.cwd / ".yakiire").exists()


@pytest.mark.parametrize("folder", ["skills/{token}", "{token}/f01-clean"])
def test_add_refuses_a_folder_path_that_holds_a_token(tmp_path: Path, folder: str) -> None:
    token = _token()
    path = folder.format(token=token)
    session = _add_session(tmp_path, path)

    result = session.invoke("add", path, "--approve")

    _assert_refused(session, result, "PATH", token)


@pytest.mark.parametrize(
    ("option", "value", "label"),
    [
        ("--key", "skill:{token}@local", "--key"),
        ("--key", "skill:f01-clean@{token}", "--key"),
        ("--origin", "{token}", "--origin"),
        ("--source-url", "https://example.com/{token}", "--source-url"),
    ],
)
def test_add_refuses_a_token_in_an_option_the_lock_records(
    tmp_path: Path, option: str, value: str, label: str
) -> None:
    token = _token()
    session = _add_session(tmp_path)

    result = session.invoke("add", CLEAN, option, value.format(token=token), "--approve")

    _assert_refused(session, result, label, token)


@pytest.mark.parametrize(
    ("option", "extra"),
    [("--name", ("--kind", "skill")), ("--publisher", ()), ("--signer", ())],
)
def test_revoke_refuses_a_token_as_the_thing_to_revoke(
    tmp_path: Path, option: str, extra: tuple[str, ...]
) -> None:
    token = _token()
    session = Session(tmp_path)

    result = session.invoke("revoke", option, token, *extra, "--reason", REASON)

    _assert_refused(session, result, option, token)


def test_revoke_refuses_a_token_written_in_full_width_letters(tmp_path: Path) -> None:
    disguised = "".join(chr(ord(char) + FULL_WIDTH_OFFSET) for char in _token())
    session = Session(tmp_path)

    result = session.invoke("revoke", "--publisher", disguised, "--reason", REASON)

    _assert_refused(session, result, "--publisher", disguised)


@pytest.mark.parametrize(
    ("kind", "target"),
    [
        ("name", {"asset_kind": "skill", "name": "{token}"}),
        ("publisher", {"origin": "{token}"}),
        ("signer", {"identity": "{token}"}),
        ("id", {"origin": "evil-market"}),
    ],
)
def test_revoke_import_refuses_a_feed_with_a_token_in_an_entry(
    tmp_path: Path, kind: str, target: dict[str, str]
) -> None:
    token = _token()
    filled = {key: value.format(token=token) for key, value in target.items()}
    bad = (
        entry_dict("publisher", filled, id=token)
        if kind == "id"
        else entry_dict(kind, filled, id="entry-2")
    )
    session = Session(tmp_path)
    (session.cwd / "feed.json").write_text(
        feed_text(entries=[skill_entry(), bad]), encoding="utf-8"
    )

    result = session.invoke(
        "revoke", "--import", "feed.json", "--reason", REASON, "--emit-managed-settings"
    )

    _assert_refused(session, result, "--import", token)


def test_long_identities_that_are_no_secret_are_still_accepted(tmp_path: Path) -> None:
    signer = (
        "https://github.com/Example-Org/Skills.Repo/.github/workflows/Release9.yml@refs/tags/v1.2.3"
    )
    origin = "git:github.com/Example-Org/A9-very-long-marketplace-name-0123456789"
    session = _add_session(tmp_path)

    revoked = session.invoke("revoke", "--signer", signer, "--reason", REASON, "--json")
    added = session.invoke(
        "add",
        CLEAN,
        "--origin",
        origin,
        "--source-url",
        "https://example.com/org/repo",
        "--approve",
    )

    assert revoked.exit_code == 0, revoked.stderr
    assert json.loads(revoked.stdout)["value"] == signer
    assert added.exit_code == 0, added.stderr
    assert origin in session.lock_file.read_text(encoding="utf-8")


def _escaped(text: str) -> str:
    """`text` with every character written as a percent escape."""
    return "".join(f"%{ord(char):02X}" for char in text)


@pytest.mark.parametrize(
    "spell",
    [
        lambda token: token.replace("_", "%5F"),
        _escaped,
        lambda token: token.replace("_", "%255F"),
    ],
    ids=["one-character", "every-character", "escaped-twice"],
)
def test_add_refuses_a_token_written_with_percent_escapes(
    tmp_path: Path, spell: Callable[[str], str]
) -> None:
    token = _token()
    written = spell(token)
    session = _add_session(tmp_path)

    result = session.invoke(
        "add", CLEAN, "--source-url", f"https://example.com/{written}", "--approve"
    )

    _assert_refused(session, result, "--source-url", token)
    assert written not in result.output


def test_add_keeps_an_address_with_ordinary_percent_escapes_as_written(tmp_path: Path) -> None:
    address = "https://example.com/my%20skills/100%25/caf%C3%A9"
    session = _add_session(tmp_path)

    result = session.invoke("add", CLEAN, "--source-url", address, "--approve")

    assert result.exit_code == 0, result.output
    assert address in session.lock_file.read_text(encoding="utf-8")


def test_check_redacts_the_name_it_echoes(tmp_path: Path) -> None:
    token = _token()
    session = _add_session(tmp_path)

    result = session.invoke("check", CLEAN, "--as", token)

    assert "as: <redacted>" in result.stdout
    assert token not in result.output
