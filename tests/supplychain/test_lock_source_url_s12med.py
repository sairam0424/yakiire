"""Tranche T8, S12 stream-close read finding D-4: what `lock add --source-url` refuses.

`skills.lock` is meant to be committed, so an address that carries a user name and password, a query
or a fragment, or a scheme other than https, ssh or git is refused before anything is written, and
the refusal never repeats the address. The private `_checked_source_url` is called directly for the
accept and refuse tables; the command is driven through CliRunner for the wiring. The code under
test is imported inside the test bodies.
"""

import json
import shutil
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import pytest

from tests.supplychain.lock_write_support import (
    FIXTURES,
    Session,
    assert_refused_before_any_write,
)

if TYPE_CHECKING:
    from yakiire.security.models import ScanResult

DOMAIN: Final = "domain"
CLEAN_KEY: Final = "skill:f01-clean@local"
QUERY: Final = (
    "must not carry a query or a fragment: a token can hide there "
    "(skills.lock is meant to be committed)"
)
SCHEME: Final = "must start with https://, ssh:// or git://"
CREDENTIALS: Final = (
    "must not carry credentials in the address: a user name or password would be committed"
)

# (address, the problem of the first rule it breaks, a piece of it that must never be repeated)
REFUSED: Final = (
    ("https://x-access-token:TOKEN@github.com/o/r.git", CREDENTIALS, "TOKEN"),
    ("https://TOKEN@github.com/o/r", CREDENTIALS, "TOKEN"),
    ("HTTPS://user:SECRET@host/x", CREDENTIALS, "SECRET"),
    ("https://user:pa/ss@host/x", CREDENTIALS, "pa/ss"),
    ("https://host/x/SECRET@v1", CREDENTIALS, "SECRET"),
    ("git://u:SECRET@host/x", CREDENTIALS, "SECRET"),
    ("git://host/pa/SECRET@x", CREDENTIALS, "SECRET"),
    ("ssh://git:pw@host/x", CREDENTIALS, "pw"),
    ("ssh://git:pw@host", CREDENTIALS, "pw"),
    ("ssh://a@git:pw@host/x", CREDENTIALS, "pw"),
    ("user:tok@github.com/o/r", CREDENTIALS, "tok"),
    ("user:tok@github.com:o/r.git", CREDENTIALS, "tok"),
    ("from: bob@example.com", CREDENTIALS, "bob"),
    ("https://github.com/o/r?token=abc", QUERY, "abc"),
    ("https://github.com/o/r#SECRET", QUERY, "SECRET"),
    ("github.com/o/r?token=1", QUERY, "token=1"),
    ("http://u:SECRET@host/x?k=1", QUERY, "SECRET"),
    ("http://example.test/x", SCHEME, "example.test"),
    ("http://u:SECRET@host/x", SCHEME, "SECRET"),
    ("file:///tmp/x", SCHEME, "/tmp/x"),
    ("ftp://host/x", SCHEME, "host/x"),
    ("git+https://github.com/o/r.git", SCHEME, "github.com"),
    ("git+ssh://git@github.com/o/r.git", SCHEME, "github.com"),
    ("://SECRET@host/x", SCHEME, "SECRET"),
)

ACCEPTED: Final = (
    "https://example.test/skills",
    "https://github.com/org/repo.git",
    "HTTPS://Host/x",
    "ssh://git@github.com/org/repo.git",
    "ssh://git@host:2222/x",
    "ssh://git@host/org/repo@v2",
    "git://host/repo",
    "git@github.com:org/repo.git",
    "github.com/org/repo",
    "the folder a colleague sent",
)


# --- builders (copied from test_lock_cli_add.py) ------------------------------------------------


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


# --- the rule -----------------------------------------------------------------------------------


@pytest.mark.parametrize(("address", "problem", "secret"), REFUSED)
def test_an_address_that_may_hold_a_secret_is_refused_and_not_repeated(
    address: str, problem: str, secret: str
) -> None:
    from yakiire.supplychain.lock_add_cmd import _checked_source_url
    from yakiire.supplychain.lock_errors import BadUsage

    with pytest.raises(BadUsage) as caught:
        _checked_source_url(address)
    assert caught.value.reason == "bad_usage"
    assert str(caught.value) == f"--source-url: {problem}"
    assert secret not in str(caught.value)
    assert secret not in repr(caught.value)


@pytest.mark.parametrize("address", ACCEPTED)
def test_an_address_with_no_place_for_a_secret_is_returned_unchanged(address: str) -> None:
    from yakiire.supplychain.lock_add_cmd import _checked_source_url

    assert _checked_source_url(address) == address


# --- the command --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    [
        "https://x-access-token:SECRET@github.com/o/r.git",
        "https://github.com/o/r?token=SECRET",
        "https://github.com/o/r#SECRET",
        "http://example.test/SECRET",
    ],
)
def test_lock_add_refuses_the_address_before_the_scan_and_any_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, address: str
) -> None:
    session = _session(tmp_path)
    _skill(session)
    scans = _scans(monkeypatch)
    result = session.invoke(
        "add", "skills/f01-clean", "--tier", DOMAIN, "--scope", "project", "--source-url", address
    )
    assert_refused_before_any_write(session, result, "bad_usage")
    assert scans == []
    assert not (session.cwd / ".yakiire").exists()
    assert "SECRET" not in result.stderr + result.stdout


def test_a_refused_address_does_not_even_make_the_home(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    session.home = tmp_path / "absent-home"
    result = session.invoke(
        "add", "skills/f01-clean", "--tier", DOMAIN, "--source-url", "https://SECRET@host/x"
    )
    assert result.exit_code == 2, result.stderr
    assert "reason: bad_usage" in result.stderr.splitlines()
    assert not session.home.exists()


@pytest.mark.parametrize(
    "address",
    [
        "https://example.test/skills",
        "ssh://git@github.com/org/repo.git",
        "git@github.com:org/repo.git",
    ],
)
def test_an_accepted_address_is_stored_byte_for_byte(tmp_path: Path, address: str) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke("add", "skills/f01-clean", "--tier", DOMAIN, "--source-url", address)
    assert result.exit_code == 0, result.stderr
    locked = json.loads(session.lock_file.read_text(encoding="utf-8"))["entries"]
    assert locked[CLEAN_KEY]["source"]["url"] == address


def test_a_control_character_is_still_bad_text_because_it_is_checked_first(tmp_path: Path) -> None:
    session = _session(tmp_path)
    _skill(session)
    result = session.invoke(
        "add", "skills/f01-clean", "--tier", DOMAIN, "--source-url", "http://a\x1b[31mb?x"
    )
    assert_refused_before_any_write(session, result, "bad_text")
    assert "\x1b" not in result.stderr
