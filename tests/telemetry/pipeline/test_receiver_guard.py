"""S05 M2, unit W11-U1: the pure request guards (bind host, token files, bearer, Host, Origin).

Every expected status is written out from the S05 text, not read from the module under test. The
headers are `email.message.Message` objects, the class a standard-library server hands a handler, so
a repeated header and a name in another case behave as they do on the wire. Tokens are drawn at run
time and the scheme word is assembled, so the file holds nothing that looks like a secret.
"""

from __future__ import annotations

import hmac
import os
import re
import secrets
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from email.message import Message
from pathlib import Path

import pytest

from tests.telemetry.pipeline.support import isolate, runner
from yakiire.core.errors import ConfigError
from yakiire.telemetry import receiver_guard as guard
from yakiire.telemetry.cli_pipeline import pipeline_app

PORT = 4318
SCHEME = "Bear" + "er"
TOKEN = secrets.token_urlsafe(32).encode("ascii")
NAMES = ("collector.token", "api.token")


def headers(*pairs: tuple[str, str]) -> Message[str, str]:
    message: Message[str, str] = Message()
    for name, value in pairs:
        message[name] = value  # appends: a repeated name stays repeated
    return message


def authorization(value: str) -> Message[str, str]:
    return headers(("Authorization", value))


def refused_status(call: object) -> int:
    assert callable(call)
    with pytest.raises(guard.RequestRefused) as refusal:
        call()
    return refusal.value.status


@contextmanager
def umask(mask: int) -> Iterator[None]:
    previous = os.umask(mask)
    try:
        yield
    finally:
        os.umask(previous)


def private_file(path: Path, data: bytes, mode: int = 0o600) -> Path:
    path.write_bytes(data)
    path.chmod(mode)
    return path


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


# --- bind host ----------------------------------------------------------------------------------


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
def test_the_two_loopback_literals_bind_the_ipv4_loopback_address(host: str) -> None:
    assert guard.resolve_bind_host(host) == "127.0.0.1"


@pytest.mark.parametrize(
    "host",
    [
        "0.0.0.0",
        "::",
        "::1",
        "[::1]",
        "0",
        "0x0",
        "127.1",
        "127.0.0.2",
        "2130706433",
        "192.168.1.20",
        "10.0.0.5",
        "attacker.example",
        "localhost.",
        "LOCALHOST",
        " 127.0.0.1",
        "127.0.0.1\n",
        "",
    ],
)
def test_every_other_bind_host_is_a_config_error(host: str) -> None:
    with pytest.raises(ConfigError) as refusal:
        guard.resolve_bind_host(host)
    assert refusal.value.exit_code == 2


# --- token files --------------------------------------------------------------------------------


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("mask", [0o022, 0o000, 0o277])
def test_a_token_is_created_0600_in_a_0700_folder_under_any_umask(
    tmp_path: Path, name: str, mask: int
) -> None:
    folder = tmp_path / "state" / "telemetry"
    (tmp_path / "state").mkdir()
    with umask(mask):
        token = guard.load_or_create_token(folder, name)
    assert mode_of(folder) == 0o700
    assert mode_of(folder / name) == 0o600
    assert (folder / name).read_bytes() == token + b"\n"
    assert re.fullmatch(rb"[A-Za-z0-9_-]{43}", token)


def test_the_two_token_names_are_the_ingest_and_the_read_file() -> None:
    assert (guard.COLLECTOR_TOKEN_NAME, guard.API_TOKEN_NAME) == NAMES


def test_two_folders_get_two_different_tokens(tmp_path: Path) -> None:
    first = guard.load_or_create_token(tmp_path / "one", "api.token")
    second = guard.load_or_create_token(tmp_path / "two", "api.token")
    assert first != second


def test_creating_twice_never_overwrites(tmp_path: Path) -> None:
    first = guard.load_or_create_token(tmp_path, "api.token")
    before = (tmp_path / "api.token").stat()
    assert guard.load_or_create_token(tmp_path, "api.token") == first
    after = (tmp_path / "api.token").stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)


def test_a_bad_existing_file_is_refused_and_left_as_it_was(tmp_path: Path) -> None:
    target = private_file(tmp_path / "api.token", b"")
    with pytest.raises(ConfigError):
        guard.load_or_create_token(tmp_path, "api.token")
    assert target.read_bytes() == b""


def test_the_file_that_token_create_writes_loads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    isolate(tmp_path, monkeypatch)
    home = tmp_path / "state"
    created = runner.invoke(pipeline_app, ["token", "create", "--home", str(home)])
    assert created.exit_code == 0
    written = home / "telemetry" / guard.COLLECTOR_TOKEN_NAME
    assert guard.load_token(written) + b"\n" == written.read_bytes()


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\n",
        b"a" * 31,
        b"a" * 31 + b"\n",
        b"a" * 31 + b"\n\n",
        b"a" * 32 + b"\n\n",  # one newline is stripped, the other is not a token character
        b"a" * 40 + b"\r\n",
        b"a" * 20 + b" " + b"a" * 20,
        "é".encode() * 40,
        b"a" * 5000,
    ],
    ids=[
        "empty",
        "newline",
        "31",
        "31-newline",
        "31-two",
        "32-two",
        "crlf",
        "space",
        "non-ascii",
        "huge",
    ],
)
def test_a_token_file_with_bad_content_is_refused_without_repeating_it(
    tmp_path: Path, data: bytes
) -> None:
    with pytest.raises(ConfigError) as refusal:
        guard.load_token(private_file(tmp_path / "api.token", data))
    assert "aaaa" not in str(refusal.value)
    assert "api.token" in str(refusal.value)


@pytest.mark.parametrize("data", [b"a" * 32 + b"\n", b"a" * 32, b"b" * 64 + b"\n"])
def test_a_token_of_32_characters_or_more_loads_without_its_newline(
    tmp_path: Path, data: bytes
) -> None:
    loaded = guard.load_token(private_file(tmp_path / "api.token", data))
    assert loaded == data.rstrip(b"\n")


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660, 0o601])
def test_a_token_file_open_to_group_or_others_is_refused(tmp_path: Path, mode: int) -> None:
    target = private_file(tmp_path / "api.token", TOKEN + b"\n", mode)
    with pytest.raises(ConfigError, match="group or others"):
        guard.load_token(target)


def test_a_link_to_a_good_token_is_refused(tmp_path: Path) -> None:
    real = private_file(tmp_path / "real", TOKEN + b"\n")
    (tmp_path / "api.token").symlink_to(real)
    with pytest.raises(ConfigError):
        guard.load_token(tmp_path / "api.token")
    with pytest.raises(ConfigError):
        guard.load_or_create_token(tmp_path, "api.token")


def test_creating_through_a_dangling_link_writes_nothing(tmp_path: Path) -> None:
    (tmp_path / "api.token").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(ConfigError):
        guard.load_or_create_token(tmp_path, "api.token")
    assert not (tmp_path / "elsewhere").exists()


def test_a_missing_file_a_folder_and_a_pipe_are_refused(tmp_path: Path) -> None:
    (tmp_path / "folder").mkdir(mode=0o700)
    os.mkfifo(tmp_path / "pipe", 0o600)
    for name in ("missing", "folder", "pipe"):
        with pytest.raises(ConfigError):
            guard.load_token(tmp_path / name)


def test_a_token_that_cannot_be_written_leaves_no_half_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(fd: int, mode: int) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "fchmod", fail)
    with pytest.raises(ConfigError):
        guard.load_or_create_token(tmp_path, "api.token")
    assert not (tmp_path / "api.token").exists()


def test_a_folder_that_cannot_be_made_is_a_config_error(tmp_path: Path) -> None:
    private_file(tmp_path / "blocker", b"x")
    with pytest.raises(ConfigError):
        guard.load_or_create_token(tmp_path / "blocker" / "telemetry", "api.token")


def test_a_telemetry_folder_that_is_a_file_is_a_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        guard.load_or_create_token(private_file(tmp_path / "blocker", b"x"), "api.token")


@pytest.mark.parametrize(
    ("stop", "raised"),
    [(OSError("disk full"), ConfigError), (KeyboardInterrupt(), KeyboardInterrupt)],
)
def test_a_stop_between_create_and_write_leaves_nothing_behind(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stop: BaseException,
    raised: type[BaseException],
) -> None:
    def fail(fd: int, mode: int) -> None:
        raise stop

    monkeypatch.setattr(os, "fchmod", fail)
    with pytest.raises(raised):
        guard.load_or_create_token(tmp_path, "api.token")
    assert list(tmp_path.iterdir()) == []


def test_the_token_name_appears_only_when_the_file_is_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    final = tmp_path / "api.token"
    present: list[bool] = []
    real_fsync = os.fsync

    def fsync(fd: int) -> None:
        present.append(final.exists())
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    token = guard.load_or_create_token(tmp_path, "api.token")
    assert present == [False]
    assert list(tmp_path.iterdir()) == [final]
    assert (final.read_bytes(), mode_of(final)) == (token + b"\n", 0o600)


def test_a_token_that_appears_while_ours_is_written_is_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    final = tmp_path / "api.token"
    theirs = secrets.token_urlsafe(32).encode("ascii")

    def fsync(fd: int) -> None:
        private_file(final, theirs + b"\n")

    monkeypatch.setattr(os, "fsync", fsync)
    assert guard.load_or_create_token(tmp_path, "api.token") == theirs
    assert list(tmp_path.iterdir()) == [final]


def test_an_existing_token_loads_from_a_folder_that_takes_no_new_file(tmp_path: Path) -> None:
    folder = tmp_path / "telemetry"
    token = guard.load_or_create_token(folder, "api.token")
    folder.chmod(0o500)
    try:
        assert guard.load_or_create_token(folder, "api.token") == token
    finally:
        folder.chmod(0o700)


# --- bearer -------------------------------------------------------------------------------------


@pytest.mark.parametrize("scheme", [SCHEME, SCHEME.lower(), SCHEME.upper()])
def test_the_right_token_passes(scheme: str) -> None:
    guard.check_bearer(authorization(f"{scheme} {TOKEN.decode()}"), TOKEN)


@pytest.mark.parametrize(
    "value",
    [
        "",
        SCHEME,
        f"{SCHEME} ",
        TOKEN.decode(),
        f"Basic {TOKEN.decode()}",
        f"{SCHEME} {TOKEN.decode()[:-1]}",
        f"{SCHEME} {TOKEN.decode()}x",
        f"{SCHEME} {TOKEN.decode()} x",
        f"{SCHEME} " + "é" * 43,
        f"{SCHEME} " + chr(0xDCFF) * 43,
        f"{SCHEME} " + chr(0x4E00) * 43,
    ],
    ids=[
        "empty",
        "scheme-only",
        "no-credential",
        "no-scheme",
        "basic",
        "prefix",
        "longer",
        "two-words",
        "latin-1",
        "surrogate",
        "wide",
    ],
)
def test_anything_else_is_401_and_never_another_error(value: str) -> None:
    assert refused_status(lambda: guard.check_bearer(authorization(value), TOKEN)) == 401


def test_no_header_and_two_headers_are_401() -> None:
    good = ("Authorization", f"{SCHEME} {TOKEN.decode()}")
    assert refused_status(lambda: guard.check_bearer(headers(), TOKEN)) == 401
    assert refused_status(lambda: guard.check_bearer(headers(good, good), TOKEN)) == 401


def test_an_empty_expected_token_lets_nobody_in() -> None:
    assert refused_status(lambda: guard.check_bearer(authorization(f"{SCHEME} "), b"")) == 401


def test_a_token_anywhere_but_the_authorization_header_is_not_accepted() -> None:
    text = TOKEN.decode()
    elsewhere = headers(
        ("Referer", f"http://127.0.0.1:{PORT}/v1/logs?token={text}&access_token={text}"),
        ("Cookie", f"token={text}"),
        ("X-Api-Key", text),
        ("Proxy-Authorization", f"{SCHEME} {text}"),
    )
    assert refused_status(lambda: guard.check_bearer(elsewhere, TOKEN)) == 401


def test_the_credential_is_compared_as_bytes_with_compare_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[object, object]] = []

    def never_equal(first: object, second: object) -> bool:
        seen.append((first, second))
        return False

    monkeypatch.setattr(hmac, "compare_digest", never_equal)
    good = authorization(f"{SCHEME} {TOKEN.decode()}")
    assert refused_status(lambda: guard.check_bearer(good, TOKEN)) == 401
    assert seen == [(TOKEN, TOKEN)]


# --- Host, Origin, Sec-Fetch-Site ---------------------------------------------------------------


@pytest.mark.parametrize("host", [f"127.0.0.1:{PORT}", f"localhost:{PORT}"])
def test_the_two_loopback_hosts_with_the_bound_port_pass(host: str) -> None:
    guard.check_caller(headers(("Host", host)), PORT)
    guard.check_caller(headers(("host", f" {host}\t")), PORT)


@pytest.mark.parametrize(
    "host",
    [
        f"0.0.0.0:{PORT}",
        f"attacker.example:{PORT}",
        f"127.0.0.1.attacker.example:{PORT}",
        f"localhost.:{PORT}",
        f"[::1]:{PORT}",
        f"127.0.0.1:{PORT + 1}",
        "127.0.0.1",
        "localhost",
        f"user@127.0.0.1:{PORT}",
        f"127.0.0.1:{PORT}@attacker.example",
        f"127.0.0.1:{PORT}, attacker.example",
        "",
    ],
)
def test_any_other_host_is_403(host: str) -> None:
    assert refused_status(lambda: guard.check_caller(headers(("Host", host)), PORT)) == 403


def test_a_missing_or_repeated_host_is_400() -> None:
    good = ("Host", f"127.0.0.1:{PORT}")
    assert refused_status(lambda: guard.check_caller(headers(), PORT)) == 400
    assert refused_status(lambda: guard.check_caller(headers(good, good), PORT)) == 400


@pytest.mark.parametrize(
    "extra",
    [
        ("Origin", "null"),
        ("Origin", ""),
        ("Origin", f"http://127.0.0.1:{PORT}"),
        ("origin", "https://attacker.example"),
        ("Sec-Fetch-Site", "cross-site"),
        ("sec-fetch-site", "Cross-Site"),
        ("Sec-Fetch-Site", "same-origin, cross-site"),
    ],
)
def test_a_browser_request_from_elsewhere_is_403(extra: tuple[str, str]) -> None:
    request = headers(("Host", f"127.0.0.1:{PORT}"), extra)
    assert refused_status(lambda: guard.check_caller(request, PORT)) == 403


@pytest.mark.parametrize("site", ["same-origin", "none", "same-site"])
def test_a_fetch_site_that_is_not_cross_site_passes(site: str) -> None:
    guard.check_caller(headers(("Host", f"localhost:{PORT}"), ("Sec-Fetch-Site", site)), PORT)


# --- media type ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value", ["application/json", "application/json; charset=utf-8", " Application/JSON ;x=1"]
)
def test_json_passes_with_any_parameters(value: str) -> None:
    guard.check_media_type(headers(("Content-Type", value)))


@pytest.mark.parametrize(
    "values",
    [
        (),
        ("",),
        ("text/plain",),
        ("application/x-protobuf",),
        ("application/jsonl",),
        ("multipart/form-data; type=application/json",),
        ("application/json", "application/json"),
    ],
)
def test_any_other_media_type_is_415(values: tuple[str, ...]) -> None:
    request = headers(*(("Content-Type", value) for value in values))
    assert refused_status(lambda: guard.check_media_type(request)) == 415
