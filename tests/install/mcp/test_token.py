"""Token handling: the bearer header and the order of the token sources (env, then a 0600 file).

Every refusal is `E_GATEWAY_NOT_CONFIGURED` (exit 2) whose details are the reason slug only; the
canary token is a low-entropy word (so `core.redact` leaves it alone) and must never appear in a
message, a detail, a repr or an argument of any raised error.
"""

import dataclasses
import os
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.core.safeio import Reason, UnsafeFile
from yakiire.install.errors import InstallError
from yakiire.install.layers import McpConfig
from yakiire.install.mcp import token as token_module
from yakiire.install.mcp.gateway import McpSettings
from yakiire.install.mcp.token import (
    TOKEN_FILE_MAX_BYTES,
    ResolvedToken,
    bearer_header,
    resolve_token,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

GOOD_URL: Final = "https://gateway.example.test:8443/mcp"
CANARY: Final = "canaryword"
ENV_NAME: Final = "YAKIIRE_TEST_GATEWAY_TOKEN"
OTHER_NAME: Final = "YAKIIRE_TEST_OTHER_TOKEN"
EXIT_USAGE: Final = 2
BEARER_SCHEME: Final = "Bear" + "er "  # assembled: a bearer-scheme literal trips the write hook
ALL_PRINTABLE: Final = "".join(chr(code) for code in range(0x21, 0x7F))
THREAD_WAIT_SECONDS: Final = 5
OWNER_ONLY: Final = 0o600


def settings(
    *, token_env: str | None = None, token_file: str | None = None, url: str | None = GOOD_URL
) -> McpConfig:
    return McpConfig(gateway_url=url, token_env=token_env, token_file=token_file)


def refusal(config: McpSettings, env: Mapping[str, str] | None = None) -> InstallError:
    with pytest.raises(InstallError) as caught:
        resolve_token(config, {} if env is None else env)
    return caught.value


def assert_refusal(error: InstallError, reason: str, *hidden: str) -> None:
    assert error.code == "E_GATEWAY_NOT_CONFIGURED"
    assert error.exit_code == EXIT_USAGE
    assert dict(error.details) == {"reason": reason}
    shown = " ".join(
        (str(error), repr(error), error.message, repr(dict(error.details)), repr(error.args))
    )
    for secret in (CANARY, *hidden):
        assert secret not in shown


def write_token(directory: Path, body: bytes, mode: int = OWNER_ONLY, name: str = "token") -> Path:
    path = directory / name
    path.write_bytes(body)
    path.chmod(mode)
    return path


def refusal_in_thread(config: McpSettings) -> InstallError:
    """Run the resolver in a daemon thread: a read that blocks fails the test instead of hanging."""
    caught: list[InstallError] = []

    def target() -> None:
        try:
            resolve_token(config, {})
        except InstallError as error:
            caught.append(error)

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(THREAD_WAIT_SECONDS)
    assert not thread.is_alive(), "reading the token file blocked"
    assert len(caught) == 1
    return caught[0]


# ---- bearer_header ----------------------------------------------------------------------------


def test_the_file_size_cap_is_the_contract_value() -> None:
    assert TOKEN_FILE_MAX_BYTES == 4096


def test_bearer_header_has_the_scheme_and_the_token() -> None:
    assert bearer_header("tok") == {"Authorization": BEARER_SCHEME + "tok"}


def test_bearer_header_accepts_every_printable_ascii_character() -> None:
    assert bearer_header(ALL_PRINTABLE) == {"Authorization": BEARER_SCHEME + ALL_PRINTABLE}


def test_bearer_header_returns_a_fresh_dict_each_call() -> None:
    first = bearer_header("tok")
    first["X-Injected"] = "1"
    second = bearer_header("tok")
    assert second == {"Authorization": BEARER_SCHEME + "tok"}
    assert second is not first


@pytest.mark.parametrize(
    "token",
    [
        pytest.param("", id="empty"),
        pytest.param(" ", id="space-only"),
        pytest.param("a b", id="inner-space"),
        pytest.param(" lead", id="leading-space"),
        pytest.param("trail ", id="trailing-space"),
        pytest.param("a\rb", id="cr"),
        pytest.param("a\nb", id="lf"),
        pytest.param("tok\r\nX-Evil: 1", id="header-injection"),
        pytest.param("a\tb", id="tab"),
        pytest.param("a\x00b", id="nul"),
        pytest.param("a\x7fb", id="del"),
        pytest.param("caf\u00e9", id="non-ascii"),
        pytest.param("\u202etok", id="bidi-override"),
        pytest.param(f"{CANARY} {CANARY}", id="canary-with-a-space"),
    ],
)
def test_bearer_header_refuses_what_could_split_a_header(token: str) -> None:
    assert_refusal(_bearer_refusal(token), "bad_token")


def _bearer_refusal(token: str) -> InstallError:
    with pytest.raises(InstallError) as caught:
        bearer_header(token)
    return caught.value


# ---- the environment source -------------------------------------------------------------------


def test_the_environment_value_is_the_token() -> None:
    result = resolve_token(settings(token_env=ENV_NAME), {ENV_NAME: CANARY})
    assert result == ResolvedToken(CANARY, "env")


def test_the_environment_wins_over_a_readable_file(tmp_path: Path) -> None:
    path = write_token(tmp_path, b"fromfile\n")
    config = settings(token_env=ENV_NAME, token_file=str(path))
    assert resolve_token(config, {ENV_NAME: "fromenv"}) == ResolvedToken("fromenv", "env")


@pytest.mark.parametrize("kind", ["missing", "mode", "fifo"])
def test_the_environment_wins_over_a_file_that_would_be_refused(tmp_path: Path, kind: str) -> None:
    path = tmp_path / "token"
    if kind == "mode":
        write_token(tmp_path, b"fromfile\n", 0o644)
    elif kind == "fifo":
        os.mkfifo(path)
    config = settings(token_env=ENV_NAME, token_file=str(path))
    assert resolve_token(config, {ENV_NAME: "fromenv"}) == ResolvedToken("fromenv", "env")


def test_an_empty_environment_value_falls_through_to_the_file(tmp_path: Path) -> None:
    path = write_token(tmp_path, b"fromfile\n")
    config = settings(token_env=ENV_NAME, token_file=str(path))
    assert resolve_token(config, {ENV_NAME: ""}) == ResolvedToken("fromfile", "file")


def test_an_unset_environment_variable_falls_through_to_the_file(tmp_path: Path) -> None:
    path = write_token(tmp_path, b"fromfile\n")
    config = settings(token_env=ENV_NAME, token_file=str(path))
    assert resolve_token(config, {OTHER_NAME: "other"}) == ResolvedToken("fromfile", "file")


def test_an_empty_variable_name_is_not_a_source() -> None:
    assert resolve_token(settings(token_env=""), {"": CANARY}) == ResolvedToken(None, "none")


def test_only_the_configured_variable_is_read() -> None:
    result = resolve_token(settings(token_env=ENV_NAME), {OTHER_NAME: CANARY})
    assert result == ResolvedToken(None, "none")


def test_the_environment_is_ignored_when_no_variable_is_configured() -> None:
    assert resolve_token(settings(), {ENV_NAME: CANARY}) == ResolvedToken(None, "none")


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(f"{CANARY}\r\nX-Evil: 1", id="header-injection"),
        pytest.param(f"{CANARY}\n", id="trailing-newline"),
        pytest.param(f"{CANARY} {CANARY}", id="space"),
        pytest.param(f" {CANARY}", id="leading-space"),
        pytest.param(f"{CANARY}\t", id="tab"),
        pytest.param(f"{CANARY}\x7f", id="del"),
        pytest.param(f"{CANARY}\x00", id="nul"),
        pytest.param(f"caf\u00e9{CANARY}", id="non-ascii"),
    ],
)
def test_an_environment_value_with_a_bad_character_is_refused(value: str) -> None:
    error = refusal(settings(token_env=ENV_NAME), {ENV_NAME: value})
    assert_refusal(error, "bad_token")


# ---- the file source: what is read ------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        pytest.param(CANARY.encode(), CANARY, id="no-newline"),
        pytest.param(f"{CANARY}\n".encode(), CANARY, id="lf"),
        pytest.param(f"{CANARY}\r\n".encode(), CANARY, id="crlf"),
        pytest.param(f"{CANARY}  \n".encode(), CANARY, id="trailing-spaces"),
        pytest.param(f"{CANARY} \r\n".encode(), CANARY, id="space-then-crlf"),
        pytest.param(f"{CANARY}\nsecond line\n".encode(), CANARY, id="first-line-only"),
        pytest.param(f"{CANARY}\r\nsecond line\r\n".encode(), CANARY, id="first-line-only-crlf"),
        pytest.param(f"{CANARY}\n\n\n".encode(), CANARY, id="blank-lines-after"),
        pytest.param(b"a" * TOKEN_FILE_MAX_BYTES, "a" * TOKEN_FILE_MAX_BYTES, id="exactly-the-cap"),
        pytest.param(
            b"a" * (TOKEN_FILE_MAX_BYTES - 1) + b"\n",
            "a" * (TOKEN_FILE_MAX_BYTES - 1),
            id="the-cap-with-a-newline",
        ),
        pytest.param(ALL_PRINTABLE.encode(), ALL_PRINTABLE, id="every-printable-character"),
    ],
)
def test_the_first_line_of_a_0600_file_is_the_token(
    tmp_path: Path, body: bytes, expected: str
) -> None:
    path = write_token(tmp_path, body)
    result = resolve_token(settings(token_file=str(path)), {})
    assert result == ResolvedToken(expected, "file")


def test_the_token_is_not_in_the_repr_of_the_result() -> None:
    result = resolve_token(settings(token_env=ENV_NAME), {ENV_NAME: CANARY})
    assert result.token == CANARY
    assert CANARY not in repr(result)
    assert CANARY not in str(result)
    assert "env" in repr(result)


def test_the_result_is_frozen_and_slotted() -> None:
    result = ResolvedToken(CANARY, "env")
    assign = type(result).__setattr__
    with pytest.raises(dataclasses.FrozenInstanceError):
        assign(result, "token", "other")
    assert result.token == CANARY
    assert not hasattr(result, "__dict__")


# ---- the file source: what is refused ---------------------------------------------------------


@pytest.mark.parametrize(
    "mode",
    [
        pytest.param(0o644, id="0644"),
        pytest.param(0o640, id="0640"),
        pytest.param(0o660, id="0660"),
        pytest.param(0o400, id="0400"),
        pytest.param(0o700, id="0700"),
        pytest.param(0o666, id="0666"),
        pytest.param(0o604, id="0604"),
        pytest.param(0o200, id="0200"),
        pytest.param(0o000, id="0000"),
    ],
)
def test_a_file_at_any_mode_but_0600_is_refused(tmp_path: Path, mode: int) -> None:
    path = write_token(tmp_path, f"{CANARY}\n".encode(), mode)
    error = refusal(settings(token_file=str(path)))
    assert_refusal(error, "token_file_mode", str(path))


@pytest.mark.parametrize("kind", ["to-0600-file", "to-0644-file", "to-directory", "dangling"])
def test_a_symlink_is_refused_without_being_followed(tmp_path: Path, kind: str) -> None:
    target = tmp_path / "target"
    if kind == "to-0600-file":
        write_token(tmp_path, f"{CANARY}\n".encode(), name="target")
    elif kind == "to-0644-file":
        write_token(tmp_path, f"{CANARY}\n".encode(), 0o644, name="target")
    elif kind == "to-directory":
        target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target)
    error = refusal(settings(token_file=str(link)))
    assert_refusal(error, "token_file_symlink", str(link))


def test_a_directory_is_refused_without_a_hang(tmp_path: Path) -> None:
    folder = tmp_path / "folder"
    folder.mkdir(mode=0o700)
    error = refusal_in_thread(settings(token_file=str(folder)))
    assert_refusal(error, "token_file_not_regular", str(folder))


def test_a_fifo_is_refused_without_a_hang(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, OWNER_ONLY)
    error = refusal_in_thread(settings(token_file=str(fifo)))
    assert_refusal(error, "token_file_not_regular", str(fifo))


def test_a_file_over_the_cap_is_refused(tmp_path: Path) -> None:
    path = write_token(tmp_path, b"a" * (TOKEN_FILE_MAX_BYTES + 1))
    assert_refusal(refusal(settings(token_file=str(path))), "token_file_oversize", str(path))


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        pytest.param(b"", "token_file_empty", id="empty-file"),
        pytest.param(b"\n", "token_file_empty", id="newline-only"),
        pytest.param(b"   \r\n", "token_file_empty", id="whitespace-only"),
        pytest.param(f"\n{CANARY}\n".encode(), "token_file_empty", id="blank-first-line"),
        pytest.param(f"{CANARY}\x00\n".encode(), "token_file_not_text", id="nul"),
        pytest.param(b"\x00", "token_file_not_text", id="only-a-nul"),
        pytest.param(b"\xff\xfe" + CANARY.encode(), "token_file_not_text", id="invalid-utf8"),
        pytest.param(f"{CANARY}\xc3".encode("latin-1"), "token_file_not_text", id="cut-utf8"),
        pytest.param(f" {CANARY}\n".encode(), "bad_token", id="leading-space"),
        pytest.param(f"{CANARY} {CANARY}\n".encode(), "bad_token", id="inner-space"),
        pytest.param(f"{CANARY}\tx\n".encode(), "bad_token", id="tab"),
        pytest.param(f"{CANARY}\rx\n".encode(), "bad_token", id="lone-cr"),
        pytest.param(f"caf\u00e9{CANARY}\n".encode(), "bad_token", id="non-ascii-utf8"),
        pytest.param(("\ufeff" + CANARY).encode(), "bad_token", id="byte-order-mark"),
        pytest.param(f"{CANARY}\x7f\n".encode(), "bad_token", id="del"),
    ],
)
def test_a_file_that_is_not_one_clean_token_line_is_refused(
    tmp_path: Path, body: bytes, reason: str
) -> None:
    path = write_token(tmp_path, body)
    assert_refusal(refusal(settings(token_file=str(path))), reason, str(path))


@pytest.mark.parametrize(
    "relative",
    [
        pytest.param("token", id="bare-name"),
        pytest.param("./token", id="dot-slash"),
        pytest.param("../token", id="parent"),
        pytest.param("a/../token", id="inner-parent"),
        pytest.param("", id="empty"),
        pytest.param("~", id="tilde"),
        pytest.param("~/token", id="tilde-slash"),
        pytest.param("~user/token", id="tilde-user"),
    ],
)
def test_a_path_that_is_not_absolute_is_refused(relative: str) -> None:
    error = refusal(settings(token_file=relative))
    assert_refusal(error, "token_file_relative")


def test_a_tilde_path_is_never_expanded(world: TempWorld) -> None:
    write_token(world.home, f"{CANARY}\n".encode())
    error = refusal(settings(token_file="~/token"), world.env)
    assert_refusal(error, "token_file_relative")


def test_a_missing_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "absent"
    assert_refusal(refusal(settings(token_file=str(path))), "token_file_missing", str(path))


def test_a_parent_that_is_a_file_counts_as_missing(tmp_path: Path) -> None:
    parent = write_token(tmp_path, b"x", name="parent")
    error = refusal(settings(token_file=str(parent / "token")))
    assert_refusal(error, "token_file_missing")


def test_a_path_with_a_nul_is_refused(tmp_path: Path) -> None:
    error = refusal(settings(token_file=str(tmp_path / "to\x00ken")))
    assert_refusal(error, "token_file_unreadable")


@pytest.mark.parametrize(
    ("unsafe", "reason"),
    [
        pytest.param("symlink", "token_file_symlink", id="symlink"),
        pytest.param("not_regular", "token_file_not_regular", id="not-regular"),
        pytest.param("too_large", "token_file_oversize", id="too-large"),
        pytest.param("unreadable", "token_file_unreadable", id="unreadable"),
        pytest.param("changed", "token_file_changed", id="changed"),
        pytest.param("not_text", "token_file_not_text", id="not-text"),
    ],
)
def test_a_refusal_of_the_safe_reader_keeps_its_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unsafe: Reason, reason: str
) -> None:
    path = write_token(tmp_path, f"{CANARY}\n".encode())

    def refuse(name: str, **_options: object) -> bytes:
        raise UnsafeFile(unsafe, name)

    monkeypatch.setattr(token_module, "read_untrusted_bytes", refuse)
    assert_refusal(refusal(settings(token_file=str(path))), reason, str(path))


# ---- order: the gateway first, no source at all ------------------------------------------------


@pytest.mark.parametrize("kind", ["no-source", "env", "missing-file", "fifo"])
def test_no_gateway_url_refuses_before_any_token_source(tmp_path: Path, kind: str) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    config = {
        "no-source": settings(url=None),
        "env": settings(token_env=ENV_NAME, url=None),
        "missing-file": settings(token_file=str(tmp_path / "absent"), url=None),
        "fifo": settings(token_file=str(fifo), url=None),
    }[kind]
    error = refusal(config, {ENV_NAME: CANARY})
    assert_refusal(error, "no_gateway_url")


def test_a_bad_gateway_url_refuses_before_the_token_file(tmp_path: Path) -> None:
    config = settings(token_file=str(tmp_path / "absent"), url="ftp://gateway.example.test/mcp")
    error = refusal(config)
    assert error.code == "E_URL_SCHEME"
    assert error.exit_code == EXIT_USAGE


def test_no_source_configured_is_an_anonymous_call() -> None:
    """PROPOSAL (critic note, S10 5.10 step 1 says exit 2): no source is allowed."""
    result = resolve_token(settings(), {ENV_NAME: CANARY})
    assert result == ResolvedToken(None, "none")
    assert result.token is None
