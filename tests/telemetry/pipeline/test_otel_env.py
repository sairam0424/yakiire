"""S05 pipeline M3, unit U1: the `otel-env` shell renderer and the endpoint rules.

Every expected line is written out below from the frozen contract (section U1), not read back
from the module under test. The scheme word of the authorization header is assembled at run time
so that the test source never holds a bearer literal. A test module outside the four judge-guard
families: no guard module is imported.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

import pytest

from tests.telemetry.pipeline import support
from yakiire.telemetry import otel_env

AUTH_SCHEME: Final = "Bear" + "er"
TOKEN_VAR: Final = "YAKIIRE_TELEMETRY_TOKEN"
SENTINEL: Final = "sentinel-token-value-5c1e7a90d2"
LOOPBACK: Final = "http://127.0.0.1:4318"
REMOTE: Final = "https://collector.example.com:4318"

LOOPBACK_TEAMLESS: Final = (
    "export CLAUDE_CODE_ENABLE_TELEMETRY=1\n"
    "export OTEL_METRICS_EXPORTER=otlp\n"
    "export OTEL_LOGS_EXPORTER=otlp\n"
    "export OTEL_EXPORTER_OTLP_PROTOCOL=http/json\n"
    "export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318\n"
    'export OTEL_RESOURCE_ATTRIBUTES="enduser.id=ur-7"\n'
    "export OTEL_METRICS_INCLUDE_ACCOUNT_UUID=false\n"
)
LOOPBACK_TEAM: Final = LOOPBACK_TEAMLESS.replace(
    'enduser.id=ur-7"', 'enduser.id=ur-7,yakiire.team=platform"'
)
HEADLESS_LINE: Final = "export CLAUDE_CODE_OTEL_SHUTDOWN_TIMEOUT_MS=5000\n"
REMOTE_LINES: Final = (
    "export CLAUDE_CODE_ENABLE_TELEMETRY=1\n"
    "export OTEL_METRICS_EXPORTER=otlp\n"
    "export OTEL_LOGS_EXPORTER=otlp\n"
    "export OTEL_EXPORTER_OTLP_PROTOCOL=http/json\n"
    "export OTEL_EXPORTER_OTLP_ENDPOINT=https://collector.example.com:4318\n"
    f'export OTEL_EXPORTER_OTLP_HEADERS="Authorization={AUTH_SCHEME} ${{{TOKEN_VAR}}}"\n'
    'export OTEL_RESOURCE_ATTRIBUTES="enduser.id=ur-7,yakiire.team=platform"\n'
    "export OTEL_METRICS_INCLUDE_ACCOUNT_UUID=false\n"
)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)


def shell(
    endpoint: str = LOOPBACK,
    user_ref: str = "ur-7",
    team: str | None = None,
    headless: bool = False,
) -> str:
    return otel_env.render(
        "shell", endpoint=endpoint, user_ref=user_ref, team=team, headless=headless
    )


def test_default_endpoint_is_the_loopback_port_of_the_receiver() -> None:
    assert otel_env.DEFAULT_ENDPOINT == LOOPBACK


def test_format_constants_match_the_contract() -> None:
    assert otel_env.FORMATS == ("shell", "settings-env", "managed")
    assert otel_env.DEFERRED_FORMATS == ("settings-env", "managed")


def test_loopback_without_team_is_exactly_seven_lines() -> None:
    text = shell()
    assert text == LOOPBACK_TEAMLESS
    assert len(text.splitlines()) == 7


def test_loopback_with_team_adds_the_team_to_the_resource_attributes() -> None:
    assert shell(team="platform") == LOOPBACK_TEAM


def test_the_default_endpoint_renders_the_loopback_text() -> None:
    assert shell(otel_env.DEFAULT_ENDPOINT) == LOOPBACK_TEAMLESS


def test_headless_adds_the_shutdown_timeout_as_the_last_line() -> None:
    text = shell(headless=True)
    assert text == LOOPBACK_TEAMLESS + HEADLESS_LINE
    assert text.splitlines()[-1] == "export CLAUDE_CODE_OTEL_SHUTDOWN_TIMEOUT_MS=5000"


def test_remote_endpoint_adds_the_headers_reference_right_after_the_endpoint() -> None:
    text = shell(REMOTE, team="platform")
    assert text == REMOTE_LINES
    lines = text.splitlines()
    endpoint_at = lines.index(
        "export OTEL_EXPORTER_OTLP_ENDPOINT=https://collector.example.com:4318"
    )
    assert lines[endpoint_at + 1].startswith("export OTEL_EXPORTER_OTLP_HEADERS=")


def test_remote_headless_keeps_the_headers_line_and_ends_with_the_timeout() -> None:
    text = shell(REMOTE, team="platform", headless=True)
    assert text == REMOTE_LINES + HEADLESS_LINE


def test_a_token_in_the_environment_never_reaches_the_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(TOKEN_VAR, SENTINEL)
    for endpoint in (LOOPBACK, REMOTE):
        text = shell(endpoint, team="platform", headless=True)
        assert SENTINEL not in text
    assert "${" + TOKEN_VAR + "}" in shell(REMOTE)
    assert "${" + TOKEN_VAR + "}" not in shell(LOOPBACK)


def test_the_headers_line_holds_a_reference_and_no_literal_secret() -> None:
    header = next(line for line in shell(REMOTE).splitlines() if "OTLP_HEADERS" in line)
    assert (
        header
        == f'export OTEL_EXPORTER_OTLP_HEADERS="Authorization={AUTH_SCHEME} ${{{TOKEN_VAR}}}"'
    )


TABLE_ENDPOINTS: Final = (
    LOOPBACK,
    "http://localhost:4318",
    "https://[::1]:4318",
    REMOTE,
    "https://10.0.0.1",
    "https://0.0.0.0:4318",
)


@pytest.mark.parametrize("endpoint", TABLE_ENDPOINTS)
@pytest.mark.parametrize("headless", [False, True])
@pytest.mark.parametrize("team", [None, "platform"])
def test_no_content_leaking_flag_is_ever_rendered(
    endpoint: str, headless: bool, team: str | None
) -> None:
    text = shell(endpoint, team=team, headless=headless)
    assert "OTEL_LOG_" not in text
    assert "export OTEL_METRICS_INCLUDE_ACCOUNT_UUID=false\n" in text
    assert "export OTEL_EXPORTER_OTLP_PROTOCOL=http/json\n" in text


@pytest.mark.parametrize(
    ("endpoint", "expected"),
    [
        ("http://127.0.0.1:4318", True),
        ("http://127.9.9.9", True),
        ("http://localhost", True),
        ("http://LOCALHOST:4318", True),
        ("http://[::1]:4318", True),
        ("https://127.0.0.1:4318", True),
        ("https://localhost:4318", True),
        ("http://0.0.0.0:4318", False),
        ("http://localhost.evil.com", False),
        ("http://127.0.0.1.evil.com", False),
        ("http://10.0.0.1", False),
        ("https://collector.example.com", False),
        ("http://[2001:db8::1]:4318", False),
    ],
)
def test_loopback_table(endpoint: str, expected: bool) -> None:
    assert otel_env.is_loopback(endpoint) is expected


@pytest.mark.parametrize("endpoint", ["https://127.0.0.1.evil.com", "https://localhost.evil.com"])
def test_a_lookalike_loopback_name_gets_the_headers_line(endpoint: str) -> None:
    assert "OTEL_EXPORTER_OTLP_HEADERS" in shell(endpoint)


def test_is_loopback_normalises_first_and_refuses_an_unsafe_endpoint() -> None:
    assert otel_env.is_loopback("http://localhost:4318/") is True
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.is_loopback("http://u:p@localhost")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("http://127.0.0.1:4318/", "http://127.0.0.1:4318"),
        ("http://127.0.0.1:4318", "http://127.0.0.1:4318"),
        ("https://collector.example.com/", "https://collector.example.com"),
        ("http://[::1]:4318/", "http://[::1]:4318"),
        ("http://localhost", "http://localhost"),
        ("http://127.0.0.1:65535", "http://127.0.0.1:65535"),
        ("http://127.0.0.1:1", "http://127.0.0.1:1"),
    ],
)
def test_normalize_endpoint_strips_one_trailing_slash(raw: str, expected: str) -> None:
    assert otel_env.normalize_endpoint(raw) == expected


def test_a_trailing_slash_never_reaches_the_rendered_endpoint_line() -> None:
    text = shell("http://127.0.0.1:4318/")
    assert "export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318\n" in text
    assert "4318/" not in text


@pytest.mark.parametrize("fmt", ["settings-env", "managed"])
def test_deferred_formats_raise_and_emit_nothing(fmt: str) -> None:
    assert fmt in otel_env.DEFERRED_FORMATS
    with pytest.raises(otel_env.FormatDeferred) as caught:
        otel_env.render(fmt, endpoint=LOOPBACK, user_ref="ur-7", team=None)
    assert fmt in str(caught.value)
    assert "S05-13" in str(caught.value)
    assert isinstance(caught.value, otel_env.OtelEnvError)


@pytest.mark.parametrize("fmt", ["", "SHELL", "json", "shell ", "settings_env"])
def test_an_unknown_format_raises_otel_env_error_and_not_format_deferred(fmt: str) -> None:
    with pytest.raises(otel_env.OtelEnvError, match="unknown format") as caught:
        otel_env.render(fmt, endpoint=LOOPBACK, user_ref="ur-7", team=None)
    assert not isinstance(caught.value, otel_env.FormatDeferred)


def test_env_pairs_are_ordered_raw_and_hold_no_headers_pair() -> None:
    pairs = otel_env.env_pairs(endpoint=REMOTE, user_ref="ur-7", team="platform")
    assert pairs == (
        ("CLAUDE_CODE_ENABLE_TELEMETRY", "1"),
        ("OTEL_METRICS_EXPORTER", "otlp"),
        ("OTEL_LOGS_EXPORTER", "otlp"),
        ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/json"),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector.example.com:4318"),
        ("OTEL_RESOURCE_ATTRIBUTES", "enduser.id=ur-7,yakiire.team=platform"),
        ("OTEL_METRICS_INCLUDE_ACCOUNT_UUID", "false"),
    )
    assert all("HEADERS" not in key for key, _ in pairs)


def test_env_pairs_headless_adds_the_timeout_last_and_a_missing_team_is_dropped() -> None:
    pairs = otel_env.env_pairs(endpoint=LOOPBACK, user_ref="ur-7", team=None, headless=True)
    assert pairs[-1] == ("CLAUDE_CODE_OTEL_SHUTDOWN_TIMEOUT_MS", "5000")
    assert dict(pairs)["OTEL_RESOURCE_ATTRIBUTES"] == "enduser.id=ur-7"
    assert len(pairs) == 8


def test_env_pairs_validate_their_inputs() -> None:
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.env_pairs(endpoint="http://u@h", user_ref="ur-7", team=None)
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.env_pairs(endpoint=LOOPBACK, user_ref="a;b", team=None)
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.env_pairs(endpoint=LOOPBACK, user_ref="ur-7", team="a b")


@pytest.mark.parametrize("value", ["a", "ur-7", "A.b_c-d", "0abc", "x" * 64])
def test_labels_that_are_accepted_come_back_unchanged(value: str) -> None:
    assert otel_env.validate_user_ref(value) == value
    assert otel_env.validate_team(value) == value
