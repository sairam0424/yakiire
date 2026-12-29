"""`otel-env` over plain http: the rendered endpoint names this machine's receiver, or nothing.

The receiver binds 127.0.0.1. A plain-http `localhost` endpoint is rendered as that address; the
IPv6 loopback and every other host over plain http are refused; https endpoints are rendered as
given. Every expected text is written out here, not read back from the renderer.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

import pytest

from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from yakiire.telemetry import otel_env, receiver_guard

EXIT_OK: Final = 0
EXIT_USAGE: Final = 2
SENTINEL: Final = "-".join(("sentinel", "collector", "token", "7d41"))
ENDPOINT_PREFIX: Final = "export OTEL_EXPORTER_OTLP_ENDPOINT="
HEADERS_KEY: Final = "OTEL_EXPORTER_OTLP_HEADERS"

IPV6_LOOPBACK: Final = (
    "http://[::1]",
    "http://[::1]:4318",
    "http://[::1]:4318/",
    "http://[0:0:0:0:0:0:0:1]:4318",
    "http://[::ffff:127.0.0.1]:4318",
)
NOT_THIS_MACHINE: Final = (
    "http://collector.example.com:4318",
    "http://10.0.0.1",
    "http://192.168.1.20:4318",
    "http://0.0.0.0:4318",
    "http://[2001:db8::1]:4318",
    "http://localhost.evil.com",
    "http://127.0.0.1.evil.com",
    "http://sub.localhost:4318",
)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)


def shell(endpoint: str) -> str:
    return otel_env.render("shell", endpoint=endpoint, user_ref="ur-7", team=None)


def endpoint_line(text: str) -> str:
    return next(line for line in text.splitlines() if line.startswith(ENDPOINT_PREFIX))


def pair_endpoint(endpoint: str) -> str:
    pairs = otel_env.env_pairs(endpoint=endpoint, user_ref="ur-7", team=None)
    return dict(pairs)["OTEL_EXPORTER_OTLP_ENDPOINT"]


@pytest.mark.parametrize(
    ("endpoint", "expected"),
    [
        ("http://localhost", "http://127.0.0.1"),
        ("http://localhost/", "http://127.0.0.1"),
        ("http://localhost:4318", "http://127.0.0.1:4318"),
        ("http://LocalHost:4319/", "http://127.0.0.1:4319"),
    ],
)
def test_localhost_is_rendered_as_the_address_the_receiver_binds(
    endpoint: str, expected: str
) -> None:
    text = shell(endpoint)
    assert endpoint_line(text) == ENDPOINT_PREFIX + expected
    assert pair_endpoint(endpoint) == expected
    assert "localhost" not in text.lower()
    assert HEADERS_KEY not in text


def test_the_rendered_address_is_the_one_the_receiver_binds_for_localhost() -> None:
    bound = receiver_guard.resolve_bind_host("localhost")
    assert endpoint_line(shell("http://localhost:4318")) == f"{ENDPOINT_PREFIX}http://{bound}:4318"


@pytest.mark.parametrize("endpoint", ["http://127.0.0.1:4318", "http://127.9.9.9"])
def test_an_ipv4_loopback_address_is_rendered_as_given(endpoint: str) -> None:
    assert endpoint_line(shell(endpoint)) == ENDPOINT_PREFIX + endpoint


@pytest.mark.parametrize(
    ("endpoint", "expected"),
    [
        ("https://localhost:4318/", "https://localhost:4318"),
        ("https://[::1]:4318", "https://[::1]:4318"),
        ("https://10.0.0.1", "https://10.0.0.1"),
        ("https://collector.example.com", "https://collector.example.com"),
    ],
)
def test_an_https_endpoint_is_not_rewritten(endpoint: str, expected: str) -> None:
    assert endpoint_line(shell(endpoint)) == ENDPOINT_PREFIX + expected
    assert pair_endpoint(endpoint) == expected


@pytest.mark.parametrize("endpoint", IPV6_LOOPBACK)
def test_the_ipv6_loopback_over_plain_http_is_refused(endpoint: str) -> None:
    with pytest.raises(otel_env.OtelEnvError):
        shell(endpoint)
    with pytest.raises(otel_env.OtelEnvError):
        pair_endpoint(endpoint)


@pytest.mark.parametrize("endpoint", NOT_THIS_MACHINE)
def test_plain_http_to_another_host_is_refused_and_the_message_names_https(endpoint: str) -> None:
    with pytest.raises(otel_env.OtelEnvError, match="use https"):
        shell(endpoint)
    with pytest.raises(otel_env.OtelEnvError, match="use https"):
        pair_endpoint(endpoint)


def test_a_long_refused_host_is_quoted_in_part() -> None:
    host = ".".join(["a" * 60] * 4)
    with pytest.raises(otel_env.OtelEnvError) as caught:
        shell(f"http://{host}")
    assert host[: otel_env.ECHO_MAX] in str(caught.value)
    assert host[: otel_env.ECHO_MAX + 1] not in str(caught.value)


@pytest.mark.parametrize(
    "endpoint", ["http://[::1]:4318", "http://collector.example.com:4318", "http://10.0.0.1"]
)
def test_the_command_exits_with_a_usage_error_and_prints_nothing_to_stdout(endpoint: str) -> None:
    result = cs.run(
        "otel-env",
        "--user-ref",
        "alice",
        "--endpoint",
        endpoint,
        env={"YAKIIRE_TELEMETRY_TOKEN": SENTINEL},
    )
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert result.stderr != ""
    assert SENTINEL not in result.output


def test_the_command_renders_localhost_as_the_loopback_address() -> None:
    result = cs.run("otel-env", "--user-ref", "alice", "--endpoint", "http://localhost:4318")
    assert result.exit_code == EXIT_OK, result.stderr
    assert endpoint_line(result.stdout) == f"{ENDPOINT_PREFIX}http://127.0.0.1:4318"
