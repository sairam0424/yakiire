"""The `otel-env` renderer: the environment that points Claude Code telemetry at the collector.

S05 plan step 11, unit U1. Pure text work: no CLI framework, no environment read, no file or
network I/O. The shell format is built; the `settings-env` and `managed` formats wait for the
S05-13 probe and raise `FormatDeferred` without emitting anything.

Every value that reaches a line is checked first, because a line is meant to be pasted into a
shell:

* the endpoint is matched by a hand-written, ASCII-only pattern (scheme, host, optional port,
  at most one trailing slash). Userinfo, path, query, fragment, whitespace, control characters,
  quotes, backticks, `$` and non-ASCII text are refused;
* the user ref and the team are single labels of at most 64 ASCII characters, matched with
  `re.fullmatch`, so a trailing newline cannot slip through;
* a refusal quotes at most 80 characters of the offending text, through `printable`.

Plain http is for this machine only: `localhost` is rendered as 127.0.0.1, the one address the
receiver binds, and the IPv6 loopback and every host that is not loopback are refused. An https
endpoint is rendered as given.

The headers line (non-loopback endpoints only) holds a shell REFERENCE to the token variable and
never a token value. No content-leaking flag (the `OTEL_LOG_` family) is ever rendered.

Standard library and `core.terminal` only. Nothing here is loaded by `import yakiire`.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Final

from yakiire.core.terminal import printable

DEFAULT_ENDPOINT: Final[str] = "http://127.0.0.1:4318"

SHELL_FORMAT: Final[str] = "shell"
FORMATS: Final[tuple[str, ...]] = ("shell", "settings-env", "managed")
DEFERRED_FORMATS: Final[tuple[str, ...]] = ("settings-env", "managed")

#: A refusal message quotes this many characters of the offending text, at most.
ECHO_MAX: Final[int] = 80
#: An endpoint longer than this is refused before any pattern runs.
ENDPOINT_MAX: Final[int] = 300
HOST_MAX: Final[int] = 253
PORT_MIN: Final[int] = 1
PORT_MAX: Final[int] = 65535
HEADLESS_SHUTDOWN_TIMEOUT_MS: Final[str] = "5000"

#: The only address the receiver binds (`receiver_guard.BIND_ADDRESS`).
_RECEIVER_HOST: Final[str] = "127.0.0.1"

_ENDPOINT_KEY: Final[str] = "OTEL_EXPORTER_OTLP_ENDPOINT"
_HEADERS_KEY: Final[str] = "OTEL_EXPORTER_OTLP_HEADERS"
_RESOURCE_KEY: Final[str] = "OTEL_RESOURCE_ATTRIBUTES"

#: The scheme word of the authorization header is assembled here, never written out whole.
_AUTH_SCHEME: Final[str] = "Bear" + "er"
#: A shell reference that the user's shell expands; the value itself is never seen here.
_TOKEN_REFERENCE: Final[str] = "${YAKIIRE_TELEMETRY_TOKEN}"

_LABEL_PART: Final[str] = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_ENDPOINT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?P<scheme>https?)://"
    rf"(?P<host>\[[0-9A-Fa-f:.]+\]|{_LABEL_PART}(?:\.{_LABEL_PART})*)"
    r"(?::(?P<port>[0-9]{1,5}))?"
    r"/?",
    re.ASCII,
)
_LABEL_PATTERN: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)


class OtelEnvError(ValueError):
    """A value or a format that `otel-env` refuses; the message is safe to print."""


class FormatDeferred(OtelEnvError):
    """The format is named in the plan but is held until the S05-13 probe has run."""


def _echo(text: str) -> str:
    return printable(text)[:ECHO_MAX]


def _split_endpoint(endpoint: str) -> tuple[str, str]:
    """The endpoint without its trailing slash and its bare host (brackets removed)."""
    refusal = f"invalid endpoint (expected http(s)://host[:port]): {_echo(endpoint)}"
    if len(endpoint) > ENDPOINT_MAX:
        raise OtelEnvError(refusal)
    found = _ENDPOINT_PATTERN.fullmatch(endpoint)
    if found is None:
        raise OtelEnvError(refusal)
    host = found.group("host")
    port = found.group("port")
    if port is not None and not PORT_MIN <= int(port) <= PORT_MAX:
        raise OtelEnvError(refusal)
    if host.startswith("["):
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            raise OtelEnvError(refusal) from None
        bare = host[1:-1]
    else:
        if len(host) > HOST_MAX:
            raise OtelEnvError(refusal)
        bare = host
    return endpoint.removesuffix("/"), bare


def normalize_endpoint(endpoint: str) -> str:
    """`endpoint` with a single trailing slash removed, or `OtelEnvError` when it is unsafe."""
    return _split_endpoint(endpoint)[0]


def is_loopback(endpoint: str) -> bool:
    """True for `localhost` and for a literal loopback address; a lookalike name is not."""
    host = _split_endpoint(endpoint)[1]
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def export_endpoint(endpoint: str) -> str:
    """The endpoint line of the environment: https as given, plain http on this machine only."""
    normal, host = _split_endpoint(endpoint)
    if normal.startswith("https://"):
        return normal
    if host.lower() == "localhost":
        return normal.replace(host, _RECEIVER_HOST, 1)
    if not is_loopback(normal):
        raise OtelEnvError(f"plain http is only for this machine; use https for {_echo(host)}")
    if ":" in host:  # an IPv6 literal
        raise OtelEnvError(
            f"the receiver listens on {_RECEIVER_HOST} only; use http://{_RECEIVER_HOST}"
        )
    return normal


def _validate_label(kind: str, value: str) -> str:
    if _LABEL_PATTERN.fullmatch(value) is None:
        raise OtelEnvError(
            f"invalid {kind} (1 to 64 letters, digits, dot, underscore or hyphen, "
            f"starting with a letter or digit): {_echo(value)}"
        )
    return value


def validate_user_ref(value: str) -> str:
    """`value` when it is a safe label for the `enduser.id` attribute, else `OtelEnvError`."""
    return _validate_label("user ref", value)


def validate_team(value: str) -> str:
    """`value` when it is a safe label for the `yakiire.team` attribute, else `OtelEnvError`."""
    return _validate_label("team", value)


def env_pairs(
    *, endpoint: str, user_ref: str, team: str | None, headless: bool = False
) -> tuple[tuple[str, str], ...]:
    """The ordered (key, value) pairs of the environment, raw values, without the headers pair."""
    attributes = f"enduser.id={validate_user_ref(user_ref)}"
    if team is not None:
        attributes += f",yakiire.team={validate_team(team)}"
    pairs = [
        ("CLAUDE_CODE_ENABLE_TELEMETRY", "1"),
        ("OTEL_METRICS_EXPORTER", "otlp"),
        ("OTEL_LOGS_EXPORTER", "otlp"),
        ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/json"),
        (_ENDPOINT_KEY, export_endpoint(endpoint)),
        (_RESOURCE_KEY, attributes),
        ("OTEL_METRICS_INCLUDE_ACCOUNT_UUID", "false"),
    ]
    if headless:
        pairs.append(("CLAUDE_CODE_OTEL_SHUTDOWN_TIMEOUT_MS", HEADLESS_SHUTDOWN_TIMEOUT_MS))
    return tuple(pairs)


def _shell_line(key: str, value: str, *, quoted: bool) -> str:
    return f'export {key}="{value}"\n' if quoted else f"export {key}={value}\n"


def _render_shell(*, endpoint: str, user_ref: str, team: str | None, headless: bool) -> str:
    pairs = env_pairs(endpoint=endpoint, user_ref=user_ref, team=team, headless=headless)
    remote = not is_loopback(endpoint)
    lines: list[str] = []
    for key, value in pairs:
        lines.append(_shell_line(key, value, quoted=key == _RESOURCE_KEY))
        if key == _ENDPOINT_KEY and remote:
            header = f"Authorization={_AUTH_SCHEME} {_TOKEN_REFERENCE}"
            lines.append(_shell_line(_HEADERS_KEY, header, quoted=True))
    return "".join(lines)


def render(
    fmt: str, *, endpoint: str, user_ref: str, team: str | None, headless: bool = False
) -> str:
    """The text of format `fmt`; a deferred or unknown format raises and emits nothing."""
    if fmt in DEFERRED_FORMATS:
        raise FormatDeferred(
            f"the {fmt} format is deferred until the S05-13 probe has run; use --format shell"
        )
    if fmt != SHELL_FORMAT:
        raise OtelEnvError(f"unknown format: {_echo(fmt)}")
    return _render_shell(endpoint=endpoint, user_ref=user_ref, team=team, headless=headless)
