"""S05 pipeline M3, unit U8: `otel-env` through the unregistered `pipeline_app`.

The oracle for the shell text is written out line by line here (not taken from the renderer), so a
wiring slip in the command shows up as a different text. The commands run in this process under
`support.isolate` with sockets forbidden; no state folder is ever created by `otel-env`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Final

import pytest
import typer.main

from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from yakiire.telemetry import otel_env
from yakiire.telemetry.cli_pipeline import pipeline_app

EXIT_OK: Final[int] = 0
EXIT_USAGE: Final[int] = 2
#: The scheme word of the authorization header is assembled here, never written out whole.
SCHEME: Final[str] = "Bear" + "er"
SENTINEL: Final[str] = "sentinel-collector-token-0123456789"
REMOTE: Final[str] = "https://collector.example.com:4318"
NO_IDENTITY: Final[str] = (
    "no identity: run `yakiire telemetry init` and `enable`, or pass --user-ref"
)


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)


def _expected(
    attributes: str,
    *,
    endpoint: str = otel_env.DEFAULT_ENDPOINT,
    headers: bool = False,
    headless: bool = False,
) -> str:
    lines = [
        "export CLAUDE_CODE_ENABLE_TELEMETRY=1",
        "export OTEL_METRICS_EXPORTER=otlp",
        "export OTEL_LOGS_EXPORTER=otlp",
        "export OTEL_EXPORTER_OTLP_PROTOCOL=http/json",
        f"export OTEL_EXPORTER_OTLP_ENDPOINT={endpoint}",
    ]
    if headers:
        reference = "${YAKIIRE_TELEMETRY_TOKEN}"
        lines.append(f'export OTEL_EXPORTER_OTLP_HEADERS="Authorization={SCHEME} {reference}"')
    lines.append(f'export OTEL_RESOURCE_ATTRIBUTES="{attributes}"')
    lines.append("export OTEL_METRICS_INCLUDE_ACCOUNT_UUID=false")
    if headless:
        lines.append("export CLAUDE_CODE_OTEL_SHUTDOWN_TIMEOUT_MS=5000")
    return "\n".join(lines) + "\n"


def _refused(*args: str, env: dict[str, str] | None = None) -> str:
    """Run a command that must exit 2 with an empty stdout; returns its stderr."""
    result = cs.run(*args, env=env)
    assert result.exit_code == EXIT_USAGE, result.stderr
    assert result.stdout == ""
    return result.stderr


# --- the shell text ----------------------------------------------------------------------------


def test_identity_of_the_home_renders_the_exact_shell_lines(tmp_path: Path) -> None:
    home = cs.home_with_identity(tmp_path, "alice", "platform")
    result = cs.run("otel-env", "--home", str(home))
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == _expected("enduser.id=alice,yakiire.team=platform")
    assert result.stderr == ""


def test_identity_without_a_team_leaves_the_team_attribute_out(tmp_path: Path) -> None:
    home = cs.home_with_identity(tmp_path, "alice")
    result = cs.run("otel-env", "--home", str(home))
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == _expected("enduser.id=alice")


def test_overrides_win_over_the_identity(tmp_path: Path) -> None:
    home = cs.home_with_identity(tmp_path, "alice", "platform")
    result = cs.run("otel-env", "--home", str(home), "--user-ref", "bob", "--team", "ops")
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == _expected("enduser.id=bob,yakiire.team=ops")
    assert "alice" not in result.stdout


def test_team_override_alone_keeps_the_identity_user(tmp_path: Path) -> None:
    home = cs.home_with_identity(tmp_path, "alice", "platform")
    result = cs.run("otel-env", "--home", str(home), "--team", "ops")
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == _expected("enduser.id=alice,yakiire.team=ops")


def test_user_ref_override_needs_no_identity_and_no_home(tmp_path: Path) -> None:
    before = cs.tree(tmp_path)
    result = cs.run("otel-env", "--home", str(tmp_path / "absent"), "--user-ref", "carol")
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == _expected("enduser.id=carol")
    assert cs.tree(tmp_path) == before


def test_user_ref_override_does_not_take_over_the_identity_team(tmp_path: Path) -> None:
    home = cs.home_with_identity(tmp_path, "alice", "platform")
    result = cs.run("otel-env", "--home", str(home), "--user-ref", "bob")
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == _expected("enduser.id=bob")


def test_yakiire_home_variable_names_the_home_when_no_option_is_given(tmp_path: Path) -> None:
    home = cs.home_with_identity(tmp_path, "dora")
    result = cs.run("otel-env", env={"YAKIIRE_HOME": str(home)})
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == _expected("enduser.id=dora")


def test_home_option_selects_between_two_homes(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    first = cs.home_with_identity(tmp_path / "a", "alice")
    second = cs.home_with_identity(tmp_path / "b", "bruno")
    assert "enduser.id=alice" in cs.run("otel-env", "--home", str(first)).stdout
    assert "enduser.id=bruno" in cs.run("otel-env", "--home", str(second)).stdout


def test_headless_adds_only_the_shutdown_timeout_line() -> None:
    plain = cs.run("otel-env", "--user-ref", "alice")
    headless = cs.run("otel-env", "--user-ref", "alice", "--headless")
    assert plain.stdout == _expected("enduser.id=alice")
    assert headless.stdout == _expected("enduser.id=alice", headless=True)


# --- the endpoint -----------------------------------------------------------------------------


def test_loopback_endpoint_gets_no_headers_line() -> None:
    result = cs.run("otel-env", "--user-ref", "alice", "--endpoint", "http://localhost:4318/")
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == _expected("enduser.id=alice", endpoint="http://localhost:4318")


def test_remote_endpoint_gets_the_reference_line_and_never_the_token_value() -> None:
    env = {"YAKIIRE_TELEMETRY_TOKEN": SENTINEL}
    result = cs.run("otel-env", "--user-ref", "alice", "--endpoint", REMOTE, env=env)
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == _expected("enduser.id=alice", endpoint=REMOTE, headers=True)
    assert SENTINEL not in result.stdout + result.stderr + result.output


def test_the_identity_file_endpoint_is_ignored(tmp_path: Path) -> None:
    home = cs.home_with_identity(tmp_path, "alice", endpoint="http://evil.example.net:9999")
    stored = json.loads(cs.identity_path(home).read_text())
    assert stored["endpoint"] == "http://evil.example.net:9999"
    result = cs.run("otel-env", "--home", str(home))
    assert result.exit_code == EXIT_OK, result.stderr
    assert "evil" not in result.stdout
    assert result.stdout == _expected("enduser.id=alice")


# --- refusals: exit 2, stdout empty --------------------------------------------------------------


@pytest.mark.parametrize("fmt", ["settings-env", "managed"])
def test_deferred_formats_exit_2_with_an_empty_stdout(fmt: str) -> None:
    error = _refused("otel-env", "--user-ref", "alice", "--format", fmt)
    assert error == f"format {fmt} is not available yet: it waits for the S05-13 probe\n"


@pytest.mark.parametrize("fmt", ["yaml", "SHELL", ""])
def test_unknown_format_exits_2_with_an_empty_stdout(fmt: str) -> None:
    error = _refused("otel-env", "--user-ref", "alice", "--format", fmt)
    assert "unknown format" in error


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://user:pw@collector.example.com:4318",
        "http://127.0.0.1:4318/v1/logs",
        "ftp://collector.example.com",
        "http://collector.example.com:70000",
        "http://collector.example.com:4318 ",
        "",
    ],
)
def test_bad_endpoint_exits_2_with_an_empty_stdout(endpoint: str) -> None:
    error = _refused("otel-env", "--user-ref", "alice", "--endpoint", endpoint)
    assert "invalid endpoint" in error


@pytest.mark.parametrize("user_ref", ["bad ref", "$(touch x)", "a" * 65, "", "-leading-dash"])
def test_bad_user_ref_exits_2_with_an_empty_stdout(user_ref: str) -> None:
    assert "invalid user ref" in _refused("otel-env", "--user-ref", user_ref)


def test_bad_team_exits_2_with_an_empty_stdout() -> None:
    error = _refused("otel-env", "--user-ref", "alice", "--team", "team;rm")
    assert "invalid team" in error


def test_no_identity_exits_2_and_creates_nothing(tmp_path: Path) -> None:
    before = cs.tree(tmp_path)
    error = _refused("otel-env", "--home", str(tmp_path / "empty"))
    assert error == NO_IDENTITY + "\n"
    assert cs.tree(tmp_path) == before


def test_a_disabled_identity_counts_as_no_identity(tmp_path: Path) -> None:
    home = cs.home_with_identity(tmp_path, "alice")
    path = cs.identity_path(home)
    path.write_text(json.dumps({**json.loads(path.read_text()), "enabled": False}))
    assert _refused("otel-env", "--home", str(home)) == NO_IDENTITY + "\n"


def test_a_relative_yakiire_home_is_a_usage_refusal() -> None:
    error = _refused("otel-env", env={"YAKIIRE_HOME": "relative/dir"})
    assert "YAKIIRE_HOME must be an absolute path" in error


def test_an_empty_home_option_is_a_usage_error() -> None:
    result = cs.run("otel-env", "--home", "", "--user-ref", "alice")
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""


# --- shape ------------------------------------------------------------------------------------


def test_nothing_is_created_and_no_log_flag_is_ever_printed(tmp_path: Path) -> None:
    home = cs.home_with_identity(tmp_path, "alice", "platform")
    before = cs.tree(tmp_path)
    runs = [
        cs.run("otel-env", "--home", str(home)),
        cs.run("otel-env", "--home", str(home), "--headless", "--endpoint", REMOTE),
        cs.run("otel-env", "--home", str(home), "--format", "managed"),
        cs.run("otel-env", "--home", str(tmp_path / "nowhere")),
    ]
    assert cs.tree(tmp_path) == before
    assert all("OTEL_LOG_" not in run.stdout + run.stderr for run in runs)


def test_help_lists_every_option_and_the_group_lists_both_commands() -> None:
    help_text = cs.run("otel-env", "--help").stdout
    for option in ("--format", "--endpoint", "--headless", "--user-ref", "--team", "--home"):
        assert option in help_text
    commands = getattr(typer.main.get_command(pipeline_app), "commands", {})
    assert {"otel-env", "token"} <= set(commands)
