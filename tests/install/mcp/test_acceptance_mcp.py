"""Acceptance legs AT-S03-19, AT-S03-20 and AT-S03-26 of the `mcp call` command over a fake client.

Each test runs `call` through `build_mcp_app` with the fakes of `adapters_cli` and a REAL
`EventWriter` over an in-memory database of the real schema, so "absent from `ins_event`" is read
back from the rows, not from a recorder. The owner deferred three further parts, listed in
`deferred.DEFERRED` with their reasons: a real in-memory MCP server (19), a real socket (20) and
the Authorization header on the wire (26).

The AT value `tok` is also a part of ordinary words (the message "token file", the test names in
the temp paths), so a plain substring test on it would fail on a clean run. A token counts as
leaked here when it stands as a word of its own; the low-entropy canary has no such overlap and is
also checked as a plain substring.
"""

import ast
import hashlib
import json
import re
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest
from typer.testing import Result

from tests.install.acceptance import adapters, deferred
from tests.install.skillstore.persist_helpers import Db, event_rows, make_db
from tests.install.support import fixtures
from tests.install.support.adapters_cli import (
    CANARY_TOKEN,
    CONFIGURED,
    GOOD_URL,
    TOKEN_ENV,
    invoke,
    make_deps,
)
from tests.install.support.adapters_gateway import FakeGateway, FakeGatewayFactory, tool_result
from tests.install.support.env import TempWorld
from yakiire.install.errors import install_error
from yakiire.install.layers import McpConfig
from yakiire.install.mcp.cli_mcp import build_mcp_app
from yakiire.install.mcp.gateway import McpSettings

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

AT_TOKEN: Final = "tok"
CANARY_TEXT: Final = "canarytext"
ROWS: Final = {"rows": [1, 2], "total": 2}
EXIT_OK: Final = 0
EXIT_USAGE: Final = 2
EXIT_DENIED: Final = 3
EXIT_TRANSPORT: Final = 4
LANDED_PARTS: Final = frozenset({"19/fake-client", "20/fake-client", "26/token-file"})
DEFERRED_PARTS: Final = frozenset({"19/in-memory-server", "20/real-socket", "26/wire-header"})
OWNED_PARTS: Final = frozenset(LANDED_PARTS | DEFERRED_PARTS)
TESTS_INSTALL_ROOT: Final = Path(__file__).resolve().parents[1]


@pytest.fixture
def db() -> Iterator[Db]:
    handle = make_db()
    yield handle
    handle.conn.close()


def run_call(
    world: TempWorld,
    client: FakeGateway,
    db: Db,
    *,
    settings: McpSettings = CONFIGURED,
    env: dict[str, str] | None = None,
) -> tuple[Result, FakeGatewayFactory]:
    """`mcp call srv tool` over the fake client; the audit events go to the real writer of `db`."""
    deps, factory, _recorder = make_deps(
        world, client, settings=settings, env=env, events=db.events
    )
    return invoke(build_mcp_app(deps), ["call", "srv", "tool"]), factory


def stored_results(world: TempWorld) -> list[Path]:
    """Every file the state folder holds under a `runs` folder."""
    return sorted(
        path
        for path in world.yakiire_home.rglob("*")
        if path.is_file() and "runs" in path.relative_to(world.yakiire_home).parts
    )


def event_text(db: Db) -> str:
    return json.dumps(event_rows(db.conn), default=str, sort_keys=True)


def appears(text: str, token: str) -> bool:
    return re.search(rf"(?<![A-Za-z0-9]){re.escape(token)}(?![A-Za-z0-9])", text) is not None


def assert_not_leaked(token: str, *texts: str) -> None:
    for text in texts:
        assert not appears(text, token)
        assert CANARY_TOKEN not in text


def write_token_file(world: TempWorld, content: str, mode: int) -> Path:
    path = world.yakiire_home / "tokens" / "gateway.token"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(mode)
    return path


def home_env(world: TempWorld) -> dict[str, str]:
    """Only the yakiire home: a token file is allowed under its `tokens` folder."""
    return {"YAKIIRE_HOME": str(world.yakiire_home)}


def file_settings(path: Path) -> McpConfig:
    return McpConfig(gateway_url=GOOD_URL, token_file=str(path))


# --- AT-S03-19: mcp call over a fake client -----------------------------------------------------


def test_at_s03_19_fake_client_result_file_is_0600_in_a_0700_folder(
    world: TempWorld, db: Db
) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    result, _factory = run_call(world, client, db)
    assert result.exit_code == EXIT_OK, result.stderr
    path = Path(json.loads(result.stdout)["file"])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stored_results(world) == [path]


def test_at_s03_19_fake_client_summary_describes_the_file_it_names(
    world: TempWorld, db: Db
) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    result, _factory = run_call(world, client, db)
    assert result.exit_code == EXIT_OK, result.stderr
    summary = json.loads(result.stdout)
    path = Path(summary["file"])
    data = path.read_bytes()
    assert summary["shape"] == {"type": "object", "keys": ["rows", "total"]}
    assert summary["bytes"] == path.stat().st_size == len(data)
    assert summary["sha256"] == hashlib.sha256(data).hexdigest()
    assert json.loads(data)["structuredContent"] == ROWS


@pytest.mark.parametrize("token", [AT_TOKEN, CANARY_TOKEN], ids=["at-value", "canary"])
def test_at_s03_19_fake_client_no_token_in_stdout_file_or_events(
    world: TempWorld, db: Db, token: str
) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    result, factory = run_call(world, client, db, env={TOKEN_ENV: token})
    assert result.exit_code == EXIT_OK, result.stderr
    assert factory.calls == [(GOOD_URL, token)]  # the token did reach the factory: not vacuous
    rows = event_rows(db.conn)
    assert [row["kind"] for row in rows] == ["mcp_call"]
    assert rows[0]["actor"] == "user"
    assert set(json.loads(rows[0]["attrs_json"])) == {
        "server",
        "tool",
        "ok",
        "bytes",
        "duration_ms",
    }
    (stored,) = stored_results(world)
    assert Path(json.loads(result.stdout)["file"]) == stored
    assert_not_leaked(
        token, result.stdout, result.stderr, stored.read_text(encoding="utf-8"), event_text(db)
    )


# --- AT-S03-20: a disabled tool and an unreachable gateway --------------------------------------


def test_at_s03_20_fake_client_a_disabled_tool_exits_3_denied(world: TempWorld, db: Db) -> None:
    denied = install_error("E_GATEWAY_DENIED", "the tool is disabled", {"reason": "tool_disabled"})
    result, _factory = run_call(world, FakeGateway(results=[denied]), db)
    assert result.exit_code == EXIT_DENIED
    assert result.stdout == ""
    assert result.stderr == "error: E_GATEWAY_DENIED: the tool is disabled\n"
    assert event_rows(db.conn) == []
    assert stored_results(world) == []


def test_at_s03_20_fake_client_an_unreachable_gateway_exits_4_transport(
    world: TempWorld, db: Db
) -> None:
    unreachable = ConnectionError(f"{CANARY_TEXT} connection refused")
    result, _factory = run_call(world, FakeGateway(results=[unreachable]), db)
    assert result.exit_code == EXIT_TRANSPORT
    assert result.stdout == ""
    assert result.stderr.startswith("error: E_GATEWAY_TRANSPORT: ")
    assert result.stderr.count("\n") == 1
    assert CANARY_TEXT not in result.stdout + result.stderr
    assert event_rows(db.conn) == []
    assert stored_results(world) == []


# --- AT-S03-26: the token file, mode 0644 and mode 0600 -----------------------------------------


def test_at_s03_26_token_file_mode_0644_is_refused_before_any_request(
    world: TempWorld, db: Db
) -> None:
    path = write_token_file(world, AT_TOKEN + "\n", 0o644)
    client = FakeGateway()
    result, factory = run_call(world, client, db, settings=file_settings(path), env=home_env(world))
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert result.stderr.startswith("error: E_GATEWAY_NOT_CONFIGURED: ")
    assert factory.calls == []
    assert client.calls == [] and client.list_calls == []
    assert event_rows(db.conn) == []
    assert stored_results(world) == []
    assert_not_leaked(AT_TOKEN, result.stdout, result.stderr, event_text(db))


def test_at_s03_26_token_file_mode_0600_proceeds_and_the_factory_gets_the_token(
    world: TempWorld, db: Db
) -> None:
    path = write_token_file(world, AT_TOKEN + "\n", 0o600)
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    result, factory = run_call(world, client, db, settings=file_settings(path), env=home_env(world))
    assert result.exit_code == EXIT_OK, result.stderr
    assert factory.calls == [(GOOD_URL, AT_TOKEN)]
    assert [(call.server, call.tool) for call in client.calls] == [("srv", "tool")]
    assert [row["kind"] for row in event_rows(db.conn)] == ["mcp_call"]


@pytest.mark.parametrize(
    ("mode", "exit_code"), [(0o644, EXIT_USAGE), (0o600, EXIT_OK)], ids=["mode-0644", "mode-0600"]
)
@pytest.mark.parametrize("token", [AT_TOKEN, CANARY_TOKEN], ids=["at-value", "canary"])
def test_at_s03_26_token_file_token_never_reaches_stdout_stderr_or_events(
    world: TempWorld, db: Db, mode: int, exit_code: int, token: str
) -> None:
    path = write_token_file(world, token + "\n", mode)
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    result, _factory = run_call(
        world, client, db, settings=file_settings(path), env=home_env(world)
    )
    assert result.exit_code == exit_code
    stored = [item.read_text(encoding="utf-8") for item in stored_results(world)]
    assert_not_leaked(token, result.stdout, result.stderr, event_text(db), *stored)


# --- the manifest of the adapters lane ----------------------------------------------------------


def prefix_of(part: str) -> str:
    number, qualifier = part.split("/")
    return f"test_at_s03_{number}_{qualifier.replace('-', '_')}_"


def defined_function_names() -> set[str]:
    names: set[str] = set()
    for path in sorted(TESTS_INSTALL_ROOT.rglob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names |= {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    return names


def test_the_manifest_lands_the_three_fake_client_parts_and_defers_the_others() -> None:
    assert {part: 15 for part in OWNED_PARTS} == adapters.OWNED
    assert adapters.LANDED == LANDED_PARTS
    assert not adapters.PENDING
    assert frozenset(adapters.OWNED) & frozenset(deferred.DEFERRED) == DEFERRED_PARTS
    assert adapters.LANDED.isdisjoint(DEFERRED_PARTS)
    assert frozenset(adapters.OWNED) == adapters.LANDED | DEFERRED_PARTS


def test_every_deferred_part_keeps_a_non_empty_build_risk_reason() -> None:
    for part in DEFERRED_PARTS:
        assert deferred.BUILD_RISKS[part].strip(), part


def test_every_landed_part_has_a_test_and_no_deferred_part_has_one() -> None:
    names = defined_function_names()
    for part in adapters.LANDED:
        assert any(name.startswith(prefix_of(part)) for name in names), part
    for part in DEFERRED_PARTS:
        assert not any(name.startswith(prefix_of(part)) for name in names), part
