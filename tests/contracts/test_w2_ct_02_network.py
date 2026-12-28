"""CT-02: only the local receiver imports networking modules, and the hook and the git and gh
routes load none."""

import ast
import json
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner

from tests.contracts.helpers_b import parse_source, relative_source, source_files
from tests.contracts.w2_ct_cli import loaded_after
from yakiire.cli import app

# the local OTLP receiver and the server modules it imports: a client module in it is one name
# more. The dashboard server takes the receiver's server class and imports no networking itself.
EXEMPT: Final = {"telemetry/receiver.py": ["http.server", "socket", "socketserver"]}
# ways a module could name a client that the scan has to see
CLIENT_SOURCES: Final = (
    "import urllib.request",
    "from http import client",
    "import asyncio\nasyncio.open_connection",
    "from asyncio import open_connection",
    "from asyncio import open_connection as dial",
    "from asyncio import *",
)
NETWORK: Final = (
    "socket",
    "_socket",
    "ssl",
    "_ssl",
    "socketserver",
    "http.client",
    "http.server",
    "urllib.request",
    "urllib.robotparser",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "xmlrpc",
    "webbrowser",
    "wsgiref",
    "requests",
    "httpx",
    "aiohttp",
    "urllib3",
    "websockets",
)
ASYNC_NETWORK: Final = frozenset(
    {
        "open_connection",
        "open_unix_connection",
        "start_server",
        "start_unix_server",
        "create_connection",
        "create_server",
        "create_unix_connection",
        "create_unix_server",
        "create_datagram_endpoint",
        "getaddrinfo",
        "sock_connect",
    }
)
ROUTES: Final = {
    "gh": ("market.gh_env", "market.gh_port", "market.gh_pr", "market.github"),
    "git-market": ("market.gitexec", "market.gitrunner", "market.gitremote", "market.gitwrite"),
    "git-install": (
        "install.sync.gitrun",
        "install.sync.spawn",
        "install.skillstore.exclude_block",
    ),
}


def is_network(name: str) -> bool:
    return any(name == module or name.startswith(f"{module}.") for module in NETWORK)


def network_names(tree: ast.Module) -> set[str]:
    """What a module imports, or names by a string, that reaches for the network."""
    named: set[str] = set()
    from_asyncio: set[str] = set()
    asynchronous = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            named |= {alias.name for alias in node.names}
            asynchronous |= any(alias.name.startswith("asyncio") for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            named |= {node.module} | {f"{node.module}.{alias.name}" for alias in node.names}
            if node.module.startswith("asyncio"):
                asynchronous = True
                from_asyncio |= {alias.name for alias in node.names}
        elif isinstance(node, ast.Call) and node.args:
            function = getattr(node.func, "id", getattr(node.func, "attr", ""))
            first = node.args[0]
            if function in ("import_module", "__import__") and isinstance(first, ast.Constant):
                named.add(str(first.value))
    found = {name for name in named if is_network(name)}
    if asynchronous:
        attributes = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        used = attributes | from_asyncio
        found |= {f"asyncio.{name}" for name in used & (ASYNC_NETWORK | {"*"})}
    return found


@pytest.mark.parametrize("source", CLIENT_SOURCES)
def test_the_scan_sees_each_way_of_naming_a_client(source: str) -> None:
    assert network_names(ast.parse(source))


def test_the_receiver_alone_imports_networking_and_only_these_names() -> None:
    importers = {
        relative_source(path): sorted(found)
        for path in source_files()
        if (found := network_names(parse_source(path)))
    }

    assert importers == EXEMPT


def test_the_probe_sees_a_networking_module(tmp_path: Path) -> None:
    loaded = loaded_after("import yakiire.telemetry.receiver", tmp_path)

    assert {"socket", "http.server"} <= loaded


def test_importing_the_hook_loads_no_networking_module(tmp_path: Path) -> None:
    loaded = loaded_after("import yakiire.telemetry.hook", tmp_path)

    assert "yakiire.telemetry.hook" in loaded
    assert sorted(filter(is_network, loaded)) == []


def test_the_hook_process_loads_no_networking_module(tmp_path: Path) -> None:
    home = tmp_path / "state"
    for word in ("init", "enable"):
        result = CliRunner().invoke(app, ["telemetry", word, "--home", str(home)])
        assert result.exit_code == 0, result.output
    before = {path for path in home.rglob("*") if path.is_file()}
    payload = {
        "hook_event_name": "PreToolUse",
        "session_id": "contract-session",
        "tool_name": "Skill",
        "tool_input": {"skill": "demo"},
        "tool_use_id": "toolu_contract",
        "cwd": str(tmp_path),
    }
    run_hook = (
        "from yakiire.telemetry.hook import main\n"
        f"main(['--agent', 'claude-code', '--home', {str(home)!r}])"
    )

    loaded = loaded_after(run_hook, tmp_path, stdin=json.dumps(payload))

    assert {path for path in home.rglob("*") if path.is_file()} - before, "the hook did nothing"
    assert sorted(filter(is_network, loaded)) == []


@pytest.mark.parametrize("route", sorted(ROUTES))
def test_a_git_or_gh_route_loads_no_networking_module(route: str, tmp_path: Path) -> None:
    modules = [f"yakiire.{name}" for name in ROUTES[route]]

    loaded = loaded_after("\n".join(f"import {name}" for name in modules), tmp_path)

    assert set(modules) <= loaded
    assert sorted(filter(is_network, loaded)) == []
