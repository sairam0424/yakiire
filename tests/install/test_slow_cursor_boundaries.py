"""Slow boundary tests of the Cursor `mcp.json` merge (W8-U11), each with a fast sibling.

A `test_slow_<property>` and its `test_fast_<property>` assert ONE property through the same helper,
the fast one on a small file (default gate) and the slow one on a file near the 256 KiB cap
(`-m slow`). The real merge runs on the real files of the temp tree; nothing is mocked. No process
is started and no network is used (IC-30).
"""

import json
import os
import stat
from pathlib import Path
from typing import Any, Final

import pytest

from tests.install.skillstore import helpers
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.install.adapters.jsonmerge import MAX_MCP_JSON_BYTES
from yakiire.install.mcp.cursorfile import merge_mcp_file

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

URL: Final = "https://gateway.example.test:8443/mcp"
TOKEN_NAME: Final = "YAKIIRE_MCP_TOKEN"
NEAR_CAP: Final = MAX_MCP_JSON_BYTES - 16 * 1024
SMALL: Final = 2 * 1024
SERVER_STEP: Final = 50
FILE_MODE: Final = 0o640
FOLDER_MODE: Final = 0o750
HEADROOM: Final = 1024  # the merged entry adds about 200 bytes: the cap must still hold


def document_with(count: int) -> dict[str, Any]:
    """Unknown top-level keys on both sides of `mcpServers`, and `count` servers."""
    servers = {
        f"server-{index:05d}": {
            "command": f"run-{index}",
            "args": ["--flag", f"value-{index}"],
            "env": {"NAME": "x" * 32},
        }
        for index in range(count)
    }
    return {
        "version": 2,
        "mcpServers": servers,
        "inputs": [{"id": "token", "type": "promptString"}],
        "x-extra": {"keep": True, "numbers": [1, 2, 3]},
    }


def document_of_size(target: int) -> tuple[bytes, dict[str, Any]]:
    """The smallest document of whole `SERVER_STEP` groups that is at least `target` bytes."""
    count = SERVER_STEP
    while True:
        document = document_with(count)
        raw = (json.dumps(document, indent=2) + "\n").encode("utf-8")
        if len(raw) >= target:
            return raw, document
        count += SERVER_STEP


def mode_of(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


# --- 8: a merge near the cap keeps every other server, key and the file mode -------------------


def check_near_cap_merge(world: TempWorld, target: int) -> None:
    scope = world.root / "scope"
    folder = scope / ".cursor"
    folder.mkdir(parents=True)
    folder.chmod(FOLDER_MODE)
    raw, original = document_of_size(target)
    assert len(raw) <= MAX_MCP_JSON_BYTES - HEADROOM
    target_file = folder / "mcp.json"
    target_file.write_bytes(raw)
    target_file.chmod(FILE_MODE)
    result = merge_mcp_file(scope, URL, TOKEN_NAME)
    assert (result.status, result.reason, result.wrote) == ("updated", None, True)
    merged_bytes = target_file.read_bytes()
    assert len(merged_bytes) <= MAX_MCP_JSON_BYTES
    merged = json.loads(merged_bytes)
    assert list(merged) == list(original)
    assert merged["version"] == original["version"]
    assert merged["inputs"] == original["inputs"]
    assert merged["x-extra"] == original["x-extra"]
    assert list(merged["mcpServers"]) == [*original["mcpServers"], "yakiire"]
    for name, server in original["mcpServers"].items():
        assert merged["mcpServers"][name] == server
    assert mode_of(target_file) == FILE_MODE
    assert mode_of(folder) == FOLDER_MODE
    assert os.listdir(folder) == ["mcp.json"]
    again = merge_mcp_file(scope, URL, TOKEN_NAME)
    assert (again.status, again.wrote) == ("noop", False)
    assert target_file.read_bytes() == merged_bytes


@pytest.mark.slow
def test_slow_a_merge_near_the_size_cap_keeps_every_other_server_and_the_file_mode(
    world: TempWorld,
) -> None:
    check_near_cap_merge(world, NEAR_CAP)


def test_fast_a_merge_near_the_size_cap_keeps_every_other_server_and_the_file_mode(
    world: TempWorld,
) -> None:
    check_near_cap_merge(world, SMALL)


# --- 9: an mcp.json link that leaves the scope root is refused with every byte unchanged ------


def check_escaping_links(world: TempWorld, target: int) -> None:
    raw, _ = document_of_size(target)
    for label in ("file", "folder"):
        outside = world.root / f"outside-{label}"
        outside.mkdir()
        (outside / "mcp.json").write_bytes(raw)
        scope = world.root / f"scope-{label}"
        scope.mkdir()
        if label == "file":
            (scope / ".cursor").mkdir()
            (scope / ".cursor" / "mcp.json").symlink_to(outside / "mcp.json")
        else:
            (scope / ".cursor").symlink_to(outside)
        before = (helpers.snapshot(scope), helpers.snapshot(outside))
        result = merge_mcp_file(scope, URL, TOKEN_NAME)
        assert (result.status, result.reason, result.wrote) == ("refused", "path_escape", False), (
            label
        )
        assert (helpers.snapshot(scope), helpers.snapshot(outside)) == before, label
        assert (outside / "mcp.json").read_bytes() == raw, label
        dry = merge_mcp_file(scope, URL, TOKEN_NAME, dry_run=True)
        assert (dry.status, dry.reason, dry.wrote) == ("refused", "path_escape", False), label


@pytest.mark.slow
def test_slow_an_mcp_json_symlink_leaving_the_scope_root_is_refused_with_the_bytes_unchanged(
    world: TempWorld,
) -> None:
    check_escaping_links(world, NEAR_CAP)


def test_fast_an_mcp_json_symlink_leaving_the_scope_root_is_refused_with_the_bytes_unchanged(
    world: TempWorld,
) -> None:
    check_escaping_links(world, SMALL)
