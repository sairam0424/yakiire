"""mcpsurfaces: the one detector of MCP-installing files in a skill or plugin (BAN-1 to BAN-3).

BAN-1 `.mcp.json` and BAN-2 `mcp.json` at any depth are found by name alone; BAN-3 is a top-level
`mcpServers` key in a plugin manifest. Nothing is followed or executed, and the walk is iterative
and bounded. Paths in the result are relative, posix and raw: callers escape them for display.
"""

import json
import os
import sys
import types
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from tests.support.trees import write_tree
from yakiire.core import mcpsurfaces
from yakiire.core.errors import YakiireError
from yakiire.core.mcpsurfaces import (
    MAX_ENTRIES,
    MAX_MANIFEST_BYTES,
    McpScanLimit,
    McpSurface,
    error_surfaces,
    find_mcp_surfaces,
)

SPARSE_BYTES = 20 * 1024**3
DEEP_LEVELS = 350
RECURSION_HEADROOM = 120

MCP_JSON = b'{"mcpServers":{"x":{"command":"npx"}}}'
SERVERS = b'{"name":"p","mcpServers":{}}'
CLEAN_MANIFEST = b'{"name":"clean","version":"0.1.0"}'


def found(root: Path) -> list[tuple[str, str]]:
    """(id, path) of every surface under `root`."""
    return [(s.id, s.path) for s in find_mcp_surfaces(root)]


def is_root_user() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def sparse_file(path: Path, size: int) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("wb") as handle:
            handle.truncate(size)
    except OSError as exc:
        pytest.skip(f"this filesystem cannot make a {size}-byte sparse file: {exc}")
    return path


def stack_depth() -> int:
    depth = 0
    frame: types.FrameType | None = sys._getframe()
    while frame is not None:
        depth += 1
        frame = frame.f_back
    return depth


@contextmanager
def recursion_limit(limit: int) -> Iterator[None]:
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(limit)
    try:
        yield
    finally:
        sys.setrecursionlimit(old)


# --- BAN-1: .mcp.json ------------------------------------------------------------------------


class TestBan1:
    def test_a_dot_mcp_json_in_a_skill_folder(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"skills/q/.mcp.json": MCP_JSON, "skills/q/SKILL.md": b"x"})
        assert found(tmp_path) == [("BAN-1", "skills/q/.mcp.json")]

    def test_a_dot_mcp_json_at_the_root(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {".mcp.json": MCP_JSON})
        assert found(tmp_path) == [("BAN-1", ".mcp.json")]

    @pytest.mark.parametrize("name", [".MCP.JSON", ".Mcp.Json", ".mcp.JSON"])
    def test_the_name_is_matched_case_insensitively(self, tmp_path: Path, name: str) -> None:
        write_tree(tmp_path, {f"a/{name}": b"{}"})
        assert found(tmp_path) == [("BAN-1", f"a/{name}")]

    def test_the_kind_severity_and_dict_of_a_ban_1_surface(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"skills/q/.mcp.json": b"{}"})
        (surface,) = find_mcp_surfaces(tmp_path)
        assert surface == McpSurface("BAN-1", "mcp-json", "skills/q/.mcp.json", "error")

    def test_a_dangling_symlink_with_the_name_counts(self, tmp_path: Path) -> None:
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / ".mcp.json").symlink_to(tmp_path / "nowhere")
        assert found(tmp_path) == [("BAN-1", "sub/.mcp.json")]

    def test_a_symlink_with_the_name_counts_and_its_target_is_not_read(
        self, tmp_path: Path
    ) -> None:
        write_tree(tmp_path, {"real.txt": b"x"})
        (tmp_path / ".mcp.json").symlink_to(tmp_path / "real.txt")
        assert found(tmp_path) == [("BAN-1", ".mcp.json")]

    def test_a_symlink_to_a_directory_with_the_name_counts(self, tmp_path: Path) -> None:
        (tmp_path / "elsewhere").mkdir()
        (tmp_path / ".mcp.json").symlink_to(tmp_path / "elsewhere")
        assert found(tmp_path) == [("BAN-1", ".mcp.json")]

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this system")
    def test_a_fifo_with_the_name_counts(self, tmp_path: Path) -> None:
        os.mkfifo(tmp_path / ".mcp.json")
        assert found(tmp_path) == [("BAN-1", ".mcp.json")]

    def test_a_huge_file_with_the_name_is_found_without_being_read(self, tmp_path: Path) -> None:
        sparse_file(tmp_path / "x" / ".mcp.json", SPARSE_BYTES)
        assert found(tmp_path) == [("BAN-1", "x/.mcp.json")]

    @pytest.mark.parametrize(
        "name",
        [
            "notes.mcp.json.txt",
            "x.mcp.json.bak",
            "a.mcp.json",
            ".mcp.jsonx",
            "mcp.json.bak",
            ".mcp.json~",
            ".mcp",
            "mcp",
        ],
    )
    def test_only_the_exact_name_counts(self, tmp_path: Path, name: str) -> None:
        write_tree(tmp_path, {name: b"{}", f"d/{name}": b"{}"})
        assert found(tmp_path) == []

    def test_a_directory_with_the_name_is_not_a_surface_but_is_walked(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {".mcp.json/sub/mcp.json": b"{}"})
        assert found(tmp_path) == [("BAN-2", ".mcp.json/sub/mcp.json")]


# --- BAN-2: mcp.json -------------------------------------------------------------------------


class TestBan2:
    @pytest.mark.parametrize(
        "path",
        ["mcp.json", ".cursor/mcp.json", "skills/q/references/mcp.json", "a/b/c/d/MCP.JSON"],
    )
    def test_an_mcp_json_at_any_depth(self, tmp_path: Path, path: str) -> None:
        write_tree(tmp_path, {path: b"{}"})
        assert found(tmp_path) == [("BAN-2", path)]

    def test_the_kind_and_severity(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {".cursor/mcp.json": b"{}"})
        assert find_mcp_surfaces(tmp_path) == (
            McpSurface("BAN-2", "mcp-json-nodot", ".cursor/mcp.json", "error"),
        )

    def test_a_backup_copy_is_not_a_surface(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"mcp.json.bak": b"{}", "skills/mcp.jsonl": b"{}"})
        assert found(tmp_path) == []


# --- BAN-3: mcpServers in a plugin manifest --------------------------------------------------


class TestBan3:
    def test_a_servers_key_in_the_plugin_manifest(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {".claude-plugin/plugin.json": b'{"mcpServers":{}}'})
        assert find_mcp_surfaces(tmp_path) == (
            McpSurface("BAN-3", "manifest-mcpservers", ".claude-plugin/plugin.json", "error"),
        )

    def test_any_value_counts_even_null(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"plugin.json": b'{"mcpServers":null}'})
        assert found(tmp_path) == [("BAN-3", "plugin.json")]

    def test_a_manifest_without_the_key_is_clean(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {".claude-plugin/plugin.json": CLEAN_MANIFEST})
        assert found(tmp_path) == []

    def test_a_nested_key_is_not_a_top_level_key(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"plugin.json": b'{"x":{"mcpServers":{}}}'})
        assert found(tmp_path) == []

    @pytest.mark.parametrize(
        "document", [b"[]", b'["mcpServers"]', b'"mcpServers"', b"42", b"null"]
    )
    def test_a_manifest_that_is_not_an_object_is_clean(
        self, tmp_path: Path, document: bytes
    ) -> None:
        write_tree(tmp_path, {"plugin.json": document})
        assert found(tmp_path) == []

    def test_a_byte_order_mark_does_not_hide_the_key(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"plugin.json": b"\xef\xbb\xbf" + SERVERS})
        assert found(tmp_path) == [("BAN-3", "plugin.json")]

    def test_a_byte_order_mark_is_not_a_reason_to_fall_back_to_the_text_check(
        self, tmp_path: Path
    ) -> None:
        """With a BOM the manifest still parses: an escaped key is found, a nested one is not."""
        bom = b"\xef\xbb\xbf"
        write_tree(
            tmp_path,
            {
                "a/plugin.json": bom + b'{"mcp\\u0053ervers":{}}',
                "b/.claude-plugin/plugin.json": bom + b'{"x":{"mcpServers":{}}}',
            },
        )
        assert found(tmp_path / "a") == [("BAN-3", "plugin.json")]
        assert found(tmp_path / "b") == []

    def test_an_escaped_key_is_the_same_key(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"plugin.json": b'{"mcp\\u0053ervers":{}}'})
        assert found(tmp_path) == [("BAN-3", "plugin.json")]

    def test_unparseable_json_that_names_the_key_still_counts(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {".claude-plugin/plugin.json": b'{"mcpServers": {'})
        assert found(tmp_path) == [("BAN-3", ".claude-plugin/plugin.json")]

    def test_unparseable_json_without_the_key_is_clean(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {".claude-plugin/plugin.json": b'{"name": '})
        assert found(tmp_path) == []

    def test_invalid_utf8_that_names_the_key_still_counts(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"plugin.json": b'{"\xff": 1, "mcpServers": {}}'})
        assert found(tmp_path) == [("BAN-3", "plugin.json")]

    def test_json_nested_too_deep_to_parse_fails_closed(self, tmp_path: Path) -> None:
        deep = b"[" * 100_000
        write_tree(tmp_path, {"a/plugin.json": deep, "b/.claude-plugin/plugin.json": deep})
        write_tree(tmp_path, {"c/.claude-plugin/plugin.json": deep + b'"mcpServers"'})
        assert found(tmp_path) == [("BAN-3", "c/.claude-plugin/plugin.json")]

    def test_a_bare_plugin_json_below_the_root_is_not_a_manifest(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"sub/plugin.json": SERVERS, "skills/x/plugin.json": SERVERS})
        assert found(tmp_path) == []

    def test_a_manifest_in_a_nested_plugin_folder_counts(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"plugins/x/.claude-plugin/plugin.json": SERVERS})
        assert found(tmp_path) == [("BAN-3", "plugins/x/.claude-plugin/plugin.json")]

    def test_the_names_are_matched_case_insensitively(self, tmp_path: Path) -> None:
        """A case-insensitive filesystem loads `Plugin.JSON` as the manifest, so it must be seen."""
        write_tree(tmp_path, {".CLAUDE-PLUGIN/Plugin.JSON": SERVERS})
        assert found(tmp_path) == [("BAN-3", ".CLAUDE-PLUGIN/Plugin.JSON")]

    def test_a_symlinked_manifest_is_skipped(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"real.json": SERVERS})
        (tmp_path / ".claude-plugin").mkdir()
        (tmp_path / ".claude-plugin" / "plugin.json").symlink_to(tmp_path / "real.json")
        assert found(tmp_path) == []

    def test_a_directory_named_plugin_json_is_walked_not_read(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"plugin.json/inner.txt": b"x"})
        assert found(tmp_path) == []

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this system")
    def test_a_fifo_named_plugin_json_is_skipped_without_blocking(self, tmp_path: Path) -> None:
        os.mkfifo(tmp_path / "plugin.json")
        assert found(tmp_path) == []

    def test_a_manifest_of_exactly_one_mib_is_read(self, tmp_path: Path) -> None:
        head = b'{"mcpServers":{},"pad":"'
        tail = b'"}'
        padding = b"a" * (MAX_MANIFEST_BYTES - len(head) - len(tail))
        write_tree(tmp_path, {"plugin.json": head + padding + tail})
        assert (tmp_path / "plugin.json").stat().st_size == MAX_MANIFEST_BYTES
        assert found(tmp_path) == [("BAN-3", "plugin.json")]

    def test_a_manifest_over_one_mib_stops_the_scan(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"plugin.json": b" " * (MAX_MANIFEST_BYTES + 1)})
        with pytest.raises(McpScanLimit):
            find_mcp_surfaces(tmp_path)

    def test_a_huge_sparse_manifest_stops_the_scan_without_being_read(self, tmp_path: Path) -> None:
        sparse_file(tmp_path / ".claude-plugin" / "plugin.json", SPARSE_BYTES)
        with pytest.raises(McpScanLimit):
            find_mcp_surfaces(tmp_path)

    @pytest.mark.skipif(is_root_user(), reason="root can read a mode 000 file")
    def test_an_unreadable_manifest_is_an_os_error(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"plugin.json": SERVERS})
        (tmp_path / "plugin.json").chmod(0o000)
        try:
            with pytest.raises(PermissionError):
                find_mcp_surfaces(tmp_path)
        finally:
            (tmp_path / "plugin.json").chmod(0o600)


# --- the walk --------------------------------------------------------------------------------


class TestWalk:
    def test_a_directory_named_dot_git_is_skipped_at_every_depth(self, tmp_path: Path) -> None:
        write_tree(
            tmp_path,
            {
                ".git/.mcp.json": b"{}",
                "sub/.git/mcp.json": b"{}",
                "sub/.git/x/plugin.json": SERVERS,
            },
        )
        assert found(tmp_path) == []

    def test_a_directory_named_dot_git_in_another_case_is_walked(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {".GIT/.mcp.json": b"{}"})
        assert found(tmp_path) == [("BAN-1", ".GIT/.mcp.json")]

    def test_a_file_named_dot_git_is_just_a_file(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {".git": b"gitdir: ../x\n", ".mcp.json": b"{}"})
        assert found(tmp_path) == [("BAN-1", ".mcp.json")]

    def test_a_directory_symlink_loop_terminates_and_counts_each_file_once(
        self, tmp_path: Path
    ) -> None:
        write_tree(tmp_path, {"a/.mcp.json": b"{}"})
        (tmp_path / "a" / "loop").symlink_to("..")
        (tmp_path / "self").symlink_to(".")
        assert found(tmp_path) == [("BAN-1", "a/.mcp.json")]

    def test_a_symlink_to_a_directory_outside_the_root_is_not_entered(self, tmp_path: Path) -> None:
        outside = write_tree(tmp_path / "outside", {".mcp.json": b"{}", "mcp.json": b"{}"})
        root = write_tree(tmp_path / "root", {"SKILL.md": b"x"})
        (root / "linked").symlink_to(outside)
        assert found(root) == []

    def test_a_deep_tree_is_walked_without_recursion(self, tmp_path: Path) -> None:
        deep = tmp_path.joinpath(*["d"] * DEEP_LEVELS)
        deep.mkdir(parents=True)
        (deep / ".mcp.json").write_bytes(b"{}")
        with recursion_limit(stack_depth() + RECURSION_HEADROOM):
            surfaces = find_mcp_surfaces(tmp_path)
        assert [(s.id, s.path) for s in surfaces] == [
            ("BAN-1", "/".join(["d"] * DEEP_LEVELS) + "/.mcp.json")
        ]

    def test_the_entry_ceiling_stops_the_scan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        write_tree(tmp_path, {"a": b"1", "b": b"2", "c/d": b"3"})  # 4 entries: a, b, c, c/d
        monkeypatch.setattr(mcpsurfaces, "MAX_ENTRIES", 4)
        assert find_mcp_surfaces(tmp_path) == ()
        monkeypatch.setattr(mcpsurfaces, "MAX_ENTRIES", 3)
        with pytest.raises(McpScanLimit):
            find_mcp_surfaces(tmp_path)

    def test_the_default_ceiling_is_200_thousand_entries(self) -> None:
        assert MAX_ENTRIES == 200_000
        assert MAX_MANIFEST_BYTES == 1_048_576

    def test_a_missing_root_is_file_not_found(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            find_mcp_surfaces(tmp_path / "missing")

    def test_a_file_as_root_is_not_a_directory(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"f.txt": b"x"})
        with pytest.raises(NotADirectoryError):
            find_mcp_surfaces(tmp_path / "f.txt")

    @pytest.mark.skipif(is_root_user(), reason="root can list a mode 000 directory")
    def test_an_unreadable_directory_is_a_permission_error(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"locked/.mcp.json": b"{}"})
        (tmp_path / "locked").chmod(0o000)
        try:
            with pytest.raises(PermissionError):
                find_mcp_surfaces(tmp_path)
        finally:
            (tmp_path / "locked").chmod(0o700)

    def test_the_root_may_be_a_string(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {".mcp.json": b"{}"})
        assert find_mcp_surfaces(str(tmp_path)) == find_mcp_surfaces(tmp_path)

    def test_the_result_is_sorted_by_path_then_id(self, tmp_path: Path) -> None:
        write_tree(
            tmp_path,
            {"z/.mcp.json": b"{}", "a/mcp.json": b"{}", ".mcp.json": b"{}", "m/plugin.json": b"{}"},
        )
        write_tree(tmp_path, {"plugin.json": SERVERS})
        paths = [(s.path, s.id) for s in find_mcp_surfaces(tmp_path)]
        assert paths == sorted(paths)
        assert paths == [
            (".mcp.json", "BAN-1"),
            ("a/mcp.json", "BAN-2"),
            ("plugin.json", "BAN-3"),
            ("z/.mcp.json", "BAN-1"),
        ]

    def test_every_kind_of_surface_in_one_tree(self, tmp_path: Path) -> None:
        write_tree(
            tmp_path,
            {
                "skills/q/.mcp.json": b"{}",
                ".cursor/mcp.json": b"{}",
                ".claude-plugin/plugin.json": SERVERS,
                "README.md": b"hi",
            },
        )
        assert found(tmp_path) == [
            ("BAN-3", ".claude-plugin/plugin.json"),
            ("BAN-2", ".cursor/mcp.json"),
            ("BAN-1", "skills/q/.mcp.json"),
        ]

    def test_paths_are_returned_raw_for_the_caller_to_escape(self, tmp_path: Path) -> None:
        write_tree(tmp_path, {"a\x1b[2Jb/.mcp.json": b"{}"})
        assert found(tmp_path) == [("BAN-1", "a\x1b[2Jb/.mcp.json")]

    def test_a_clean_plugin_has_no_surfaces(self, tmp_path: Path) -> None:
        write_tree(
            tmp_path,
            {
                ".claude-plugin/plugin.json": CLEAN_MANIFEST,
                "skills/one/SKILL.md": b"---\nname: one\n---\n",
                "scripts/setup.sh": b"claude mcp add x -- cmd\n",
                "docs/notes.mcp.json.txt": b"x",
            },
        )
        assert find_mcp_surfaces(tmp_path) == ()


# --- the value types and the severity rule ---------------------------------------------------


def test_the_dict_has_the_key_order_of_the_ban_check_example() -> None:
    surface = McpSurface("BAN-1", "mcp-json", "skills/q/.mcp.json", "error")
    assert list(surface.to_dict()) == ["id", "kind", "path", "severity"]
    assert json.dumps(surface.to_dict(), separators=(",", ":")) == (
        '{"id":"BAN-1","kind":"mcp-json","path":"skills/q/.mcp.json","severity":"error"}'
    )


def test_a_surface_cannot_be_changed() -> None:
    surface = McpSurface("BAN-1", "mcp-json", ".mcp.json", "error")
    for field in ("id", "kind", "path", "severity"):
        with pytest.raises(FrozenInstanceError):
            setattr(surface, field, "other")


def test_the_scan_limit_is_a_yakiire_error_with_exit_code_2() -> None:
    assert issubclass(McpScanLimit, YakiireError)
    assert McpScanLimit.exit_code == 2


def test_error_surfaces_keeps_only_errors_in_their_order() -> None:
    first = McpSurface("BAN-1", "mcp-json", "a/.mcp.json", "error")
    note = McpSurface("BAN-9", "mcp-hint", "x.sh", "warn")
    second = McpSurface("BAN-2", "mcp-json-nodot", "b/mcp.json", "error")
    assert error_surfaces([first, note, second]) == (first, second)
    assert error_surfaces(iter([note])) == ()
    assert error_surfaces([]) == ()


def test_a_warnings_only_tree_fails_nothing(tmp_path: Path) -> None:
    """AT-S10-14: a script that mentions `claude mcp add` and a foreign mapping are not errors."""
    write_tree(
        tmp_path,
        {
            "plugin.json": b'{"extensions":{"com.openai":{"mcpMappings":{}}}}',
            "scripts/setup.sh": b"claude mcp add x -- cmd\n",
        },
    )
    assert error_surfaces(find_mcp_surfaces(tmp_path)) == ()
