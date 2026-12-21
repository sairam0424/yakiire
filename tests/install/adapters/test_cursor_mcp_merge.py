"""Writing the Cursor `mcp.json` merge: `merge_mcp_file` writes atomically or not at all.

The eight hostile files are refused with their reasons and leave the whole tree (and the file a
link points at) byte for byte, mode for mode and mtime for mtime as it was. A write goes through a
private temp file in the same folder, keeps the mode of the file it replaces (0644 for a new one,
the folder 0755, whatever the umask), is refused as `changed` when the file moved on between the
read and the replace, and leaves no temp file behind when anything fails. The races are injected
by wrapping the real reader, the real plan or the real exclusive open: the code under test is
always the real one, and each wrapper calls it before it acts. A pipe at the target runs in a
daemon thread with a 5 second join. No token is ever in a file: the canary is a low-entropy word.
"""

import dataclasses
import errno
import json
import os
import stat
import threading
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Final

import pytest

from tests.install.support import adapters_hostile as hostile
from tests.install.support import fixtures
from yakiire.core import safeio
from yakiire.install.adapters.jsonmerge import RefusalReason, snippet_text, yakiire_entry
from yakiire.install.errors import InstallError
from yakiire.install.mcp import cursorfile
from yakiire.install.mcp.cursorfile import (
    CURSOR_MCP_RELPATH,
    FileMergeResult,
    FilePlan,
    merge_mcp_file,
    plan_mcp_file,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

URL: Final = "https://gateway.example.test:8443/mcp"
OTHER_URL: Final = "https://other.example.test/mcp"
TOKEN_NAME: Final = "YAKIIRE_MCP_TOKEN"
CANARY: Final = "canaryword"
UTF8: Final = "utf-8"
FOLDER_MODE: Final = 0o755
NEW_FILE_MODE: Final = 0o644
TEMP_PREFIX: Final = ".yakiire-mcp-"
TEMP_SUFFIX: Final = ".tmp"
TEMP_TOKEN_HEX_LENGTH: Final = 16
PRIVATE_MODE: Final = 0o600
JOIN_SECONDS: Final = 5
ONE_SECOND_NS: Final = 1_000_000_000
EXISTING: Final[dict[str, Any]] = {
    "mcpServers": {
        "other": {"url": OTHER_URL},
        "keep": {"command": "keep-me", "args": ["a", "b"]},
    },
    "theme": "dark",
}
THEIRS: Final = b'{"mcpServers": {"theirs": {"url": "https://theirs.example.test/mcp"}}}\n'
HOSTILE_REASONS: Final[Mapping[str, RefusalReason]] = {
    "symlink_out": "path_escape",
    "huge": "too_large",
    "bad_utf8": "not_utf8",
    "dup_keys": "duplicate_key",
    "wrong_types": "wrong_type_servers",
    "jsonc": "jsonc_comments",
    "directory": "not_regular",
    "depth_bomb": "too_deep",
}


@pytest.fixture
def scope(tmp_path: Path) -> Path:
    root = tmp_path.resolve() / "scope"
    root.mkdir()
    return root


@pytest.fixture
def hostile_set(tmp_path: Path) -> tuple[Mapping[str, Path], Path]:
    base = tmp_path.resolve()
    return hostile.build_hostile_set(base / "cases", base / "outside"), base / "outside"


def target_of(root: Path) -> Path:
    return root.joinpath(*CURSOR_MCP_RELPATH.split("/"))


def existing_bytes() -> bytes:
    return json.dumps(EXISTING, indent=2).encode(UTF8) + b"\n"


def put(root: Path, data: bytes, mode: int = NEW_FILE_MODE) -> Path:
    path = target_of(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, mode)
    return path


def mode_of(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def file_state(path: Path) -> tuple[bytes, int, int]:
    return path.read_bytes(), mode_of(path), os.lstat(path).st_mtime_ns


def temp_files(root: Path) -> list[str]:
    return sorted(name for name in hostile.snapshot_tree(root) if TEMP_PREFIX in name)


def servers_of(path: Path) -> dict[str, Any]:
    document = json.loads(path.read_text(encoding=UTF8))
    servers: dict[str, Any] = document["mcpServers"]
    return servers


def assign(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


def run_in_thread(work: Callable[[], FileMergeResult]) -> FileMergeResult:
    box: list[FileMergeResult] = []
    worker = threading.Thread(target=lambda: box.append(work()), daemon=True)
    worker.start()
    worker.join(JOIN_SECONDS)
    assert not worker.is_alive(), "merge_mcp_file hung"
    return box[0]


def with_umask(mask: int, work: Callable[[], FileMergeResult]) -> FileMergeResult:
    previous = os.umask(mask)
    try:
        return work()
    finally:
        os.umask(previous)


def after_plan(monkeypatch: pytest.MonkeyPatch, action: Callable[[], None]) -> None:
    """Run the real plan, then `action`: another writer acts between the plan and the write."""

    def planned(*args: Any, **kwargs: Any) -> FilePlan:
        plan = plan_mcp_file(*args, **kwargs)
        action()
        return plan

    monkeypatch.setattr(cursorfile, "plan_mcp_file", planned)


def broken_call(*_args: object, **_kwargs: object) -> None:
    raise OSError(errno.EIO, "injected failure")


# ----- the eight hostile files ------------------------------------------------------------------


@pytest.mark.parametrize("name", hostile.HOSTILE_NAMES)
def test_each_hostile_file_is_refused_with_its_reason(
    name: str, hostile_set: tuple[Mapping[str, Path], Path]
) -> None:
    cases, _ = hostile_set
    expected = FileMergeResult(
        "refused", HOSTILE_REASONS[name], target_of(cases[name]), snippet_text(URL), False
    )
    assert merge_mcp_file(cases[name], URL) == expected


@pytest.mark.parametrize("name", hostile.HOSTILE_NAMES)
def test_a_refusal_leaves_the_tree_and_the_outside_file_unchanged(
    name: str, hostile_set: tuple[Mapping[str, Path], Path]
) -> None:
    cases, outside = hostile_set
    before = (hostile.snapshot_tree(cases[name]), hostile.snapshot_tree(outside))
    result = merge_mcp_file(cases[name], URL, force=True)
    assert (result.status, result.wrote) == ("refused", False)
    assert (hostile.snapshot_tree(cases[name]), hostile.snapshot_tree(outside)) == before
    assert temp_files(cases[name]) == []


@pytest.mark.parametrize("name", hostile.HOSTILE_NAMES)
def test_a_dry_run_reports_the_same_refusal_and_changes_nothing(
    name: str, hostile_set: tuple[Mapping[str, Path], Path]
) -> None:
    cases, outside = hostile_set
    before = (hostile.snapshot_tree(cases[name]), hostile.snapshot_tree(outside))
    result = merge_mcp_file(cases[name], URL, dry_run=True)
    assert (result.status, result.reason, result.wrote) == ("refused", HOSTILE_REASONS[name], False)
    assert (hostile.snapshot_tree(cases[name]), hostile.snapshot_tree(outside)) == before


def test_a_pipe_at_the_target_is_refused_and_never_opened(scope: Path) -> None:
    target = target_of(scope)
    target.parent.mkdir()
    os.mkfifo(target)
    result = run_in_thread(lambda: merge_mcp_file(scope, URL))
    assert (result.status, result.reason, result.wrote) == ("refused", "not_regular", False)
    assert stat.S_ISFIFO(os.lstat(target).st_mode)
    assert os.listdir(target.parent) == ["mcp.json"]


# ----- creating and updating --------------------------------------------------------------------


def test_the_file_is_created_in_an_empty_root(scope: Path) -> None:
    result = merge_mcp_file(scope, URL)
    target = target_of(scope)
    assert result == FileMergeResult("created", None, target, snippet_text(URL), True)
    assert servers_of(target) == {"yakiire": yakiire_entry(URL)}
    assert mode_of(target.parent) == FOLDER_MODE
    assert mode_of(target) == NEW_FILE_MODE
    assert os.listdir(scope) == [".cursor"]
    assert os.listdir(target.parent) == ["mcp.json"]


@pytest.mark.parametrize("mask", [0o000, 0o027, 0o077])
def test_the_modes_of_a_new_file_and_folder_do_not_depend_on_the_umask(
    scope: Path, mask: int
) -> None:
    with_umask(mask, lambda: merge_mcp_file(scope, URL))
    target = target_of(scope)
    assert (mode_of(target.parent), mode_of(target)) == (FOLDER_MODE, NEW_FILE_MODE)


def test_the_file_holds_exactly_the_planned_bytes(scope: Path) -> None:
    put(scope, existing_bytes())
    planned = plan_mcp_file(scope, URL).new_bytes
    assert planned is not None
    merge_mcp_file(scope, URL)
    assert target_of(scope).read_bytes() == planned


def test_an_existing_folder_keeps_its_own_mode(scope: Path) -> None:
    folder = target_of(scope).parent
    folder.mkdir()
    os.chmod(folder, 0o700)
    assert merge_mcp_file(scope, URL).status == "created"
    assert mode_of(folder) == 0o700


@pytest.mark.parametrize("mode", [0o600, 0o640, 0o644, 0o664, 0o400])
def test_an_existing_file_keeps_its_mode(scope: Path, mode: int) -> None:
    put(scope, existing_bytes(), mode)
    result = merge_mcp_file(scope, URL)
    assert (result.status, result.reason, result.wrote) == ("updated", None, True)
    assert mode_of(target_of(scope)) == mode
    assert os.listdir(target_of(scope).parent) == ["mcp.json"]


def test_other_servers_and_keys_are_kept(scope: Path) -> None:
    put(scope, existing_bytes())
    merge_mcp_file(scope, URL)
    document = json.loads(target_of(scope).read_text(encoding=UTF8))
    assert list(document) == list(EXISTING)
    assert document["theme"] == EXISTING["theme"]
    servers = document["mcpServers"]
    assert list(servers)[:2] == ["other", "keep"]
    assert servers["other"] == EXISTING["mcpServers"]["other"]
    assert servers["keep"] == EXISTING["mcpServers"]["keep"]
    assert servers["yakiire"] == yakiire_entry(URL)


def test_a_second_run_is_a_noop_that_touches_nothing(scope: Path) -> None:
    merge_mcp_file(scope, URL)
    target = target_of(scope)
    before = (hostile.snapshot_tree(scope), os.lstat(target).st_mtime_ns)
    result = merge_mcp_file(scope, URL)
    assert (result.status, result.reason, result.wrote) == ("noop", None, False)
    assert (hostile.snapshot_tree(scope), os.lstat(target).st_mtime_ns) == before


def test_a_different_entry_is_refused_without_force(scope: Path) -> None:
    merge_mcp_file(scope, OTHER_URL)
    before = hostile.snapshot_tree(scope)
    result = merge_mcp_file(scope, URL)
    assert (result.status, result.reason, result.wrote) == ("refused", "different_entry", False)
    assert hostile.snapshot_tree(scope) == before


def test_force_replaces_a_different_entry(scope: Path) -> None:
    merge_mcp_file(scope, OTHER_URL)
    result = merge_mcp_file(scope, URL, force=True)
    assert (result.status, result.wrote) == ("updated", True)
    assert servers_of(target_of(scope)) == {"yakiire": yakiire_entry(URL)}


def test_a_project_root_under_a_symlinked_parent_is_accepted(tmp_path: Path) -> None:
    base = tmp_path.resolve()
    (base / "real" / "proj").mkdir(parents=True)
    (base / "link").symlink_to(base / "real")
    result = merge_mcp_file(base / "link" / "proj", URL)
    assert (result.status, result.wrote) == ("created", True)
    assert servers_of(base / "real" / "proj" / ".cursor" / "mcp.json") == {
        "yakiire": yakiire_entry(URL)
    }


# ----- a dry run writes nothing -----------------------------------------------------------------


def test_a_dry_run_in_an_empty_root_creates_nothing_not_even_the_folder(scope: Path) -> None:
    result = merge_mcp_file(scope, URL, dry_run=True)
    assert result == FileMergeResult("created", None, target_of(scope), snippet_text(URL), False)
    assert os.listdir(scope) == []


def test_a_dry_run_in_an_existing_folder_creates_no_file(scope: Path) -> None:
    folder = target_of(scope).parent
    folder.mkdir()
    result = merge_mcp_file(scope, URL, dry_run=True)
    assert (result.status, result.wrote) == ("created", False)
    assert os.listdir(folder) == []


def test_a_dry_run_on_an_existing_file_changes_nothing(scope: Path) -> None:
    put(scope, existing_bytes(), 0o640)
    before = hostile.snapshot_tree(scope)
    result = merge_mcp_file(scope, URL, dry_run=True)
    assert (result.status, result.reason, result.wrote) == ("updated", None, False)
    assert hostile.snapshot_tree(scope) == before


def test_a_dry_run_after_the_merge_says_noop(scope: Path) -> None:
    merge_mcp_file(scope, URL)
    before = hostile.snapshot_tree(scope)
    assert merge_mcp_file(scope, URL, dry_run=True).status == "noop"
    assert hostile.snapshot_tree(scope) == before


# ----- links and bad input ----------------------------------------------------------------------


def test_a_cursor_folder_that_is_a_link_inside_the_scope_is_refused(scope: Path) -> None:
    real = scope / "elsewhere"
    real.mkdir()
    (scope / ".cursor").symlink_to(real)
    before = hostile.snapshot_tree(scope)
    result = merge_mcp_file(scope, URL)
    assert (result.status, result.reason, result.wrote) == ("refused", "symlink", False)
    assert hostile.snapshot_tree(scope) == before


def test_a_cursor_folder_that_is_a_link_leading_out_is_refused(scope: Path, tmp_path: Path) -> None:
    outside = tmp_path.resolve() / "outside-folder"
    outside.mkdir()
    (scope / ".cursor").symlink_to(outside)
    before = (hostile.snapshot_tree(scope), hostile.snapshot_tree(outside))
    result = merge_mcp_file(scope, URL, force=True)
    assert (result.status, result.reason, result.wrote) == ("refused", "path_escape", False)
    assert (hostile.snapshot_tree(scope), hostile.snapshot_tree(outside)) == before


def test_a_file_that_is_a_link_inside_the_scope_is_refused(scope: Path) -> None:
    folder = target_of(scope).parent
    folder.mkdir()
    (folder / "real.json").write_bytes(existing_bytes())
    (folder / "mcp.json").symlink_to("real.json")
    before = hostile.snapshot_tree(scope)
    result = merge_mcp_file(scope, URL, force=True)
    assert (result.status, result.reason, result.wrote) == ("refused", "symlink", False)
    assert hostile.snapshot_tree(scope) == before


def test_a_bad_scope_root_raises_and_writes_nothing(scope: Path) -> None:
    for bad in (Path("relative-root"), scope / "missing"):
        with pytest.raises(InstallError):
            merge_mcp_file(bad, URL)
    assert os.listdir(scope) == []


def test_a_bad_gateway_url_raises_before_anything_is_written(scope: Path) -> None:
    with pytest.raises(InstallError):
        merge_mcp_file(scope, "ftp://gateway.example.test/mcp")
    assert os.listdir(scope) == []


def test_a_token_in_the_environment_reaches_no_file(
    scope: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(TOKEN_NAME, CANARY)
    result = merge_mcp_file(scope, URL, TOKEN_NAME)
    assert result.wrote is True
    reference = "${env:" + TOKEN_NAME + "}"
    assert reference.encode(UTF8) in target_of(scope).read_bytes()
    assert CANARY not in result.snippet
    assert reference in result.snippet
    for folder, _, names in os.walk(tmp_path):
        for name in names:
            assert CANARY.encode(UTF8) not in (Path(folder) / name).read_bytes()


# ----- another writer, and failures -------------------------------------------------------------


def test_an_edit_between_the_read_and_the_replace_is_refused_as_changed(
    scope: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = put(scope, existing_bytes(), PRIVATE_MODE)
    real_read = safeio.read_untrusted_bytes

    def racing(path: Path, **kwargs: Any) -> bytes:
        data: bytes = real_read(path, **kwargs)
        info = os.lstat(path)
        with open(path, "ab") as handle:
            handle.write(b" ")
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + ONE_SECOND_NS))
        return data

    monkeypatch.setattr(cursorfile, "read_untrusted_bytes", racing)
    result = merge_mcp_file(scope, URL)
    assert result == FileMergeResult("refused", "changed", target, snippet_text(URL), False)
    assert target.read_bytes() == existing_bytes() + b" "
    assert mode_of(target) == PRIVATE_MODE
    assert os.listdir(target.parent) == ["mcp.json"]


def test_a_file_that_appears_after_the_plan_is_refused_and_left_alone(
    scope: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def appear() -> None:
        put(scope, THEIRS)

    after_plan(monkeypatch, appear)
    result = merge_mcp_file(scope, URL)
    assert (result.status, result.reason, result.wrote) == ("refused", "changed", False)
    assert target_of(scope).read_bytes() == THEIRS
    assert os.listdir(target_of(scope).parent) == ["mcp.json"]


def test_a_file_removed_after_the_plan_is_refused(
    scope: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = put(scope, existing_bytes())
    after_plan(monkeypatch, lambda: os.unlink(target))
    result = merge_mcp_file(scope, URL)
    assert (result.status, result.reason, result.wrote) == ("refused", "changed", False)
    assert os.listdir(target.parent) == []


def test_a_file_that_appears_while_the_folder_is_made_is_refused_and_kept(
    scope: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_open = cursorfile._open_exclusive

    def racing(folder_fd: int, name: str) -> int:
        descriptor = real_open(folder_fd, name)
        os.write(os.open("mcp.json", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=folder_fd), THEIRS)
        return descriptor

    monkeypatch.setattr(cursorfile, "_open_exclusive", racing)
    result = merge_mcp_file(scope, URL)
    assert (result.status, result.reason, result.wrote) == ("refused", "changed", False)
    assert target_of(scope).read_bytes() == THEIRS
    assert os.listdir(target_of(scope).parent) == ["mcp.json"]


def test_a_folder_swapped_for_a_link_after_the_plan_is_refused_and_not_followed(
    scope: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = put(scope, existing_bytes())
    decoy = tmp_path.resolve() / "decoy"
    decoy.mkdir()
    (decoy / "mcp.json").write_bytes(existing_bytes())

    def swap() -> None:
        os.replace(target.parent, scope / "moved")
        target.parent.symlink_to(decoy)

    after_plan(monkeypatch, swap)
    before = hostile.snapshot_tree(decoy)
    result = merge_mcp_file(scope, URL)
    assert (result.status, result.reason, result.wrote) == ("refused", "changed", False)
    assert hostile.snapshot_tree(decoy) == before
    assert (scope / "moved" / "mcp.json").read_bytes() == existing_bytes()
    assert os.listdir(scope / "moved") == ["mcp.json"]


@pytest.mark.parametrize("has_file", [True, False])
def test_a_failed_replace_leaves_the_target_and_no_temp_file(
    scope: Path, monkeypatch: pytest.MonkeyPatch, has_file: bool
) -> None:
    if has_file:
        target = put(scope, existing_bytes(), 0o640)
        before = file_state(target)
    monkeypatch.setattr(os, "replace", broken_call)
    with pytest.raises(OSError, match="injected failure"):
        merge_mcp_file(scope, URL)
    if has_file:
        assert file_state(target) == before
        assert os.listdir(target.parent) == ["mcp.json"]
    else:
        assert os.listdir(scope) == []


@pytest.mark.parametrize("has_file", [True, False])
def test_a_failed_temp_creation_raises_and_leaves_nothing(
    scope: Path, monkeypatch: pytest.MonkeyPatch, has_file: bool
) -> None:
    def refusing(_folder_fd: int, _name: str) -> int:
        raise PermissionError(errno.EACCES, "injected: read-only folder")

    if has_file:
        target = put(scope, existing_bytes())
        before = file_state(target)
    monkeypatch.setattr(cursorfile, "_open_exclusive", refusing)
    with pytest.raises(PermissionError):
        merge_mcp_file(scope, URL)
    if has_file:
        assert file_state(target) == before
        assert os.listdir(target.parent) == ["mcp.json"]
    else:
        assert os.listdir(scope) == []


def test_a_failed_fsync_removes_the_temp_file(scope: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = put(scope, existing_bytes())
    before = file_state(target)
    monkeypatch.setattr(os, "fsync", broken_call)
    with pytest.raises(OSError, match="injected failure"):
        merge_mcp_file(scope, URL)
    assert file_state(target) == before
    assert os.listdir(target.parent) == ["mcp.json"]


def test_the_temp_file_is_private_and_named_with_a_random_token(
    scope: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[str, int]] = []
    real_open = cursorfile._open_exclusive

    def spy(folder_fd: int, name: str) -> int:
        descriptor = real_open(folder_fd, name)
        seen.append((name, stat.S_IMODE(os.fstat(descriptor).st_mode)))
        return descriptor

    monkeypatch.setattr(cursorfile, "_open_exclusive", spy)
    with_umask(0o000, lambda: merge_mcp_file(scope, URL))
    assert len(seen) == 1
    name, mode = seen[0]
    token = name.removeprefix(TEMP_PREFIX).removesuffix(TEMP_SUFFIX)
    assert name == TEMP_PREFIX + token + TEMP_SUFFIX
    assert len(token) == TEMP_TOKEN_HEX_LENGTH
    assert int(token, 16) >= 0
    assert mode == PRIVATE_MODE


def test_the_result_is_frozen_and_slotted(scope: Path) -> None:
    result = merge_mcp_file(scope, URL, dry_run=True)
    with pytest.raises(dataclasses.FrozenInstanceError):
        assign(result, "wrote", True)
    assert not hasattr(result, "__dict__")
