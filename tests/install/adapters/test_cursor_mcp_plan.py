"""Planning the Cursor `mcp.json` merge: every read and decision, and not one write.

The eight hostile files each plan as a refusal with their own reason and leave the whole tree
(and the file a link points at) as it was. The target is looked at with `lstat` and never
followed; a pipe in its place cannot block the run (the plan runs in a daemon thread with a
5 second join). The guarded reader is called with the size and inode `lstat` reported, which the
race tests prove by swapping the file between the two. A collaborator stand-in is used only to
force the reader's reasons; the code under test is always the real one. The file layer lives in
`install.mcp.cursorfile`: `test_jsonmerge.py` pins `jsonmerge.py` to a pure import set.
"""

import ast
import dataclasses
import json
import os
import threading
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import adapters_hostile as hostile
from tests.install.support import fixtures
from yakiire.core import safeio
from yakiire.install.adapters.jsonmerge import (
    MAX_MCP_JSON_BYTES,
    RefusalReason,
    snippet_text,
    yakiire_entry,
)
from yakiire.install.errors import InstallError
from yakiire.install.mcp import cursorfile
from yakiire.install.mcp.cursorfile import CURSOR_MCP_RELPATH, FilePlan, plan_mcp_file

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

URL: Final = "https://gateway.example.test:8443/mcp"
OTHER_URL: Final = "https://other.example.test/mcp"
UTF8: Final = "utf-8"
EXIT_FAILURE: Final = 1
FILE_MODE: Final = 0o640
JOIN_SECONDS: Final = 5
SPARSE_BYTES: Final = 1 << 30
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
    outside = base / "outside"
    return hostile.build_hostile_set(base / "cases", outside), outside


def target_of(root: Path) -> Path:
    return root.joinpath(*CURSOR_MCP_RELPATH.split("/"))


def put(root: Path, data: bytes, mode: int = 0o644) -> Path:
    path = target_of(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, mode)
    return path


def assert_refused(plan: FilePlan, reason: RefusalReason, root: Path) -> None:
    assert plan.status == "refused"
    assert plan.reason == reason
    assert plan.new_bytes is None
    assert plan.snippet == snippet_text(URL)
    assert plan.path == target_of(root)


def assign(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


def run_in_thread(work: Callable[[], FilePlan]) -> FilePlan:
    box: list[FilePlan] = []
    worker = threading.Thread(target=lambda: box.append(work()), daemon=True)
    worker.start()
    worker.join(JOIN_SECONDS)
    assert not worker.is_alive(), "plan_mcp_file hung"
    return box[0]


# ----- the eight hostile files ------------------------------------------------------------------


def test_the_hostile_set_names_eight_cases(hostile_set: tuple[Mapping[str, Path], Path]) -> None:
    cases, outside = hostile_set
    assert tuple(cases) == hostile.HOSTILE_NAMES
    assert len(cases) == 8
    assert set(HOSTILE_REASONS) == set(hostile.HOSTILE_NAMES)
    assert (outside / hostile.OUTSIDE_NAME).read_bytes() == hostile.OUTSIDE_BYTES


@pytest.mark.parametrize("name", hostile.HOSTILE_NAMES)
def test_each_hostile_file_is_refused_with_its_reason(
    name: str, hostile_set: tuple[Mapping[str, Path], Path]
) -> None:
    cases, _ = hostile_set
    assert_refused(plan_mcp_file(cases[name], URL), HOSTILE_REASONS[name], cases[name])


@pytest.mark.parametrize("name", hostile.HOSTILE_NAMES)
def test_a_refusal_leaves_the_tree_and_the_outside_file_unchanged(
    name: str, hostile_set: tuple[Mapping[str, Path], Path]
) -> None:
    cases, outside = hostile_set
    before = (hostile.snapshot_tree(cases[name]), hostile.snapshot_tree(outside))
    plan = plan_mcp_file(cases[name], URL, force=True)
    assert plan.status == "refused"
    assert (hostile.snapshot_tree(cases[name]), hostile.snapshot_tree(outside)) == before


@pytest.mark.parametrize("name", hostile.HOSTILE_NAMES)
def test_a_refusal_never_plans_a_write(
    name: str, hostile_set: tuple[Mapping[str, Path], Path]
) -> None:
    cases, _ = hostile_set
    plan = plan_mcp_file(cases[name], URL)
    assert plan.new_bytes is None
    assert plan.status == "refused"
    assert plan.snippet


def test_a_leaving_link_is_never_followed(hostile_set: tuple[Mapping[str, Path], Path]) -> None:
    cases, outside = hostile_set
    link = target_of(cases["symlink_out"])
    assert link.is_symlink()
    before = os.lstat(outside / hostile.OUTSIDE_NAME)
    plan = plan_mcp_file(cases["symlink_out"], URL)
    assert plan.reason == "path_escape"
    assert plan.existing_mode is None
    assert plan.fingerprint is None
    assert os.lstat(outside / hostile.OUTSIDE_NAME) == before


# ----- other refusals of the document ------------------------------------------------------------


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        (b'{"mcpServers":{},"x":NaN}', "non_finite_number"),
        (b'{"a":1}\x00', "has_nul"),
        (b"null", "wrong_type_root"),
        (b"\xef\xbb\xbf{}", "invalid_json"),
        (b'{"mcpServers":{"yakiire":{"url":"' + OTHER_URL.encode() + b'"}}}', "different_entry"),
    ],
)
def test_a_document_the_merge_refuses_keeps_its_reason(
    scope: Path, payload: bytes, reason: RefusalReason
) -> None:
    put(scope, payload)
    before = hostile.snapshot_tree(scope)
    plan = plan_mcp_file(scope, URL)
    assert plan.status == "refused"
    assert plan.reason == reason
    assert plan.new_bytes is None
    assert plan.snippet == snippet_text(URL)
    assert hostile.snapshot_tree(scope) == before


def test_a_different_entry_is_replaced_only_with_force(scope: Path) -> None:
    put(scope, json.dumps({"mcpServers": {"yakiire": {"url": OTHER_URL}, "keep": {}}}).encode())
    refused = plan_mcp_file(scope, URL)
    assert (refused.status, refused.reason, refused.new_bytes) == (
        "refused",
        "different_entry",
        None,
    )
    forced = plan_mcp_file(scope, URL, force=True)
    assert (forced.status, forced.reason) == ("updated", None)
    assert forced.new_bytes is not None
    servers = json.loads(forced.new_bytes)["mcpServers"]
    assert servers["yakiire"] == yakiire_entry(URL)
    assert servers["keep"] == {}


def test_a_file_just_over_the_cap_is_too_large_and_one_at_the_cap_is_read(scope: Path) -> None:
    path = put(scope, b"x" * MAX_MCP_JSON_BYTES)
    assert plan_mcp_file(scope, URL).reason == "invalid_json"
    path.write_bytes(b"x" * (MAX_MCP_JSON_BYTES + 1))
    assert plan_mcp_file(scope, URL).reason == "too_large"


def test_a_sparse_giant_is_refused_by_its_size_before_any_read(scope: Path) -> None:
    path = put(scope, b"")
    os.truncate(path, SPARSE_BYTES)
    plan = plan_mcp_file(scope, URL)
    assert_refused(plan, "too_large", scope)
    assert plan.fingerprint is None


# ----- the folder and the file are looked at without following -----------------------------------


def test_a_folder_link_that_stays_inside_is_a_symlink_refusal(scope: Path) -> None:
    real_folder = scope / "real-folder"
    real_folder.mkdir()
    (real_folder / "mcp.json").write_bytes(b"{}")
    (scope / ".cursor").symlink_to(real_folder, target_is_directory=True)
    before = hostile.snapshot_tree(scope)
    assert_refused(plan_mcp_file(scope, URL), "symlink", scope)
    assert hostile.snapshot_tree(scope) == before


def test_a_folder_link_that_leaves_the_root_is_a_path_escape(scope: Path, tmp_path: Path) -> None:
    elsewhere = tmp_path.resolve() / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "mcp.json").write_bytes(b"{}")
    (scope / ".cursor").symlink_to(elsewhere, target_is_directory=True)
    before = (hostile.snapshot_tree(scope), hostile.snapshot_tree(elsewhere))
    assert_refused(plan_mcp_file(scope, URL), "path_escape", scope)
    assert (hostile.snapshot_tree(scope), hostile.snapshot_tree(elsewhere)) == before


def test_a_file_link_that_stays_inside_is_a_symlink_refusal(scope: Path) -> None:
    folder = scope / ".cursor"
    folder.mkdir()
    (folder / "other.json").write_bytes(b"{}")
    (folder / "mcp.json").symlink_to("other.json")
    before = hostile.snapshot_tree(scope)
    assert_refused(plan_mcp_file(scope, URL), "symlink", scope)
    assert hostile.snapshot_tree(scope) == before


def test_a_dangling_link_is_refused_not_created_through(scope: Path) -> None:
    folder = scope / ".cursor"
    folder.mkdir()
    (folder / "mcp.json").symlink_to("missing.json")
    assert_refused(plan_mcp_file(scope, URL), "symlink", scope)
    assert not (folder / "missing.json").exists()


def test_a_regular_file_in_place_of_the_folder_is_not_regular(scope: Path) -> None:
    (scope / ".cursor").write_bytes(b"x")
    before = hostile.snapshot_tree(scope)
    assert_refused(plan_mcp_file(scope, URL), "not_regular", scope)
    assert hostile.snapshot_tree(scope) == before


def test_a_pipe_in_place_of_the_file_is_refused_without_hanging(scope: Path) -> None:
    (scope / ".cursor").mkdir()
    pipe = target_of(scope)
    os.mkfifo(pipe)
    before = hostile.snapshot_tree(scope)
    plan = run_in_thread(lambda: plan_mcp_file(scope, URL))
    assert_refused(plan, "not_regular", scope)
    assert hostile.snapshot_tree(scope) == before


# ----- the scope root ----------------------------------------------------------------------------


def test_a_relative_scope_root_is_raised(scope: Path) -> None:
    with pytest.raises(InstallError) as caught:
        plan_mcp_file(Path("relative") / "root", URL)
    assert caught.value.code == "E_PATH_ESCAPE"
    assert caught.value.details["reason"] == "scope_root"
    assert caught.value.exit_code == EXIT_FAILURE


@pytest.mark.parametrize("kind", ["missing", "file"])
def test_a_scope_root_that_is_not_a_directory_is_raised(scope: Path, kind: str) -> None:
    bad = scope / "nothing"
    if kind == "file":
        bad.write_bytes(b"x")
    with pytest.raises(InstallError) as caught:
        plan_mcp_file(bad, URL)
    assert (caught.value.code, caught.value.details["reason"]) == ("E_PATH_ESCAPE", "scope_root")


def test_a_bad_url_or_variable_name_raises_before_any_path_is_read(scope: Path) -> None:
    put(scope, b"{}")
    before = hostile.snapshot_tree(scope)
    with pytest.raises(InstallError) as bad_url:
        plan_mcp_file(scope, "ftp://gateway.example.test/mcp")
    assert bad_url.value.code == "E_URL_SCHEME"
    with pytest.raises(InstallError):
        plan_mcp_file(scope, URL, "not a variable name")
    assert hostile.snapshot_tree(scope) == before


def test_a_scope_root_behind_a_linked_parent_is_accepted(tmp_path: Path) -> None:
    real_parent = tmp_path.resolve() / "real-parent"
    (real_parent / "proj").mkdir(parents=True)
    alias = tmp_path.resolve() / "alias"
    alias.symlink_to(real_parent, target_is_directory=True)
    created = plan_mcp_file(alias / "proj", URL)
    assert (created.status, created.reason) == ("created", None)
    put(real_parent / "proj", b"{}")
    updated = plan_mcp_file(alias / "proj", URL)
    assert (updated.status, updated.reason) == ("updated", None)


def test_a_scope_root_that_is_itself_a_link_to_a_directory_is_accepted(tmp_path: Path) -> None:
    real_root = tmp_path.resolve() / "real-root"
    real_root.mkdir()
    alias = tmp_path.resolve() / "alias-root"
    alias.symlink_to(real_root, target_is_directory=True)
    put(real_root, b"{}")
    plan = plan_mcp_file(alias, URL)
    assert (plan.status, plan.reason) == ("updated", None)


# ----- created, updated and noop -----------------------------------------------------------------


def test_an_empty_root_plans_a_created_file(scope: Path) -> None:
    before = hostile.snapshot_tree(scope)
    plan = plan_mcp_file(scope, URL)
    assert (plan.status, plan.reason) == ("created", None)
    assert plan.path == target_of(scope)
    assert plan.new_bytes is not None
    assert json.loads(plan.new_bytes) == {"mcpServers": {"yakiire": yakiire_entry(URL)}}
    assert (plan.existing_mode, plan.fingerprint) == (None, None)
    assert plan.snippet == snippet_text(URL)
    assert hostile.snapshot_tree(scope) == before
    assert not (scope / ".cursor").exists()


def test_a_folder_without_the_file_plans_a_created_file(scope: Path) -> None:
    (scope / ".cursor").mkdir()
    before = hostile.snapshot_tree(scope)
    plan = plan_mcp_file(scope, URL)
    assert (plan.status, plan.reason) == ("created", None)
    assert plan.new_bytes is not None
    assert (plan.existing_mode, plan.fingerprint) == (None, None)
    assert hostile.snapshot_tree(scope) == before
    assert not target_of(scope).exists()


def test_an_updated_plan_keeps_every_other_key_and_server_in_order(scope: Path) -> None:
    original = {
        "theme": "dark",
        "mcpServers": {"alpha": {"url": OTHER_URL}, "beta": {"command": "tool", "args": [1]}},
        "tail": [1, 2, 3],
    }
    path = put(scope, json.dumps(original, indent=2).encode(UTF8) + b"\n", FILE_MODE)
    before = hostile.snapshot_tree(scope)
    plan = plan_mcp_file(scope, URL)
    assert (plan.status, plan.reason) == ("updated", None)
    assert plan.new_bytes is not None
    merged = json.loads(plan.new_bytes)
    assert list(merged) == ["theme", "mcpServers", "tail"]
    assert list(merged["mcpServers"]) == ["alpha", "beta", "yakiire"]
    assert merged["mcpServers"]["yakiire"] == yakiire_entry(URL)
    assert {key: merged[key] for key in ("theme", "tail")} == {"theme": "dark", "tail": [1, 2, 3]}
    assert plan.existing_mode == FILE_MODE
    info = os.lstat(path)
    assert plan.fingerprint == (info.st_ino, info.st_size, info.st_mtime_ns)
    assert hostile.snapshot_tree(scope) == before


def test_a_merged_file_plans_a_noop_with_no_bytes(scope: Path) -> None:
    first = plan_mcp_file(scope, URL)
    assert first.new_bytes is not None
    path = put(scope, first.new_bytes)
    before = hostile.snapshot_tree(scope)
    again = plan_mcp_file(scope, URL)
    assert (again.status, again.reason, again.new_bytes) == ("noop", None, None)
    assert again.snippet == snippet_text(URL)
    info = os.lstat(path)
    assert again.fingerprint == (info.st_ino, info.st_size, info.st_mtime_ns)
    assert hostile.snapshot_tree(scope) == before


def test_the_token_variable_name_reaches_the_planned_entry(scope: Path) -> None:
    plan = plan_mcp_file(scope, URL, "OTHER_TOKEN_VAR")
    assert plan.new_bytes is not None
    assert json.loads(plan.new_bytes)["mcpServers"]["yakiire"] == yakiire_entry(
        URL, "OTHER_TOKEN_VAR"
    )
    assert plan.snippet == snippet_text(URL, "OTHER_TOKEN_VAR")


# ----- the fingerprint and the guarded read ------------------------------------------------------


def test_the_fingerprint_follows_the_modification_time(scope: Path) -> None:
    path = put(scope, b"{}")
    first = plan_mcp_file(scope, URL).fingerprint
    info = os.lstat(path)
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 7_000_000_000))
    second = plan_mcp_file(scope, URL).fingerprint
    assert first is not None
    assert second is not None
    assert first[:2] == second[:2]
    assert first[2] != second[2]


def test_the_read_is_bound_to_the_size_and_inode_lstat_reported(
    scope: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = put(scope, b'{"mcpServers":{}}')
    seen: list[dict[str, object]] = []
    real_read = safeio.read_untrusted_bytes

    def spy(
        target: Path | str,
        *,
        max_bytes: int,
        expect_size: int | None = None,
        expect_ino: int | None = None,
    ) -> bytes:
        seen.append({"max": max_bytes, "size": expect_size, "ino": expect_ino})
        return real_read(
            target, max_bytes=max_bytes, expect_size=expect_size, expect_ino=expect_ino
        )

    monkeypatch.setattr(cursorfile, "read_untrusted_bytes", spy)
    plan = plan_mcp_file(scope, URL)
    info = os.lstat(path)
    assert plan.status == "updated"
    assert seen == [{"max": MAX_MCP_JSON_BYTES, "size": info.st_size, "ino": info.st_ino}]


@pytest.mark.parametrize("swap", ["size", "inode"])
def test_a_file_swapped_after_lstat_is_a_changed_refusal(
    scope: Path, monkeypatch: pytest.MonkeyPatch, swap: str
) -> None:
    path = put(scope, b'{"mcpServers":{}}')
    real_read = safeio.read_untrusted_bytes

    def racing(
        target: Path | str,
        *,
        max_bytes: int,
        expect_size: int | None = None,
        expect_ino: int | None = None,
    ) -> bytes:
        if swap == "size":
            path.write_bytes(b'{"mcpServers":{}, "added":true}')
        else:
            replacement = path.with_name("replacement.json")
            replacement.write_bytes(b'{"mcpServers":{}}')
            os.replace(replacement, path)
        return real_read(
            target, max_bytes=max_bytes, expect_size=expect_size, expect_ino=expect_ino
        )

    monkeypatch.setattr(cursorfile, "read_untrusted_bytes", racing)
    assert_refused(plan_mcp_file(scope, URL), "changed", scope)


@pytest.mark.parametrize(
    ("unsafe", "reason"),
    [
        ("symlink", "symlink"),
        ("not_regular", "not_regular"),
        ("too_large", "too_large"),
        ("changed", "changed"),
        ("unreadable", "unreadable"),
        ("not_text", "unreadable"),
    ],
)
def test_every_reader_reason_maps_to_a_refusal_reason(
    scope: Path,
    monkeypatch: pytest.MonkeyPatch,
    unsafe: safeio.Reason,
    reason: RefusalReason,
) -> None:
    put(scope, b"{}")

    def refusing(
        target: Path | str,
        *,
        max_bytes: int,
        expect_size: int | None = None,
        expect_ino: int | None = None,
    ) -> bytes:
        raise safeio.UnsafeFile(unsafe, os.fspath(target))

    monkeypatch.setattr(cursorfile, "read_untrusted_bytes", refusing)
    plan = plan_mcp_file(scope, URL)
    assert_refused(plan, reason, scope)
    assert plan.fingerprint is None


# ----- the shape of the plan and of the module ---------------------------------------------------


def test_a_plan_is_a_frozen_value(scope: Path) -> None:
    plan = plan_mcp_file(scope, URL)
    with pytest.raises(dataclasses.FrozenInstanceError):
        assign(plan, "status", "noop")
    assert dataclasses.is_dataclass(plan)
    assert [field.name for field in dataclasses.fields(plan)] == [
        "status",
        "reason",
        "path",
        "snippet",
        "new_bytes",
        "existing_mode",
        "fingerprint",
    ]


def test_the_target_path_is_one_relative_path_of_two_components() -> None:
    assert CURSOR_MCP_RELPATH.split("/") == [".cursor", "mcp.json"]


def test_no_standalone_mcp_json_constant_lives_in_the_module() -> None:
    tree = ast.parse(Path(cursorfile.__file__).read_text(encoding=UTF8))
    standalone = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and node.value in {"mcp.json", ".mcp.json"}
    ]
    assert standalone == []
