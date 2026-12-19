"""The InstalledState observer (S03 step 9): read-only, hashes recorded dests, typed entries."""

import os
import sqlite3
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from typing import Any

import pytest

from tests.install.skillstore.persist_helpers import SCOPE, make_db, row
from tests.install.support import fixtures
from yakiire.core import folderhash
from yakiire.core.folderhash import FolderHasher, HashRefusalReason, HashRefused, folder_hash
from yakiire.install.observe import observe, observe_database, open_readonly
from yakiire.install.seam import InstalledState

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SECRET_TEXT = "super-secret-detail /private/very/secret/path"


class SpyHasher:
    """Records every path it is asked about, then answers like the real hasher."""

    def __init__(self) -> None:
        self.calls: list[Path] = []
        self._real = FolderHasher()

    def manifest(self, path: Any) -> Any:
        self.calls.append(Path(path))
        return self._real.manifest(path)


class RefusingHasher:
    def __init__(self, error: Any) -> None:
        self.error = error

    def manifest(self, path: Any) -> Any:
        raise self.error


def make_skill(base: Path, name: str = "slugify", body: str = "hello\n") -> Path:
    dest = base / name
    dest.mkdir(parents=True)
    (dest / "SKILL.md").write_text(f"---\nname: {name}\ndescription: d\n---\n{body}")
    return dest


def recorded(dest: Any, **changes: Any) -> Any:
    fields = {"target_path": dest, "installed_sha256": folder_hash(dest), "skill": dest.name}
    return row(**{**fields, **changes})


def only(observation: Any) -> Any:
    (entry,) = observation.entries
    return entry


def test_observe_intact_dest_matches_the_recorded_hash(tmp_path: Path) -> None:
    dest = make_skill(tmp_path)
    spy = SpyHasher()
    entry = only(observe([recorded(dest)], spy))
    assert (
        entry.state == "intact"
        and entry.observed_sha256 == folder_hash(dest)
        and entry.code is None
    )
    assert spy.calls == [dest]


def test_observe_state_rows_come_back_as_new_objects_with_the_observed_status(
    tmp_path: Path,
) -> None:
    dest = make_skill(tmp_path)
    original = recorded(dest, status="drifted")
    observation = observe([original], FolderHasher())
    assert observation.state.rows[0].status == "installed" and original.status == "drifted"
    assert isinstance(observation.state, InstalledState)
    with pytest.raises(FrozenInstanceError):
        field = "status"
        setattr(observation.state.rows[0], field, "missing")


def test_observe_edited_dest_is_drifted(tmp_path: Path) -> None:
    dest = make_skill(tmp_path)
    item = recorded(dest)
    (dest / "SKILL.md").write_text("edited")
    observation = observe([item], FolderHasher())
    entry = only(observation)
    assert entry.state == "drifted" and entry.observed_sha256 != item.installed_sha256
    assert observation.state.rows[0].status == "drifted"


def test_observe_absent_dest_is_missing_and_is_never_hashed(tmp_path: Path) -> None:
    spy = SpyHasher()
    observation = observe([row(target_path=tmp_path / "gone")], spy)
    assert only(observation).state == "missing" and observation.state.rows[0].status == "missing"
    assert spy.calls == []


def test_observe_dest_that_is_a_symlink_to_a_clean_copy_is_hostile_and_not_followed(
    tmp_path: Path,
) -> None:
    clean = make_skill(tmp_path / "elsewhere")
    link = tmp_path / "slugify"
    link.symlink_to(clean)
    spy = SpyHasher()
    entry = only(observe([row(target_path=link, installed_sha256=folder_hash(clean))], spy))
    assert (entry.state, entry.code) == ("hostile", "symlink_dest") and spy.calls == []


@pytest.mark.parametrize("kind", ["fifo", "file"])
def test_observe_dest_that_is_not_a_directory_is_hostile(tmp_path: Path, kind: Any) -> None:
    dest = tmp_path / "slugify"
    if kind == "fifo":
        os.mkfifo(dest)
    else:
        dest.write_text("x")
    spy = SpyHasher()
    entry = only(observe([row(target_path=dest)], spy))
    assert (entry.state, entry.code) == ("hostile", "not_a_directory") and spy.calls == []


@pytest.mark.parametrize(
    ("kind", "code"),
    [("symlink", "symlink_in_tree"), ("dangling", "symlink_in_tree"), ("fifo", "special_in_tree")],
)
def test_observe_a_member_the_hash_cannot_see_makes_the_tree_hostile(
    tmp_path: Path, kind: Any, code: Any
) -> None:
    dest = make_skill(tmp_path)
    item = recorded(dest)
    if kind == "fifo":
        os.mkfifo(dest / "pipe")
    else:
        (dest / "link").symlink_to(dest / "SKILL.md" if kind == "symlink" else tmp_path / "nowhere")
    entry = only(observe([item], FolderHasher()))
    assert (entry.state, entry.code) == ("hostile", code)
    assert entry.observed_sha256 is None


@pytest.mark.parametrize("reason", list(HashRefusalReason))
def test_observe_a_refused_hash_is_unreadable_with_the_reason_code_only(
    tmp_path: Path, reason: Any
) -> None:
    dest = make_skill(tmp_path)
    entry = only(observe([recorded(dest)], RefusingHasher(HashRefused(reason, SECRET_TEXT))))
    assert (entry.state, entry.code) == ("unreadable", reason.value)
    assert SECRET_TEXT not in repr(entry) and "secret" not in repr(entry)


def test_observe_an_os_error_is_unreadable_and_its_text_is_dropped(tmp_path: Path) -> None:
    dest = make_skill(tmp_path)
    entry = only(observe([recorded(dest)], RefusingHasher(PermissionError(13, SECRET_TEXT))))
    assert (entry.state, entry.code) == ("unreadable", "os_error")
    assert SECRET_TEXT not in repr(entry)


def test_observe_respects_the_hash_caps_of_core_folderhash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = make_skill(tmp_path)
    item = recorded(dest)
    for index in range(5):
        (dest / f"f{index}.txt").write_text("x")
    monkeypatch.setattr(folderhash, "MAX_FILES", 3)
    entry = only(observe([item], FolderHasher()))
    assert (entry.state, entry.code) == ("unreadable", "too_many_files")


def test_observe_hashes_exactly_the_recorded_dests_and_flags_the_unrecorded_ones(
    tmp_path: Path,
) -> None:
    root = tmp_path / "skills"
    first, second = make_skill(root, "one"), make_skill(root, "two")
    stray = make_skill(root, "stray")
    (root / ".hidden").mkdir()
    spy = SpyHasher()
    observation = observe([recorded(first), recorded(second)], spy, scan_roots=[root])
    assert sorted(spy.calls) == [first, second] and stray not in spy.calls
    assert observation.unrecorded == (stray,)


def test_observe_an_unrecorded_symlink_entry_is_flagged_and_not_followed(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    root.mkdir()
    (root / "alias").symlink_to(tmp_path)
    spy = SpyHasher()
    observation = observe([], spy, scan_roots=[root])
    assert observation.unrecorded == (root / "alias",) and spy.calls == []


def test_observe_scan_roots_that_are_missing_or_links_are_skipped(tmp_path: Path) -> None:
    real = tmp_path / "real"
    make_skill(real, "x")
    link = tmp_path / "linked-root"
    link.symlink_to(real)
    observation = observe([], SpyHasher(), scan_roots=[tmp_path / "none", link])
    assert observation.unrecorded == ()


def test_observe_removed_rows_are_neither_hashed_nor_part_of_the_state(tmp_path: Path) -> None:
    dest = make_skill(tmp_path)
    spy = SpyHasher()
    observation = observe([recorded(dest, status="removed")], spy)
    assert observation.entries == () and observation.state.rows == () and spy.calls == []


def test_observe_a_link_row_is_checked_by_lstat_and_never_hashed(tmp_path: Path) -> None:
    clean = make_skill(tmp_path / "store")
    link = tmp_path / "claude" / "slugify"
    link.parent.mkdir()
    link.symlink_to(clean)
    spy = SpyHasher()
    item = row(agent="claude-code", mode="symlink", target_path=link)
    assert only(observe([item], spy)).state == "linked" and spy.calls == []
    link.unlink()
    assert only(observe([item], spy)).state == "missing"
    link.mkdir()
    assert (only(observe([item], spy)).state, only(observe([item], spy)).code) == (
        "hostile",
        "not_a_link",
    )
    assert spy.calls == []


def test_observe_a_native_plugin_dir_is_hashed_like_any_directory(tmp_path: Path) -> None:
    dest = make_skill(tmp_path, "core-pr")
    spy = SpyHasher()
    item = recorded(
        dest, kind="plugin", plugin="core-pr", skill=None, mode="native", agent="claude-code"
    )
    assert only(observe([item], spy)).state == "intact" and spy.calls == [dest]


def test_observe_entries_follow_the_row_order_and_pair_each_row(tmp_path: Path) -> None:
    first, second = make_skill(tmp_path, "a"), make_skill(tmp_path, "b")
    items = [recorded(first), recorded(second)]
    observation = observe(items, FolderHasher())
    assert [e.row for e in observation.entries] == items
    assert replace(observation.state.rows[0], status="installed") == observation.state.rows[0]


def test_observe_database_reads_rows_and_leaves_the_file_untouched(tmp_path: Path) -> None:
    dest = make_skill(tmp_path / "skills")
    path = tmp_path / "yakiire.db"
    db = make_db(path)
    db.store.upsert_install(recorded(dest))
    db.conn.commit()
    db.conn.close()
    before = (
        path.read_bytes(),
        path.stat().st_mtime_ns,
        sorted(p.name for p in tmp_path.iterdir()),
    )
    observation = observe_database(path, FolderHasher(), scan_roots=[dest.parent])
    after = (path.read_bytes(), path.stat().st_mtime_ns, sorted(p.name for p in tmp_path.iterdir()))
    assert only(observation).state == "intact"
    assert before[:2] == after[:2]
    assert {n for n in after[2] if not n.endswith(("-wal", "-shm"))} == set(before[2])


def test_observe_database_that_does_not_exist_is_not_created(tmp_path: Path) -> None:
    path = tmp_path / "state" / "yakiire.db"
    observation = observe_database(path, SpyHasher())
    assert observation.entries == () and observation.state.rows == () and not path.parent.exists()


def test_observe_open_readonly_refuses_writes_and_a_missing_file_gives_none(tmp_path: Path) -> None:
    path = tmp_path / "yakiire.db"
    assert open_readonly(path) is None
    make_db(path).conn.close()
    conn = open_readonly(path)
    assert conn is not None
    with pytest.raises(sqlite3.OperationalError):
        conn.execute(
            "INSERT INTO ins_marketplace (id, name, url, created_at) VALUES ('1','a','u','t')"
        )
    conn.close()


def test_observe_works_with_the_real_hasher_on_a_tree_with_a_nested_directory(
    tmp_path: Path,
) -> None:
    dest = make_skill(tmp_path)
    (dest / "refs").mkdir()
    (dest / "refs" / "a.md").write_text("a")
    assert only(observe([recorded(dest)], FolderHasher())).state == "intact"
    assert SCOPE.name == "scope"


# --- fix round: what the PLANNER sees of a hostile or unreadable dest (LENS-1) -----------------


def scenario_symlink_dest(base: Path) -> tuple[Any, Any]:
    clean = make_skill(base / "elsewhere")
    link = base / "slugify"
    link.symlink_to(clean)
    return row(target_path=link, installed_sha256=folder_hash(clean)), FolderHasher()


def scenario_fifo_dest(base: Path) -> tuple[Any, Any]:
    dest = base / "slugify"
    os.mkfifo(dest)
    return row(target_path=dest), FolderHasher()


def scenario_file_dest(base: Path) -> tuple[Any, Any]:
    dest = base / "slugify"
    dest.write_text("x")
    return row(target_path=dest), FolderHasher()


def scenario_symlink_in_tree(base: Path) -> tuple[Any, Any]:
    dest = make_skill(base)
    item = recorded(dest)
    (dest / "link").symlink_to(dest / "SKILL.md")
    return item, FolderHasher()


def scenario_fifo_in_tree(base: Path) -> tuple[Any, Any]:
    dest = make_skill(base)
    item = recorded(dest)
    os.mkfifo(dest / "pipe")
    return item, FolderHasher()


def scenario_dir_where_a_link_belongs(base: Path) -> tuple[Any, Any]:
    dest = base / "slugify"
    dest.mkdir()
    return row(agent="claude-code", mode="symlink", target_path=dest), FolderHasher()


def scenario_refused_hash(base: Path) -> tuple[Any, Any]:
    dest = make_skill(base)
    error = HashRefused(next(iter(HashRefusalReason)), SECRET_TEXT)
    return recorded(dest), RefusingHasher(error)


def scenario_os_error(base: Path) -> tuple[Any, Any]:
    dest = make_skill(base)
    return recorded(dest), RefusingHasher(PermissionError(13, SECRET_TEXT))


def scenario_lstat_fails(base: Path) -> tuple[Any, Any]:
    plain = base / "plain"
    plain.write_text("x")
    return row(target_path=plain / "slugify"), FolderHasher()


DRIFT_SCENARIOS: dict[str, Any] = {
    "symlink-dest": (scenario_symlink_dest, "hostile"),
    "fifo-dest": (scenario_fifo_dest, "hostile"),
    "file-dest": (scenario_file_dest, "hostile"),
    "symlink-in-tree": (scenario_symlink_in_tree, "hostile"),
    "fifo-in-tree": (scenario_fifo_in_tree, "hostile"),
    "dir-where-a-link-belongs": (scenario_dir_where_a_link_belongs, "hostile"),
    "refused-hash": (scenario_refused_hash, "unreadable"),
    "os-error": (scenario_os_error, "unreadable"),
    "lstat-fails": (scenario_lstat_fails, "unreadable"),
}


@pytest.mark.parametrize("name", sorted(DRIFT_SCENARIOS))
def test_observe_a_hostile_or_unreadable_dest_reaches_the_planner_as_drifted(
    tmp_path: Path, name: Any
) -> None:
    build, expected = DRIFT_SCENARIOS[name]
    item, hasher = build(tmp_path)
    observation = observe([item], hasher)
    assert only(observation).state == expected
    (planned_row,) = observation.state.rows
    assert planned_row.status == "drifted"
    assert planned_row == replace(item, status="drifted")


def test_observe_a_clean_link_row_reaches_the_planner_as_installed(tmp_path: Path) -> None:
    clean = make_skill(tmp_path / "store")
    link = tmp_path / "claude" / "slugify"
    link.parent.mkdir()
    link.symlink_to(clean)
    item = row(agent="claude-code", mode="symlink", target_path=link, status="drifted")
    observation = observe([item], SpyHasher())
    assert only(observation).state == "linked"
    assert observation.state.rows[0].status == "installed"


def test_observe_open_readonly_refuses_a_relative_path_even_when_a_file_is_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="absolute"):
        open_readonly(Path("absent.db"))
    make_db(tmp_path / "here.db").conn.close()
    with pytest.raises(ValueError, match="absolute"):
        open_readonly(Path("here.db"))
    with pytest.raises(ValueError, match="absolute"):
        observe_database(Path("here.db"), SpyHasher())


def test_observe_unrecorded_entries_are_sorted_whatever_order_the_file_system_lists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "skills"
    for name in ("delta", "alpha", "charlie", "bravo"):
        make_skill(root, name)
    real_listdir = os.listdir

    def listed_backwards(path: Any) -> list[str]:
        names = real_listdir(path)
        return sorted(names, reverse=True) if os.fspath(path) == os.fspath(root) else names

    monkeypatch.setattr(os, "listdir", listed_backwards)
    assert listed_backwards(root) == ["delta", "charlie", "bravo", "alpha"]
    observation = observe([], SpyHasher(), scan_roots=[root])
    assert observation.unrecorded == tuple(
        root / name for name in ("alpha", "bravo", "charlie", "delta")
    )
