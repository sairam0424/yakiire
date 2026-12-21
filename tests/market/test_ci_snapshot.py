"""`snapshot`: areas, retired.yaml, the base view and the change set, on real git repositories.

What is pinned here:

- Added, modified, deleted and moved plugins in real repositories built by `support.prworld`
  (marker git): a pure move and a move with an edit are both ONE `moved` entry at the new path, a
  version bump shows in `version_before` and `version_after`, and a file outside a plugin
  (`AREA.yaml`, `retired.yaml`, `.github/CODEOWNERS`) makes no change and stays in the diff.
- With no base every plugin is added and the diff is ignored; a version text that no report line
  can hold (a newline, 300 characters) is dropped, and a plugin at no valid position makes no
  change.
- The base view hashes the plugins as they are at the BASE: its hashes are the spec pins
  (pr-tools 0fac42fc..., data-analyst ee272673...) even when the head tree on disk differs, its
  records equal the head records of the same tree, only the wanted plugins and the always-on ones
  are extracted into the mirror (which has the layout of the repository and the `AREA.yaml`), a link
  inside a base plugin is reported in `symlinks` and never created, and a base with no `plugins/`
  folder is an empty view.
- `load_areas` turns a missing, linked, huge, non-UTF-8 or invalid `AREA.yaml` into an entry with an
  error and still reads the others; `load_retired`, `read_retired_file` and `read_retired_at` take a
  missing file as empty and an invalid one as an error text, and a failed git call propagates.
- GIT_DIR, GIT_INDEX_FILE, GIT_WORK_TREE and a YAKIIRE_* variable set after the world was built
  change no answer.

Mutants this module is written to catch (each is a one-line change to snapshot.py): moved only
when the hashes are equal, a base view built from the head tree on disk, links followed while
extracting, every plugin added although a base exists, and a bad `AREA.yaml` that raises.
"""

import json
import os
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures, prworld
from tests.market.support.fakes import FakeInspector, FakeScanner
from tests.market.support.records import make_record
from yakiire.market import snapshot
from yakiire.market.area import RetiredEntry
from yakiire.market.ci_model import BaseView, RetiredLoad
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.discover import CoreFolderHasher, discover_plugins
from yakiire.market.errors import GitError
from yakiire.market.git_port import DiffEntry
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.ports import Ports
from yakiire.market.report import ChangedPlugin

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PR_TOOLS: Final = "plugins/always-on/pr-tools"
DATA_ANALYST: Final = "plugins/domain/data/data-analyst"
MANIFEST: Final = ".claude-plugin/plugin.json"
AREA_YAML: Final = "plugins/domain/data/AREA.yaml"
CONFIG_BYTES: Final = DEFAULT_CONFIG.limits.max_config_bytes
RETIRED_ONE: Final = (
    b"schema: yakiire.market.retired/1\n"
    b"retired:\n"
    b"  - name: old-tool\n"
    b"    retired_at: 2026-11-01\n"
    b"    reason: Replaced\n"
    b"    replaced_by: pr-tools\n"
)
RETIRED_ENTRY: Final = RetiredEntry("old-tool", date(2026, 11, 1), "Replaced", "pr-tools")
UNKNOWN_COMMIT: Final = "0" * 40


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


def _now() -> datetime:
    return datetime(2026, 12, 20, tzinfo=UTC)


def _ports(world: prworld.PrWorld | None = None) -> Ports:
    return Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=None if world is None else world.git,
        clock=_now,
    )


def _manifest(name: str, version: str) -> bytes:
    original = json.loads((oracles.FIXTURE_ROOT / PR_TOOLS / MANIFEST).read_text(encoding="utf-8"))
    return json.dumps({**original, "name": name, "version": version}).encode()


def _head_records(world: prworld.PrWorld) -> dict[str, PluginRecord]:
    records = discover_plugins(world.root, DEFAULT_CONFIG, _ports(world))
    return {record.dir_name: record for record in records}


def _view(world: prworld.PrWorld, workdir: Path, wanted: tuple[str, ...]) -> BaseView:
    return snapshot.build_base_view(
        world.git, world.base, DEFAULT_CONFIG, _ports(world), wanted_paths=wanted, workdir=workdir
    )


def _changes(world: prworld.PrWorld, tmp_path: Path) -> tuple[ChangedPlugin, ...]:
    diff = world.git.diff_name_status(world.base, world.head)
    view = _view(world, tmp_path / "work", snapshot.touched_plugin_paths(diff))
    heads = discover_plugins(world.root, DEFAULT_CONFIG, _ports(world))
    return snapshot.detect_changes(heads, view, diff)


# --- change detection in real repositories ------------------------------------------------------


@pytest.mark.git
def test_an_added_plugin_is_one_added_entry(tmp_path: Path) -> None:
    world = prworld.build_pr(
        tmp_path, head_files={f"plugins/core/newbie/{MANIFEST}": _manifest("newbie", "0.1.0")}
    )
    assert _changes(world, tmp_path) == (
        ChangedPlugin("newbie", "plugins/core/newbie", Tier.CORE, None, "added", None, "0.1.0"),
    )


@pytest.mark.git
def test_a_modified_plugin_keeps_its_version(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path, head_files={f"{PR_TOOLS}/README.md": b"changed\n"})
    assert _changes(world, tmp_path) == (
        ChangedPlugin("pr-tools", PR_TOOLS, Tier.ALWAYS_ON, None, "modified", "1.0.0", "1.0.0"),
    )


@pytest.mark.git
def test_a_version_bump_shows_both_versions(tmp_path: Path) -> None:
    world = prworld.build_pr(
        tmp_path, head_files={f"{PR_TOOLS}/{MANIFEST}": _manifest("pr-tools", "1.0.1")}
    )
    assert _changes(world, tmp_path) == (
        ChangedPlugin("pr-tools", PR_TOOLS, Tier.ALWAYS_ON, None, "modified", "1.0.0", "1.0.1"),
    )


@pytest.mark.git
def test_a_deleted_plugin_is_reported_at_its_base_path(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path, head_files=[prworld.Remove(DATA_ANALYST)])
    assert _changes(world, tmp_path) == (
        ChangedPlugin("data-analyst", DATA_ANALYST, Tier.DOMAIN, "data", "deleted", "0.3.0", None),
    )


@pytest.mark.git
def test_a_pure_move_is_one_moved_entry_at_the_new_path(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path, head_files=[prworld.Move(PR_TOOLS, "plugins/core/pr-tools")])
    diff = world.git.diff_name_status(world.base, world.head)
    assert {entry.status for entry in diff} == {"A", "D"}
    assert _changes(world, tmp_path) == (
        ChangedPlugin(
            "pr-tools", "plugins/core/pr-tools", Tier.CORE, None, "moved", "1.0.0", "1.0.0"
        ),
    )


@pytest.mark.git
def test_a_move_with_an_edit_is_still_one_moved_entry(tmp_path: Path) -> None:
    new = "plugins/core/pr-tools"
    world = prworld.build_pr(
        tmp_path,
        head_files=[
            prworld.Move(PR_TOOLS, new),
            prworld.Write(f"{new}/README.md", b"edited after the move\n"),
            prworld.Write(f"{new}/{MANIFEST}", _manifest("pr-tools", "1.1.0")),
        ],
    )
    assert _changes(world, tmp_path) == (
        ChangedPlugin("pr-tools", new, Tier.CORE, None, "moved", "1.0.0", "1.1.0"),
    )


@pytest.mark.git
def test_files_outside_a_plugin_make_no_change_and_stay_in_the_diff(tmp_path: Path) -> None:
    outside = {
        AREA_YAML: (oracles.FIXTURE_ROOT / AREA_YAML).read_bytes() + b"description: d\n",
        "retired.yaml": RETIRED_ONE,
        ".github/CODEOWNERS": b"* @alice\n",
    }
    world = prworld.build_pr(tmp_path, head_files=outside)
    diff = world.git.diff_name_status(world.base, world.head)
    assert {(entry.status, entry.path) for entry in diff} == {("M", path) for path in outside}
    assert snapshot.touched_plugin_paths(diff) == ()
    assert _changes(world, tmp_path) == ()


# --- change detection on records ----------------------------------------------------------------


def test_with_no_base_every_plugin_is_added_and_the_diff_is_ignored() -> None:
    records = discover_plugins(oracles.FIXTURE_ROOT, DEFAULT_CONFIG, _ports())
    diff = (DiffEntry("D", "plugins/core/gone/README.md"), DiffEntry("M", f"{PR_TOOLS}/README.md"))
    changes = snapshot.detect_changes(records, None, diff)
    assert [(item.name, item.change) for item in changes] == [
        ("pr-tools", "added"),
        ("data-analyst", "added"),
    ]
    assert [item.version_before for item in changes] == [None, None]
    assert [item.version_after for item in changes] == ["1.0.0", "0.3.0"]


def test_a_move_is_one_entry_whether_or_not_the_hashes_are_equal() -> None:
    gone = make_record(content_hash="sha256:" + "1" * 64)
    twin = make_record(
        tier=Tier.DOMAIN,
        area="data",
        path="plugins/domain/data/demo",
        content_hash="sha256:" + "2" * 64,
        version="2.0.0",
    )
    diff = (DiffEntry("D", "plugins/core/demo/README.md"), DiffEntry("A", f"{twin.path}/README.md"))
    changes = snapshot.detect_changes((twin,), BaseView({"demo": gone}, ()), diff)
    assert changes == (
        ChangedPlugin("demo", twin.path, Tier.DOMAIN, "data", "moved", "1.0.0", "2.0.0"),
    )


def test_different_names_are_a_delete_and_an_add_not_a_move() -> None:
    old_a = make_record(name="alpha", dir_name="alpha", path="plugins/core/alpha")
    old_b = make_record(name="beta", dir_name="beta", path="plugins/core/beta")
    new = make_record(name="gamma", dir_name="gamma", path="plugins/core/gamma")
    diff = (
        DiffEntry("D", "plugins/core/alpha/README.md"),
        DiffEntry("D", "plugins/core/beta/README.md"),
        DiffEntry("A", "plugins/core/gamma/README.md"),
    )
    view = BaseView({"alpha": old_a, "beta": old_b}, ())
    changes = snapshot.detect_changes((new,), view, diff)
    assert [(item.name, item.change) for item in changes] == [
        ("alpha", "deleted"),
        ("beta", "deleted"),
        ("gamma", "added"),
    ]


def test_a_version_no_report_line_can_hold_is_dropped_not_raised() -> None:
    before = make_record(version="1.0.0\nforged line")
    after = make_record(version="9" * 300)
    diff = (DiffEntry("M", "plugins/core/demo/README.md"),)
    changes = snapshot.detect_changes((after,), BaseView({"demo": before}, ()), diff)
    assert changes == (
        ChangedPlugin("demo", "plugins/core/demo", Tier.CORE, None, "modified", None, None),
    )


def test_a_plugin_at_no_valid_position_makes_no_change() -> None:
    hostile = make_record(dir_name="Bad Name", path="plugins/core/Bad Name")
    assert snapshot.detect_changes((hostile,), None, ()) == ()


def test_select_plugins_takes_the_changed_ones_or_all() -> None:
    first = make_record(name="a", dir_name="a", path="plugins/core/a")
    second = make_record(name="b", dir_name="b", path="plugins/core/b")
    changes = (
        ChangedPlugin("a", first.path, Tier.CORE, None, "modified", "1.0.0", "1.0.1"),
        ChangedPlugin("gone", "plugins/core/gone", Tier.CORE, None, "deleted", "1.0.0", None),
    )
    assert snapshot.select_plugins((first, second), changes, all_plugins=False) == (first,)
    assert snapshot.select_plugins((first, second), changes, all_plugins=True) == (first, second)
    assert snapshot.select_plugins((first, second), (), all_plugins=False) == ()


# --- the base view ------------------------------------------------------------------------------


@pytest.mark.git
def test_base_view_hashes_equal_the_spec_pins_and_the_head_records(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path)
    view = _view(world, tmp_path / "work", (PR_TOOLS, DATA_ANALYST))
    heads = _head_records(world)
    assert set(view.plugins) == {"pr-tools", "data-analyst"}
    for name, digest in oracles.PLUGIN_HASHES_PREFIXED.items():
        assert view.plugins[name].content_hash == digest
        assert view.plugins[name] == heads[name]
    assert view.always_on == (view.plugins["pr-tools"],)
    assert view.always_on_skill_count == len(view.plugins["pr-tools"].skills)


@pytest.mark.git
def test_base_view_is_built_from_the_base_not_the_head_tree_on_disk(tmp_path: Path) -> None:
    world = prworld.build_pr(
        tmp_path,
        head_files={
            f"{PR_TOOLS}/README.md": b"changed\n",
            f"{DATA_ANALYST}/README.md": b"changed\n",
        },
    )
    view = _view(world, tmp_path / "work", (PR_TOOLS, DATA_ANALYST))
    heads = _head_records(world)
    for name, digest in oracles.PLUGIN_HASHES_PREFIXED.items():
        assert view.plugins[name].content_hash == digest
        assert heads[name].content_hash != digest


@pytest.mark.git
def test_only_wanted_and_always_on_plugins_are_extracted_into_a_layout_mirror(
    tmp_path: Path,
) -> None:
    world = prworld.build_pr(tmp_path)
    junk = ("plugins/domain/data", f"{DATA_ANALYST}/README.md", "../outside", "")
    narrow = _view(world, tmp_path / "narrow", junk)
    assert set(narrow.plugins) == {"pr-tools"}
    assert not (tmp_path / "narrow" / snapshot.MIRROR_DIR / DATA_ANALYST).exists()
    assert (tmp_path / "narrow" / snapshot.MIRROR_DIR / PR_TOOLS / "README.md").is_file()

    workdir = tmp_path / "wide"
    wide = _view(world, workdir, (DATA_ANALYST,))
    mirror = workdir / snapshot.MIRROR_DIR
    assert set(wide.plugins) == {"pr-tools", "data-analyst"}
    assert (mirror / DATA_ANALYST / "README.md").is_file()
    assert (mirror / AREA_YAML).read_bytes() == (oracles.FIXTURE_ROOT / AREA_YAML).read_bytes()
    with pytest.raises(ValueError, match="mirror"):
        _view(world, workdir, (DATA_ANALYST,))


@pytest.mark.git
def test_a_link_inside_a_base_plugin_is_reported_and_never_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("not part of the plugin\n", encoding="utf-8")
    world = prworld.build_pr(
        tmp_path / "world",
        base_files=[
            prworld.Write(f"plugins/core/linky/{MANIFEST}", _manifest("linky", "1.0.0")),
            prworld.Symlink("plugins/core/linky/escape", str(outside)),
        ],
    )
    workdir = tmp_path / "work"
    view = _view(world, workdir, ("plugins/core/linky",))
    record = view.plugins["linky"]
    head = _head_records(world)["linky"]
    mirror = workdir / snapshot.MIRROR_DIR / "plugins/core/linky"
    assert record.symlinks == ("escape",)
    assert not os.path.lexists(mirror / "escape")
    assert not any(path.name == "secret.txt" for path in (workdir / snapshot.MIRROR_DIR).rglob("*"))
    assert (record.content_hash, record.symlinks) == (head.content_hash, head.symlinks)


@pytest.mark.git
def test_a_base_with_no_plugins_folder_is_an_empty_view(tmp_path: Path) -> None:
    world = prworld.build_pr(
        tmp_path,
        fixture=None,
        base_files={"README.md": b"nothing here yet\n"},
        head_files={f"plugins/core/newbie/{MANIFEST}": _manifest("newbie", "0.1.0")},
    )
    view = _view(world, tmp_path / "work", ("plugins/core/newbie",))
    assert dict(view.plugins) == {}
    assert view.always_on == ()
    assert _changes(world, tmp_path / "again") == (
        ChangedPlugin("newbie", "plugins/core/newbie", Tier.CORE, None, "added", None, "0.1.0"),
    )


# --- areas --------------------------------------------------------------------------------------


def test_the_area_of_the_fixture_is_read(tmp_path: Path) -> None:
    root = prworld.copy_fixture(tmp_path / "checkout")
    (entry,) = snapshot.load_areas(root, DEFAULT_CONFIG)
    assert (entry.name, entry.error) == ("data", None)
    assert entry.spec is not None
    assert (entry.spec.title, entry.spec.reviewers) == ("Data", ("@acme/data-team", "@alice"))


def test_a_bad_area_file_is_an_entry_with_an_error_and_the_others_are_read(tmp_path: Path) -> None:
    root = prworld.copy_fixture(tmp_path / "checkout")
    domain = root / "plugins" / "domain"
    for name in ("broken", "empty", "linked", "huge", "binary"):
        (domain / name).mkdir()
    (domain / "broken" / "AREA.yaml").write_text("schema: nope\n", encoding="utf-8")
    os.symlink(domain / "data" / "AREA.yaml", domain / "linked" / "AREA.yaml")
    (domain / "huge" / "AREA.yaml").write_bytes(b"#" * (CONFIG_BYTES + 1))
    (domain / "binary" / "AREA.yaml").write_bytes(b"\xff\xfe")
    (domain / "stray.txt").write_text("a file is no area\n", encoding="utf-8")
    areas = {entry.name: entry for entry in snapshot.load_areas(root, DEFAULT_CONFIG)}
    assert list(areas) == ["binary", "broken", "data", "empty", "huge", "linked"]
    assert areas["data"].error is None
    assert areas["data"].spec is not None
    expected = {
        "binary": "not valid UTF-8",
        "empty": "does not exist",
        "huge": "larger than",
        "linked": "not a regular file",
    }
    for name, words in expected.items():
        assert areas[name].spec is None
        assert words in str(areas[name].error)
    assert areas["broken"].spec is None
    assert areas["broken"].error


def test_a_checkout_with_no_domain_folder_has_no_areas(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert snapshot.load_areas(empty, DEFAULT_CONFIG) == ()
    (empty / "plugins").write_text("a file, not a folder\n", encoding="utf-8")
    assert snapshot.load_areas(empty, DEFAULT_CONFIG) == ()


def test_a_domain_folder_that_is_a_link_is_not_entered(tmp_path: Path) -> None:
    real = prworld.copy_fixture(tmp_path / "real")
    root = tmp_path / "root"
    (root / "plugins").mkdir(parents=True)
    os.symlink(real / "plugins" / "domain", root / "plugins" / "domain")
    assert snapshot.load_areas(root, DEFAULT_CONFIG) == ()


# --- retired.yaml -------------------------------------------------------------------------------


def test_load_retired_takes_missing_as_empty_and_invalid_as_an_error() -> None:
    assert snapshot.load_retired(None) == RetiredLoad((), None)
    assert snapshot.load_retired(b"schema: yakiire.market.retired/1\nretired: []\n") == RetiredLoad(
        (), None
    )
    assert snapshot.load_retired(RETIRED_ONE) == RetiredLoad((RETIRED_ENTRY,), None)
    assert snapshot.load_retired(RETIRED_ONE.decode("utf-8")) == RetiredLoad((RETIRED_ENTRY,), None)
    for broken in (b"not a retired file\n", b"\xff\xfe", b"schema: yakiire.market.area/1\n"):
        loaded = snapshot.load_retired(broken)
        assert loaded.entries == ()
        assert loaded.error


def test_read_retired_file_reads_the_checkout(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    root.mkdir()
    assert snapshot.read_retired_file(root, max_bytes=CONFIG_BYTES) == RetiredLoad((), None)
    (root / "retired.yaml").write_bytes(RETIRED_ONE)
    assert snapshot.read_retired_file(root, max_bytes=CONFIG_BYTES) == RetiredLoad(
        (RETIRED_ENTRY,), None
    )
    assert snapshot.read_retired_file(root, max_bytes=1).error
    (root / "retired.yaml").unlink()
    os.symlink(tmp_path / "elsewhere.yaml", root / "retired.yaml")
    assert snapshot.read_retired_file(root, max_bytes=CONFIG_BYTES).error


@pytest.mark.git
def test_read_retired_at_reads_the_ref_and_takes_a_missing_file_as_empty(tmp_path: Path) -> None:
    present = prworld.build_pr(tmp_path / "present", base_files={"retired.yaml": RETIRED_ONE})
    loaded = snapshot.read_retired_at(present.git, present.base, max_bytes=CONFIG_BYTES)
    assert loaded == RetiredLoad((RETIRED_ENTRY,), None)
    invalid = prworld.build_pr(tmp_path / "invalid", base_files={"retired.yaml": b"nonsense\n"})
    bad = snapshot.read_retired_at(invalid.git, invalid.base, max_bytes=CONFIG_BYTES)
    assert bad.entries == ()
    assert bad.error
    absent = prworld.build_pr(tmp_path / "absent", fixture=None, base_files={"README.md": b"x\n"})
    assert snapshot.read_retired_at(absent.git, absent.base, max_bytes=CONFIG_BYTES) == RetiredLoad(
        (), None
    )


@pytest.mark.git
def test_a_failed_git_call_is_not_taken_for_a_missing_retired_file(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path, base_files={"retired.yaml": RETIRED_ONE})
    with pytest.raises(GitError):
        snapshot.read_retired_at(world.git, UNKNOWN_COMMIT, max_bytes=CONFIG_BYTES)
    with pytest.raises(GitError):
        snapshot.read_retired_at(world.git, world.base, max_bytes=1)


# --- the environment ----------------------------------------------------------------------------


@pytest.mark.git
def test_ambient_git_and_yakiire_variables_change_no_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = prworld.build_pr(
        tmp_path,
        base_files={"retired.yaml": RETIRED_ONE},
        head_files={f"{PR_TOOLS}/README.md": b"changed\n"},
    )
    clean_view = _view(world, tmp_path / "clean", (PR_TOOLS,))
    clean_diff = world.git.diff_name_status(world.base, world.head)
    clean_retired = snapshot.read_retired_at(world.git, world.base, max_bytes=CONFIG_BYTES)

    monkeypatch.setenv("GIT_DIR", str(tmp_path / "elsewhere.git"))
    monkeypatch.setenv("GIT_INDEX_FILE", str(tmp_path / "elsewhere-index"))
    monkeypatch.setenv("GIT_WORK_TREE", str(tmp_path))
    monkeypatch.setenv("YAKIIRE_MARKET_BASE", "somewhere-else")
    dirty_view = _view(world, tmp_path / "dirty", (PR_TOOLS,))

    assert dict(dirty_view.plugins) == dict(clean_view.plugins)
    assert dirty_view.always_on == clean_view.always_on
    assert world.git.diff_name_status(world.base, world.head) == clean_diff
    retired = snapshot.read_retired_at(world.git, world.base, max_bytes=CONFIG_BYTES)
    assert retired == clean_retired
