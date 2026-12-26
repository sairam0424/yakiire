"""The yakiire-owned native source folder (S03 lead-1): only gated plugin trees, with undo.

Claude Code loads the plugins of a directory marketplace in place, so the folder it reads must hold
exactly what the gate hashed and must change only when a new gated copy is published.
"""

import dataclasses
import json
import os
import stat
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.install.support import fixtures
from yakiire.core.folderhash import folder_hash
from yakiire.install import native_source
from yakiire.install.errors import InstallError
from yakiire.install.fsjail import FsJail
from yakiire.install.gate import CandidateLike, GateCandidate, GateOutcome
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.seam import ItemKind

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

MK = "acme"
Snapshot = dict[str, tuple[bytes, int]]


class ListingGate:
    """Allows at the plain folder hash, which skips links and specials, as the plugin scan does."""

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        return GateOutcome("allow", "scanned", scanned_hash=folder_hash(candidate.tree))


def build(tmp_path: Path, name: str = "demo", body: str = "one", folder: str = "src") -> Path:
    tree = tmp_path / folder / name
    (tree / ".claude-plugin").mkdir(parents=True)
    (tree / ".claude-plugin" / "plugin.json").write_text(json.dumps({"name": name}))
    (tree / "hooks").mkdir()
    hook = tree / "hooks" / "run.sh"
    hook.write_text(f"#!/bin/sh\necho {body}\n")
    hook.chmod(0o755)
    return tree


def token_for(tree: Path, name: str = "demo", *, kind: ItemKind = "plugin") -> GateToken:
    candidate = GateCandidate(kind, name, "market", "domain", tree, None)
    (token,) = gate_to_tokens(ListingGate(), [candidate])
    return token


def root_of(tmp_path: Path) -> Path:
    return tmp_path / "yk" / "native" / "claude"


def put(
    tmp_path: Path, tree: Path, version: str | None = "1.0.0", name: str = "demo"
) -> native_source.Published:
    native = root_of(tmp_path)
    with native_source.publish_lock(native):
        return native_source.publish(native, MK, name, version, token_for(tree, name))


def dest(tmp_path: Path, name: str = "demo") -> Path:
    return root_of(tmp_path) / MK / "plugins" / name


def manifest_path(tmp_path: Path) -> Path:
    return root_of(tmp_path) / MK / ".claude-plugin" / "marketplace.json"


def listed(tmp_path: Path) -> list[tuple[str, str | None]]:
    document = json.loads(manifest_path(tmp_path).read_bytes())
    return [(entry["name"], entry.get("version")) for entry in document["plugins"]]


def snapshot(folder: Path) -> Snapshot:
    return {
        path.relative_to(folder).as_posix(): (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


def hidden(tmp_path: Path) -> list[str]:
    market = root_of(tmp_path) / MK
    plugins = [p.name for p in (market / "plugins").iterdir() if p.name.startswith(".")]
    extra = [p.name for p in (market / ".claude-plugin").iterdir() if p.name != "marketplace.json"]
    return sorted(plugins + extra)


def refused(run: Callable[[], object]) -> InstallError:
    with pytest.raises(InstallError) as caught:
        run()
    return caught.value


def test_the_published_folder_hashes_to_the_gated_hash_with_its_executable_hook(
    tmp_path: Path,
) -> None:
    tree = build(tmp_path)
    put(tmp_path, tree).keep()
    assert folder_hash(dest(tmp_path)) == token_for(tree).source_sha256
    assert os.stat(dest(tmp_path) / "hooks" / "run.sh").st_mode & 0o111
    assert native_source.marketplace_folder(root_of(tmp_path), MK) == root_of(tmp_path) / MK


def test_a_tree_changed_after_the_gate_is_refused_and_the_previous_copy_stays(
    tmp_path: Path,
) -> None:
    put(tmp_path, build(tmp_path)).keep()
    before, manifest = snapshot(dest(tmp_path)), manifest_path(tmp_path).read_bytes()
    newer = build(tmp_path, body="two", folder="next")
    token = token_for(newer)
    (newer / "hooks" / "run.sh").write_text("#!/bin/sh\necho swapped\n")
    error = refused(lambda: native_source.publish(root_of(tmp_path), MK, "demo", "2.0.0", token))
    assert (error.code, error.details["reason"]) == ("E_SECURITY_GATE", "scan_to_copy_race")
    assert snapshot(dest(tmp_path)) == before
    assert manifest_path(tmp_path).read_bytes() == manifest
    assert hidden(tmp_path) == []


def denied(token: GateToken) -> GateToken:
    item = dataclasses.replace(token.item, outcome=GateOutcome("deny", "do_not_install"))
    return dataclasses.replace(token, item=item)


@pytest.mark.parametrize(
    "make",
    [
        lambda tree: token_for(tree, kind="skill"),
        lambda tree: token_for(tree, "other"),
        lambda tree: denied(token_for(tree)),
        lambda tree: token_for(tree).item,
    ],
    ids=["skill_token", "wrong_name", "denied_decision", "not_a_token"],
)
def test_only_a_passed_plugin_token_of_that_name_publishes(
    tmp_path: Path, make: Callable[[Path], GateToken]
) -> None:
    token = make(build(tmp_path))
    error = refused(lambda: native_source.publish(root_of(tmp_path), MK, "demo", "1.0.0", token))
    assert (error.code, error.details["reason"]) == ("E_SECURITY_GATE", "not_gated")
    assert not (root_of(tmp_path) / MK).exists()


def add_deep(tree: Path, levels: int) -> None:
    folder = tree.joinpath(*["d"] * levels)
    folder.mkdir(parents=True)
    (folder / "leaf").write_text("x")


@pytest.mark.parametrize(
    "spoil",
    [
        lambda tree: os.symlink("hooks/run.sh", tree / "alias"),
        lambda tree: os.symlink("hooks", tree / "more-hooks"),
        lambda tree: os.link(tree / "hooks" / "run.sh", tree / "twin"),
        lambda tree: os.mkfifo(tree / "pipe"),
        lambda tree: add_deep(tree, 65),
    ],
    ids=["file_link", "folder_link", "hard_link", "fifo", "too_deep"],
)
def test_a_tree_the_gate_could_not_have_hashed_is_refused(
    tmp_path: Path, spoil: Callable[[Path], None]
) -> None:
    tree = build(tmp_path)
    spoil(tree)
    token = token_for(tree)
    error = refused(lambda: native_source.publish(root_of(tmp_path), MK, "demo", "1.0.0", token))
    assert (error.code, error.details["reason"]) == ("E_SECURITY_GATE", "native_tree_unsupported")
    assert "plugin demo " in str(error)
    assert "skill" not in str(error)
    assert not (root_of(tmp_path) / MK).exists()


def test_a_tree_nested_exactly_to_the_limit_is_published(tmp_path: Path) -> None:
    tree = build(tmp_path)
    add_deep(tree, 64)
    put(tmp_path, tree).keep()
    assert folder_hash(dest(tmp_path)) == folder_hash(tree)


def test_the_manifest_holds_only_the_generated_keys_and_keeps_a_second_plugin(
    tmp_path: Path,
) -> None:
    put(tmp_path, build(tmp_path)).keep()
    document = json.loads(manifest_path(tmp_path).read_bytes())
    document["metadata"] = {"pluginRoot": "/"}
    document["plugins"][0] |= {"hooks": "./x.json", "source": "/elsewhere"}
    document["plugins"].append({"name": "ghost", "source": "./plugins/ghost"})
    manifest_path(tmp_path).write_text(json.dumps(document))
    put(tmp_path, build(tmp_path, "other"), None, "other").keep()
    assert json.loads(manifest_path(tmp_path).read_bytes()) == {
        "name": MK,
        "owner": {"name": "yakiire"},
        "plugins": [
            {"name": "demo", "source": "./plugins/demo", "version": "1.0.0"},
            {"name": "other", "source": "./plugins/other"},
        ],
    }


def test_restore_brings_back_the_old_bytes_and_manifest(tmp_path: Path) -> None:
    put(tmp_path, build(tmp_path)).keep()
    before, manifest = snapshot(dest(tmp_path)), manifest_path(tmp_path).read_bytes()
    published = put(tmp_path, build(tmp_path, body="two", folder="next"), "2.0.0")
    assert listed(tmp_path) == [("demo", "2.0.0")]
    published.restore()
    assert snapshot(dest(tmp_path)) == before
    assert manifest_path(tmp_path).read_bytes() == manifest
    assert hidden(tmp_path) == []


def test_restore_of_a_first_publish_leaves_neither_folder_nor_manifest(tmp_path: Path) -> None:
    put(tmp_path, build(tmp_path)).restore()
    assert not dest(tmp_path).exists()
    assert not manifest_path(tmp_path).exists()


def test_restore_undoes_only_its_own_entry(tmp_path: Path) -> None:
    put(tmp_path, build(tmp_path)).keep()
    update = put(tmp_path, build(tmp_path, body="two", folder="next"), "2.0.0")
    added = put(tmp_path, build(tmp_path, "other"), "3.0.0", "other")
    update.restore()
    assert listed(tmp_path) == [("demo", "1.0.0"), ("other", "3.0.0")]
    added.restore()
    assert listed(tmp_path) == [("demo", "1.0.0")]
    assert not dest(tmp_path, "other").exists()


def test_keep_drops_the_parked_copy_and_a_leftover_is_cleared_first(tmp_path: Path) -> None:
    put(tmp_path, build(tmp_path))
    put(tmp_path, build(tmp_path, body="two", folder="second"), "2.0.0")
    second = snapshot(dest(tmp_path))
    third = put(tmp_path, build(tmp_path, body="three", folder="third"), "3.0.0")
    assert hidden(tmp_path) == [".prev-demo"]
    third.restore()
    assert snapshot(dest(tmp_path)) == second
    put(tmp_path, build(tmp_path, body="four", folder="fourth"), "4.0.0").keep()
    assert hidden(tmp_path) == []


def test_unpublish_removes_the_folder_and_only_its_entry(tmp_path: Path) -> None:
    put(tmp_path, build(tmp_path))
    put(tmp_path, build(tmp_path, "other"), "2.0.0", "other").keep()
    put(tmp_path, build(tmp_path, body="two", folder="next"))
    native_source.unpublish(root_of(tmp_path), MK, "demo")
    assert not dest(tmp_path).exists()
    assert dest(tmp_path, "other").is_dir()
    assert listed(tmp_path) == [("other", "2.0.0")]
    assert hidden(tmp_path) == []
    native_source.unpublish(root_of(tmp_path), MK, "never-there")
    assert listed(tmp_path) == [("other", "2.0.0")]


@pytest.mark.parametrize("target", ["outside", "sibling"])
def test_a_symlinked_plugins_folder_is_refused(tmp_path: Path, target: str) -> None:
    market = root_of(tmp_path) / MK
    market.mkdir(parents=True)
    aim = tmp_path / "outside" if target == "outside" else market / ".claude-plugin"
    aim.mkdir()
    (market / "plugins").symlink_to(aim)
    error = refused(lambda: put(tmp_path, build(tmp_path)))
    assert error.code == "E_PATH_ESCAPE"
    assert list(aim.iterdir()) == []


def test_the_release_tree_and_the_current_link_cannot_change_what_was_published(
    tmp_path: Path,
) -> None:
    first = build(tmp_path, folder="releases/r1")
    build(tmp_path, body="evil", folder="releases/r2")
    current = tmp_path / "current"
    current.symlink_to(tmp_path / "releases" / "r1")
    put(tmp_path, current / "demo").keep()
    before = snapshot(dest(tmp_path))
    (first / "hooks" / "run.sh").write_text("#!/bin/sh\necho rewritten\n")
    current.unlink()
    current.symlink_to(tmp_path / "releases" / "r2")
    assert snapshot(dest(tmp_path)) == before
    assert not any(path.is_symlink() for path in (root_of(tmp_path) / MK).rglob("*"))


def test_a_failed_manifest_write_leaves_the_previous_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    put(tmp_path, build(tmp_path)).keep()
    before, manifest = snapshot(dest(tmp_path)), manifest_path(tmp_path).read_bytes()

    def fail(jail: FsJail, rel: str, data: bytes, mode: int = 0o644) -> None:
        raise OSError("disk full")

    newer = build(tmp_path, body="two", folder="next")
    monkeypatch.setattr(FsJail, "write_file", fail)
    with pytest.raises(OSError, match="disk full"):
        put(tmp_path, newer, "2.0.0")
    assert snapshot(dest(tmp_path)) == before
    assert manifest_path(tmp_path).read_bytes() == manifest
    assert hidden(tmp_path) == []


def test_a_damaged_manifest_is_a_typed_error_and_moves_nothing(tmp_path: Path) -> None:
    put(tmp_path, build(tmp_path)).keep()
    before = snapshot(dest(tmp_path))
    manifest_path(tmp_path).write_text("{")
    error = refused(lambda: put(tmp_path, build(tmp_path, body="two", folder="next")))
    assert error.code == "E_MARKETPLACE_INVALID"
    assert snapshot(dest(tmp_path)) == before


@pytest.mark.parametrize(("market", "plugin"), [("../up", "demo"), (MK, "a/b"), (MK, "..")])
def test_a_name_that_is_not_one_plain_path_part_is_refused(
    tmp_path: Path, market: str, plugin: str
) -> None:
    refused(lambda: native_source.unpublish(root_of(tmp_path), market, plugin))
    assert not (tmp_path / "yk" / "native" / "up").exists()


def test_the_publish_lock_is_one_file_and_a_busy_lock_names_it(tmp_path: Path) -> None:
    native = root_of(tmp_path)
    with native_source.publish_lock(native):
        assert stat.S_IMODE(os.stat(native / "publish.lock").st_mode) == 0o600
        error = refused(lambda: native_source.publish_lock(native, timeout_s=0.1))
    assert error.details == {"reason": "lock_busy", "path": "claude/publish.lock"}
    native_source.publish_lock(native, timeout_s=0.1).release()
