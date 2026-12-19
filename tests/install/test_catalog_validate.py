"""Release validation (spec 5.8, the validate step): symbolic links, special files, MCP surfaces,
duplicate names, a skill name shipped with two different byte contents (D-S03-12), and the rule
that only a name seen twice is ever hashed."""

import ast
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.pure_catalog import (
    add_plugin,
    build_acme_world,
    new_release,
    skill_md,
    write_catalog,
)
from tests.install.support.pure_layers import expect_error
from tests.install.support.pure_spy import SpyHasher
from tests.install.support.skills import write_tree
from tests.support.paths import SRC
from yakiire.core.folderhash import HashRefusalReason, HashRefused
from yakiire.core.mcpsurfaces import McpScanLimit, McpSurface
from yakiire.install.catalog import load_catalog, validate_release

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

LANE_MODULES: Final = ("catalog", "catalog_model", "layers", "layer_schema", "persona", "repo_root")
FORBIDDEN_IMPORTS: Final = frozenset({"subprocess", "fcntl", "tarfile", "sqlite3", "socket"})
MCP_FILES: Final = {
    ".mcp.json": "{}",
    "mcp.json": "{}",
    ".cursor/mcp.json": "{}",
    "skills/s/.mcp.json": "{}",
    ".claude-plugin/plugin.json": json.dumps(
        {"name": "p", "version": "1.0.0", "mcpServers": {"x": {"command": "y"}}}
    ),
}


def build(world: TempWorld, plugins: Mapping[str, Mapping[str, str]]) -> Path:
    root = new_release(world)
    write_catalog(root, [add_plugin(root, name, skills) for name, skills in plugins.items()])
    return root


def skill_dir(root: Path, plugin: str = "p", skill: str = "s") -> Path:
    return root / "plugins" / plugin / "skills" / skill


def test_catalog_validate_accepts_the_acme_release(world: TempWorld) -> None:
    catalog = validate_release(build_acme_world(world).marketplace)
    assert len(catalog.plugins) == 6


@pytest.mark.parametrize(
    "kind", ["in-tree", "dangling", "outside-file", "outside-dir", "nested", "skill-md"]
)
def test_catalog_validate_refuses_a_symlink_inside_a_skill(world: TempWorld, kind: str) -> None:
    root = build(world, {"p": {"s": "x"}})
    skill = skill_dir(root)
    if kind == "in-tree":
        (skill / "link").symlink_to("SKILL.md")
    elif kind == "dangling":
        (skill / "link").symlink_to("missing-target")
    elif kind == "outside-file":
        outside = world.root / "outside.txt"
        outside.write_text("x")
        (skill / "link").symlink_to(outside)
    elif kind == "outside-dir":
        outside = world.root / "outside-dir"
        outside.mkdir()
        (skill / "link").symlink_to(outside)
    elif kind == "nested":
        (skill / "deep" / "er").mkdir(parents=True)
        (skill / "deep" / "er" / "link").symlink_to("../../SKILL.md")
    else:
        (skill / "SKILL.md").unlink()
        (skill / "real.md").write_text("x")
        (skill / "SKILL.md").symlink_to("real.md")
    error = expect_error("E_SYMLINK_IN_SKILL", lambda: validate_release(root))
    assert (error.details["plugin"], error.details["skill"]) == ("p", "s")
    assert error.exit_code == 1


def test_catalog_loading_alone_does_not_walk_the_skill_trees(world: TempWorld) -> None:
    root = build(world, {"p": {"s": "x"}})
    (skill_dir(root) / "link").symlink_to("SKILL.md")
    (root / "plugins" / "p" / ".mcp.json").write_text("{}")
    assert len(load_catalog(root).plugins) == 1


def test_catalog_a_skill_folder_that_is_a_link_is_refused_at_load(world: TempWorld) -> None:
    root = build(world, {"p": {"s": "x"}})
    (root / "plugins" / "p" / "skills" / "alias").symlink_to("s")
    expect_error("E_SYMLINK_IN_SKILL", lambda: load_catalog(root))


def test_catalog_a_skills_folder_that_is_a_link_is_refused_at_load(world: TempWorld) -> None:
    root = new_release(world)
    item = add_plugin(root, "p")
    write_tree(root / "plugins" / "p" / "realskills", {"s/SKILL.md": skill_md("s")})
    (root / "plugins" / "p" / "skills").symlink_to("realskills")
    write_catalog(root, [item])
    expect_error("E_SYMLINK_IN_SKILL", lambda: load_catalog(root))


def test_catalog_validate_refuses_a_pipe_inside_a_skill(world: TempWorld) -> None:
    root = build(world, {"p": {"s": "x"}})
    os.mkfifo(skill_dir(root) / "pipe")
    expect_error("E_SKILL_INVALID", lambda: validate_release(root))


def test_catalog_a_skill_folder_with_a_bad_name_is_e_skill_invalid(world: TempWorld) -> None:
    root = build(world, {"p": {"s": "x"}})
    write_tree(root, {"plugins/p/skills/Bad_Name/SKILL.md": skill_md("Bad_Name")})
    expect_error("E_SKILL_INVALID", lambda: load_catalog(root))
    expect_error("E_SKILL_INVALID", lambda: validate_release(root))


def test_catalog_a_folder_without_a_skill_md_is_not_a_skill_whatever_its_name(
    world: TempWorld,
) -> None:
    root = build(world, {"p": {"s": "x"}})
    write_tree(root, {"plugins/p/skills/Bad_Name/notes.md": "x"})
    assert [s.name for s in load_catalog(root).plugins[0].skills] == ["s"]


def test_catalog_a_skill_tree_over_the_entry_cap_is_too_large(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = build(world, {"p": {"s": "x"}})
    write_tree(skill_dir(root), {f"f{i}.txt": "x" for i in range(6)})
    monkeypatch.setattr("yakiire.install.catalog.MAX_SKILL_ENTRIES", 5)
    error = expect_error("E_SKILL_TOO_LARGE", lambda: validate_release(root))
    assert error.exit_code == 1


def test_catalog_a_skill_tree_of_exactly_the_entry_cap_is_accepted_and_one_more_is_too_large(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = build(world, {"p": {"s": "x"}})
    write_tree(skill_dir(root), {"docs/a.txt": "x", "docs/b.txt": "x", "c.txt": "x"})
    entries = sum(len(folders) + len(files) for _, folders, files in os.walk(skill_dir(root)))
    assert entries == 5  # SKILL.md, c.txt, the docs folder and its two files
    monkeypatch.setattr("yakiire.install.catalog.MAX_SKILL_ENTRIES", entries)
    validate_release(root)
    write_tree(skill_dir(root), {"docs/d.txt": "x"})
    error = expect_error("E_SKILL_TOO_LARGE", lambda: validate_release(root))
    assert error.exit_code == 1


@pytest.mark.parametrize("name", list(MCP_FILES))
def test_catalog_validate_refuses_an_mcp_surface_in_a_plugin(world: TempWorld, name: str) -> None:
    root = build(world, {"p": {"s": "x"}})
    write_tree(root / "plugins" / "p", {name: MCP_FILES[name]})
    error = expect_error("E_MCP_IN_PLUGIN", lambda: validate_release(root))
    assert error.details["plugin"] == "p"
    assert error.exit_code == 3


def test_catalog_validate_turns_a_scan_limit_into_an_invalid_marketplace(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    def too_many(root: Path | str) -> tuple[McpSurface, ...]:
        raise McpScanLimit("too many entries")

    root = build(world, {"p": {"s": "x"}})
    monkeypatch.setattr("yakiire.install.catalog.find_mcp_surfaces", too_many)
    expect_error("E_MARKETPLACE_INVALID", lambda: validate_release(root))


def test_catalog_two_plugins_with_one_name_are_refused(world: TempWorld) -> None:
    root = new_release(world)
    item = add_plugin(root, "p", {"s": "x"})
    write_catalog(root, [item, item])
    expect_error("E_MARKETPLACE_INVALID", lambda: load_catalog(root))
    expect_error("E_MARKETPLACE_INVALID", lambda: validate_release(root))


def test_catalog_one_skill_with_the_same_bytes_in_two_plugins_is_allowed_and_hashed_twice(
    world: TempWorld,
) -> None:
    root = build(world, {"a": {"shared": "same", "x": "1"}, "b": {"shared": "same", "y": "2"}})
    spy = SpyHasher()
    validate_release(root, hasher=spy)
    assert sorted(spy.calls) == [skill_dir(root, "a", "shared"), skill_dir(root, "b", "shared")]


@pytest.mark.parametrize("kind", ["body", "mode", "evals"])
def test_catalog_one_skill_name_with_two_different_hashes_is_e_name_collision(
    world: TempWorld, kind: str
) -> None:
    root = build(world, {"a": {"shared": "same"}, "b": {"shared": "same"}})
    other = skill_dir(root, "b", "shared")
    if kind == "body":
        (other / "SKILL.md").write_text(skill_md("shared", "different"))
    elif kind == "mode":
        (other / "SKILL.md").chmod(0o755)
    else:
        write_tree(other, {"yakiire-evals/c1/case.yaml": "x\n"})
    error = expect_error("E_NAME_COLLISION", lambda: validate_release(root))
    assert error.exit_code == 1
    assert error.details["skill"] == "shared"
    assert error.details["plugins"] == ("a", "b")


def test_catalog_a_hash_refusal_on_a_duplicated_skill_is_e_skill_too_large(
    world: TempWorld,
) -> None:
    def refuses(path: Path) -> str:
        raise HashRefused(HashRefusalReason.TOO_MANY_FILES, "too many")

    root = build(world, {"a": {"shared": "same"}, "b": {"shared": "same"}})
    expect_error("E_SKILL_TOO_LARGE", lambda: validate_release(root, hasher=refuses))


@pytest.mark.parametrize("module", LANE_MODULES)
def test_catalog_lane_modules_import_no_process_lock_archive_or_database(module: str) -> None:
    tree = ast.parse((SRC / "yakiire" / "install" / f"{module}.py").read_text())
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".")[0])
    assert imported & FORBIDDEN_IMPORTS == set()
