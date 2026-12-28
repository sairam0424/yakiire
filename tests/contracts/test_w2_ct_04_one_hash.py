"""CT-04, one folder hash across the lanes: every side that names a skill tree names it alike.

The sides of one tree: discovery `content_hash` (S02), `scan hash` and `scan skill`, the gate and
its token (S03), `skills.lock` (S12) and the installed row (`source_sha256`). `installed_sha256` is
`scan hash` of the installed copy, and equals the source hash only when the install changed no
byte. The sides are compared with each other, computed at run time; the only constants are the
`healme` pins, imported from `w2_pins`.
"""

import ast
import hashlib
import json
import shutil
import sqlite3
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.contracts import w2_ct_world as world
from tests.contracts import w2_pins
from tests.market.support.fakes import FakeInspector, FakeScanner
from tests.support.paths import REPO_ROOT
from tests.support.trees import write_tree
from yakiire.core import folderhash
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.discover import CoreFolderHasher, discover_plugins
from yakiire.market.ports import Ports

PLAIN_MD: Final = b"---\nname: healme\ndescription: d\n---\nhello\n"
TREES: Final = {
    "healme": world.HEALME_FILES,
    "plain": {"SKILL.md": PLAIN_MD, "notes.md": b"n\n"},
}
# A module that walks folders and also uses hashlib could be computing a folder hash of its own.
# `core.folderhash` is the one that may; `security.tree` walks for the scanner and uses hashlib
# for the digest of one file.
WALKS: Final = frozenset({"walk", "fwalk", "scandir", "listdir", "rglob", "glob", "iterdir"})
MAY_WALK_AND_HASH: Final = frozenset({"core/folderhash.py", "security/tree.py"})


def _now() -> datetime:
    return datetime(2026, 12, 20, tzinfo=UTC)


def _content(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
    }


def _scan_hash(path: Path) -> str:
    return str(json.loads(world.ok("scan", "hash", str(path), "--json"))["folder_hash"])


def _discovery_hash(tmp_path: Path, tree: Path) -> str:
    checkout = tmp_path / "checkout"
    plugin = checkout / "plugins" / "domain" / "data" / "tooling"
    write_tree(
        plugin,
        {
            ".claude-plugin/plugin.json": json.dumps(
                {"name": "tooling", "version": "1.0.0", "description": "Tooling."}
            ).encode()
        },
    )
    shutil.copytree(tree, plugin / "skills" / "healme")
    ports = Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=None,
        clock=_now,
    )
    (record,) = discover_plugins(checkout, DEFAULT_CONFIG, ports)
    (skill,) = record.skills
    assert skill.content_hash is not None, record.issues
    return skill.content_hash.removeprefix("sha256:")


def _installed_row(database: Path) -> tuple[str, str]:
    """`(source_sha256, installed_sha256)` from every table that holds both, which must agree."""
    conn = sqlite3.connect(database)
    try:
        found: set[tuple[str, str]] = set()
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for table in tables:
            columns = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
            if {"source_sha256", "installed_sha256"} <= columns:
                sql = f"SELECT source_sha256, installed_sha256 FROM {table}"
                found |= {(str(a), str(b)) for a, b in conn.execute(sql)}
    finally:
        conn.close()
    assert len(found) == 1, found
    return found.pop()


def _sides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, bytes]
) -> tuple[dict[str, str], str, str, Path, Path]:
    """Every side's hash of the source tree, then `installed_sha256` and the two folders."""
    cwd = tmp_path / "cwd"
    tree = write_tree(cwd / "healme", files)
    home = tmp_path / "state"
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    sides = {
        "discovery content_hash": _discovery_hash(tmp_path, tree),
        "scan hash": _scan_hash(tree),
    }
    scanned = json.loads(world.cli("scan", "skill", str(tree), "--json").stdout)
    sides["scan skill folder_hash"] = str(scanned["target"]["folder_hash"])
    locked = world.lock_add(world.lock_session(tmp_path, cwd, home), monkeypatch, "healme")
    assert locked.exit_code == 0, (locked.output, locked.exception)
    (lock_file,) = [*tmp_path.rglob("skills.lock")]
    entries = json.loads(lock_file.read_text(encoding="utf-8"))["entries"]
    (entry,) = entries.values() if isinstance(entries, dict) else entries
    sides["skills.lock folder_hash"] = str(entry["folder_hash"]).removeprefix("sha256:")
    database = tmp_path / "install.db"
    token, installed = world.install_healme(tmp_path, monkeypatch, database, tree)
    sides["gate token source_sha256"] = token.source_sha256
    sides["installed row source_sha256"], installed_sha256 = _installed_row(database)
    return sides, installed_sha256, _scan_hash(installed), tree, installed


@pytest.mark.parametrize("name", sorted(TREES))
def test_every_side_names_the_source_tree_and_the_installed_copy_alike(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sides, installed_sha256, hash_of_copy, tree, installed = _sides(
        tmp_path, monkeypatch, TREES[name]
    )
    assert len(set(sides.values())) == 1, sides
    assert installed_sha256 == hash_of_copy
    unchanged = _content(tree) == _content(installed)
    assert (installed_sha256 == sides["scan hash"]) is unchanged
    assert unchanged is (name == "plain")


def test_every_side_takes_its_hash_from_core_folderhash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Change what the one implementation answers: a side with its own formula would not move."""
    original = folderhash._hash_tree

    def moved(root: Path | str, budget_bytes: int | None) -> folderhash.TreeManifest:
        manifest = original(root, budget_bytes)
        digest = hashlib.sha256(f"moved:{manifest.folder_hash}".encode()).hexdigest()
        return replace(manifest, folder_hash=digest)

    plain = folderhash.folder_hash(write_tree(tmp_path / "probe", TREES["plain"]))
    monkeypatch.setattr(folderhash, "_hash_tree", moved)
    sides, installed_sha256, hash_of_copy, tree, _ = _sides(tmp_path, monkeypatch, TREES["plain"])
    expected = folderhash.folder_hash(tree)
    assert expected != plain
    assert sides == dict.fromkeys(sides, expected)
    assert installed_sha256 == hash_of_copy == expected


def test_the_healme_pins_hold_on_the_installer_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sides, installed_sha256, hash_of_copy, _, _ = _sides(tmp_path, monkeypatch, TREES["healme"])
    assert set(sides.values()) == {w2_pins.HEALME_SOURCE_SHA256}
    assert installed_sha256 == hash_of_copy == w2_pins.HEALME_INSTALLED_SHA256


def test_the_healme_pins_are_written_once() -> None:
    pins = [getattr(w2_pins, name) for name in dir(w2_pins) if name.startswith("HEALME_")]
    assert pins
    paths = [p for top in ("src", "tests") for p in (REPO_ROOT / top).rglob("*") if p.is_file()]
    holders = {
        path.relative_to(REPO_ROOT).as_posix()
        for path in paths
        if "__pycache__" not in path.parts
        for data in (path.read_bytes(),)
        if any(pin.encode() in data for pin in pins)
    }
    assert holders == {"tests/contracts/w2_pins.py"}


def test_no_other_module_walks_a_folder_and_hashes_it() -> None:
    package = REPO_ROOT / "src" / "yakiire"
    found: set[str] = set()
    for path in package.rglob("*.py"):
        nodes = list(ast.walk(ast.parse(path.read_text(encoding="utf-8"))))
        # an import of `hashlib` counts, whole or by name, under any alias
        hashes = any(
            (isinstance(n, ast.Import) and "hashlib" in {a.name for a in n.names})
            or (isinstance(n, ast.ImportFrom) and n.module == "hashlib")
            for n in nodes
        )
        called = {
            n.func.attr
            for n in nodes
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        }
        if hashes and called & WALKS:
            found.add(path.relative_to(package).as_posix())
    assert found <= MAY_WALK_AND_HASH, found - MAY_WALK_AND_HASH
