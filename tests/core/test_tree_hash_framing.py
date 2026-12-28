"""The folder hash records the length of every path and file, so file boundaries cannot move.

The id `adr-skill-sha256-v1` fed the path, the execute flag and the raw bytes into one running
hash. Different sets of files could then be the same stream. Each pair below is first shown to be
equal under that old stream and must differ under `yakiire-tree-sha256-v2`.
"""

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

import pytest

from tests.core import tree_hash_reference as reference
from yakiire.core.folderhash import HASH_ALGORITHM_ID, folder_hash
from yakiire.supplychain.errors import LockCorrupt
from yakiire.supplychain.lockfile import load_lock_or_empty, parse_lock

OLD_ID = "adr-skill-sha256-v1"
NEW_ID = "yakiire-tree-sha256-v2"

Files = Mapping[str, tuple[bytes, bool]]

COLLIDING_PAIRS: dict[str, tuple[Files, Files]] = {
    "a later file merged into an earlier one": (
        {"a": (b"one\n", False), "b": (b"two\n", False)},
        {"a": (b"one\nb\n0\ntwo\n", False)},
    ),
    "one file split into two": (
        {"run.sh": (b"echo ok\nz.sh\n1\necho more\n", True)},
        {"run.sh": (b"echo ok\n", True), "z.sh": (b"echo more\n", True)},
    ),
    "a later file renamed": (
        {"a": (b"one\n", False), "hooks/hooks.json": (b"{}\n", False)},
        {"a": (b"one\nhooks/", False), "hooks.json": (b"{}\n", False)},
    ),
    "a newline in a file name": (
        {"a\n0\nb": (b"two\n", False)},
        {"a": (b"b\n0\ntwo\n", False)},
    ),
}


def make_tree(root: Path, files: Files) -> Path:
    root.mkdir(parents=True)
    for rel, (content, executable) in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        target.chmod(0o755 if executable else 0o644)
    return root


def old_stream(files: Files) -> bytes:
    """What `adr-skill-sha256-v1` hashed; here only to prove that each pair was a collision."""
    return b"".join(
        rel.encode("utf-8") + b"\n" + (b"1" if executable else b"0") + b"\n" + content
        for rel, (content, executable) in sorted(files.items())
    )


def lock_text(algorithm: str) -> str:
    return json.dumps({"entries": {}, "hashAlgorithm": algorithm, "lockVersion": 1})


@pytest.mark.parametrize("name", sorted(COLLIDING_PAIRS))
def test_a_pair_with_one_old_hash_has_two_hashes_now(tmp_path: Path, name: str) -> None:
    first, second = COLLIDING_PAIRS[name]
    assert first != second
    assert old_stream(first) == old_stream(second)
    one = folder_hash(make_tree(tmp_path / "first", first))
    two = folder_hash(make_tree(tmp_path / "second", second))
    assert one != two


def test_the_algorithm_has_its_new_id() -> None:
    assert HASH_ALGORITHM_ID == NEW_ID


def test_one_file_is_hashed_as_the_tag_and_one_framed_record(tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "tree", {"sub/run.sh": (b"echo ok\n", True)})
    stream = (
        NEW_ID.encode("ascii")
        + b"\x00"
        + (10).to_bytes(8, "big")
        + b"sub/run.sh"
        + b"\x01"
        + (8).to_bytes(8, "big")
        + hashlib.sha256(b"echo ok\n").digest()
    )
    assert folder_hash(tree) == hashlib.sha256(stream).hexdigest()


def test_an_empty_tree_is_the_hash_of_the_tag_with_its_nul(tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "tree", {})
    assert folder_hash(tree) == hashlib.sha256(NEW_ID.encode("ascii") + b"\x00").hexdigest()


@pytest.mark.parametrize(
    "changed",
    [
        {"run.sh": (b"echo ok\n", True)},
        {"run.sh": (b"echo oj\n", False)},
    ],
    ids=["the execute bit", "one byte of content"],
)
def test_a_change_to_one_file_changes_the_hash(tmp_path: Path, changed: Files) -> None:
    before = make_tree(tmp_path / "before", {"run.sh": (b"echo ok\n", False)})
    after = make_tree(tmp_path / "after", changed)
    assert folder_hash(before) == reference.folder_hash(before)
    assert folder_hash(after) == reference.folder_hash(after)
    assert folder_hash(before) != folder_hash(after)


def test_any_execute_bit_counts_not_only_the_owners(tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "tree", {"run.sh": (b"echo ok\n", False)})
    (tree / "run.sh").chmod(0o654)  # the group may execute it, the owner may not
    assert folder_hash(tree) == reference.folder_hash(tree)


def test_a_nested_tree_matches_the_independent_reference(tmp_path: Path) -> None:
    tree = make_tree(
        tmp_path / "tree",
        {
            "SKILL.md": (b"---\nname: demo\n---\nbody\n", False),
            "a-b": (b"dash sorts before the slash", False),
            "a/b/c/deep.txt": (b"\x00\xff" * 4096, False),
            "a/empty": (b"", False),
            "scripts/run.sh": (b"#!/bin/sh\necho hi\n", True),
            ".hidden": (b"hidden files count\n", False),
            "r\u00e9sum\u00e9.md": (b"a name outside ASCII\n", False),
            "big.bin": (b"x" * (2 * (1 << 20) + 7), False),
        },
    )
    (tree / "empty-folder").mkdir()
    (tree / "link").symlink_to("SKILL.md")
    assert folder_hash(tree) == reference.folder_hash(tree)


def test_a_lock_written_with_the_old_id_is_refused() -> None:
    with pytest.raises(LockCorrupt) as caught:
        parse_lock(lock_text(OLD_ID), source="skills.lock")
    assert "hashAlgorithm" in str(caught.value)
    assert parse_lock(lock_text(NEW_ID), source="skills.lock").hash_algorithm == NEW_ID


def test_an_old_lock_on_disk_is_not_taken_for_a_missing_one(tmp_path: Path) -> None:
    lock = tmp_path / "skills.lock"
    lock.write_text(lock_text(OLD_ID), encoding="utf-8")
    with pytest.raises(LockCorrupt):
        load_lock_or_empty(lock)
    assert lock.read_text(encoding="utf-8") == lock_text(OLD_ID)
