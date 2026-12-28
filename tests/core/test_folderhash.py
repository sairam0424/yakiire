"""Folder hash: the S12 oracles H1 to H11, caps, read safety and ordering properties."""

import hashlib
import os
import shutil
import tempfile
import types
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.core.tree_hash_reference import TAG, stream_of
from yakiire.core import folderhash
from yakiire.core.folderhash import (
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_BYTES,
    FolderHasher,
    HashRefusalReason,
    HashRefused,
    folder_hash,
    skill_sha256,
    tree_manifest,
)

Files = Mapping[str, tuple[bytes, int]]

SKILL_BODY = b"---\nname: basic\n---\nbody\n"
BASIC: Files = {
    "SKILL.md": (SKILL_BODY, 0o644),
    "scripts/run.sh": (b"#!/bin/sh\necho hi\n", 0o755),
    "references/notes.md": (b"notes\n", 0o644),
}
H1 = "9ecd729b4c0564bd75e95ecf909830e65815db95ef32bee652c4f94a054029ab"
H2_EMPTY = "7361eb2d971bb918bb883829f6c1dc5ae10d1164237e0a3ff6690fa07f4b25f6"


def make_tree(root: Path, files: Files) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, (data, mode) in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(mode)
    return root


def sparse_file(path: Path, size: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.truncate(size)


def fake_os(**overrides: Any) -> types.SimpleNamespace:
    """A copy of the os module with some functions replaced; the real module stays untouched."""
    namespace = types.SimpleNamespace(**{name: getattr(os, name) for name in dir(os)})
    for name, value in overrides.items():
        setattr(namespace, name, value)
    return namespace


# --- the golden vectors -----------------------------------------------------------------------


def test_h1_adr_basic_vector(tmp_path: Path) -> None:
    assert folder_hash(make_tree(tmp_path / "basic", BASIC)) == H1


def test_h2_empty_directory(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert folder_hash(empty) == H2_EMPTY == hashlib.sha256(TAG).hexdigest()


def test_h3_skill_md_only_equals_the_formula(tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "skill", {"SKILL.md": (SKILL_BODY, 0o644)})
    expected = hashlib.sha256(stream_of([(b"SKILL.md", False, SKILL_BODY)])).hexdigest()
    assert folder_hash(tree) == expected


def test_h4_run_sh_without_the_execute_bit(tmp_path: Path) -> None:
    changed = {**BASIC, "scripts/run.sh": (b"#!/bin/sh\necho hi\n", 0o644)}
    assert (
        folder_hash(make_tree(tmp_path / "t", changed))
        == "2fb8f436cfb0db1652ec2b646094ae0d4f8069cc05c0bda42830cad8a23fb952"
    )


def test_h5_crlf_is_not_normalised(tmp_path: Path) -> None:
    crlf = {**BASIC, "SKILL.md": (b"---\r\nname: basic\r\n---\r\nbody\r\n", 0o644)}
    assert (
        folder_hash(make_tree(tmp_path / "t", crlf))
        == "d4c1668dd84d90e25da5cfdb3b08aaea17f09c1816b14f783288e0a5593fa50f"
    )


def test_h6_dotfiles_count(tmp_path: Path) -> None:
    with_ds_store = {**BASIC, ".DS_Store": (b"\x00\x00\x00\x01Bud1", 0o644)}
    assert (
        folder_hash(make_tree(tmp_path / "t", with_ds_store))
        == "f29cafe58a47e9f2b022fa8ca8a2ddef79fd5df25af96b4b0cc74da3571766e4"
    )


def test_h7_ordering_is_by_bytes(tmp_path: Path) -> None:
    names = ["B", "a-b", "a.b", "a/b", "ä"]
    tree = make_tree(tmp_path / "t", {n: (f"{n}\n".encode(), 0o644) for n in names})
    assert [f.rel for f in tree_manifest(tree).files] == names
    assert folder_hash(tree) == "f1feba772d6fc5cd781bdced79c5935e01454bc0dd22bb447843b4f8ac0afcd0"


# --- identity properties ----------------------------------------------------------------------


def test_h8_location_and_name_do_not_matter(tmp_path: Path) -> None:
    here = make_tree(tmp_path / "one" / "basic", BASIC)
    there = make_tree(tmp_path / "elsewhere" / "other-name", BASIC)
    assert folder_hash(here) == folder_hash(there) == H1


def test_h9_symlinks_and_empty_directories_add_nothing(tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "basic", BASIC)
    (tree / "link").symlink_to(tree / "SKILL.md")
    (tree / "dangling").symlink_to(tmp_path / "does-not-exist")
    (tree / "hollow").mkdir()
    assert folder_hash(tree) == H1
    manifest = tree_manifest(tree)
    assert manifest.symlinks == ("dangling", "link")


def test_a_root_reached_through_a_symlink_hashes_its_target(tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "basic", BASIC)
    link = tmp_path / "shortcut"
    link.symlink_to(tree)
    assert folder_hash(link) == H1


def test_only_execute_bits_matter_not_the_other_permissions(tmp_path: Path) -> None:
    def hash_with_mode(name: str, mode: int) -> str:
        tree = make_tree(tmp_path / name, {"SKILL.md": (SKILL_BODY, mode)})
        return folder_hash(tree)

    assert hash_with_mode("a", 0o644) == hash_with_mode("b", 0o600) == hash_with_mode("c", 0o640)
    assert hash_with_mode("d", 0o744) != hash_with_mode("e", 0o644)  # owner execute alone counts
    assert hash_with_mode("f", 0o755) == hash_with_mode("g", 0o711)


def test_chmod_plus_x_changes_the_hash(tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "basic", BASIC)
    (tree / "references" / "notes.md").chmod(0o755)
    assert folder_hash(tree) != H1


@given(
    st.lists(st.sampled_from(list("abcdefgh")), min_size=1, max_size=8, unique=True), st.randoms()
)
@settings(max_examples=40, deadline=None)
def test_creation_order_never_changes_the_hash(names: list[str], rnd: Any) -> None:
    # "sub" is never one of the generated names, so a file can never collide with the directory.
    files = {f"sub/{n}" if i % 2 else n: (n.encode() * (i + 1), 0o644) for i, n in enumerate(names)}
    shuffled = list(files)
    rnd.shuffle(shuffled)
    with tempfile.TemporaryDirectory() as workdir:
        first = make_tree(Path(workdir) / "first", files)
        second = make_tree(Path(workdir) / "second", {k: files[k] for k in shuffled})
        assert folder_hash(first) == folder_hash(second)


# --- refusals ----------------------------------------------------------------------------------


def test_h10_too_many_files(tmp_path: Path) -> None:
    root = tmp_path / "many"
    root.mkdir()
    for index in range(MAX_FILES + 1):
        (root / f"f{index}").write_bytes(b"")
    with pytest.raises(HashRefused) as caught:
        folder_hash(root)
    assert caught.value.reason is HashRefusalReason.TOO_MANY_FILES
    assert skill_sha256(root) is None


def test_h10_one_file_over_the_per_file_cap(tmp_path: Path) -> None:
    sparse_file(tmp_path / "big" / "blob", MAX_FILE_BYTES + 1)
    with pytest.raises(HashRefused) as caught:
        folder_hash(tmp_path / "big")
    assert caught.value.reason is HashRefusalReason.FILE_TOO_LARGE
    assert skill_sha256(tmp_path / "big") is None


def test_h10_tree_over_the_total_cap(tmp_path: Path) -> None:
    for index in range(6):  # 6 x 17 MiB = 102 MiB, each file under the per-file cap
        sparse_file(tmp_path / "wide" / f"f{index}", 17 * 1024 * 1024)
    with pytest.raises(HashRefused) as caught:
        folder_hash(tmp_path / "wide")
    assert caught.value.reason is HashRefusalReason.TREE_TOO_LARGE
    assert skill_sha256(tmp_path / "wide") is None


def test_h10_budget_below_the_tree_size(tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "basic", BASIC)
    total = tree_manifest(tree).total_bytes
    with pytest.raises(HashRefused) as caught:
        folder_hash(tree, budget_bytes=total - 1)
    assert caught.value.reason is HashRefusalReason.HASH_BUDGET_EXHAUSTED
    assert folder_hash(tree, budget_bytes=total) == H1  # exactly the budget is fine


def test_the_caps_are_inclusive_at_the_boundary(tmp_path: Path) -> None:
    for index in range(5):  # exactly 100 MiB in five files of exactly 20 MiB
        sparse_file(tmp_path / "edge" / f"f{index}", MAX_FILE_BYTES)
    manifest = tree_manifest(tmp_path / "edge")
    assert manifest.total_bytes == MAX_TOTAL_BYTES
    assert len(manifest.files) == 5


@pytest.mark.parametrize("target", ["missing", "a-file"])
def test_unlistable_roots(tmp_path: Path, target: str) -> None:
    if target == "a-file":
        (tmp_path / target).write_bytes(b"x")
    with pytest.raises(HashRefused) as caught:
        folder_hash(tmp_path / target)
    assert caught.value.reason is HashRefusalReason.UNLISTABLE


@pytest.mark.skipif(
    os.geteuid() == 0, reason="root can read a mode 000 file, so the refusal cannot happen"
)
def test_h11_unreadable_file_gives_no_partial_hash(tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "basic", BASIC)
    (tree / "SKILL.md").chmod(0)
    with pytest.raises(HashRefused) as caught:
        folder_hash(tree)
    assert caught.value.reason is HashRefusalReason.UNREADABLE_MEMBER
    assert skill_sha256(tree) is None


# --- read safety: the tree changes between listing and reading ----------------------------------


def _after_listing(monkeypatch: pytest.MonkeyPatch, change: Callable[[], None]) -> None:
    real_walk = folderhash._walk

    def walk_then_change(root: Path | str) -> Any:
        listing = real_walk(root)
        change()
        return listing

    monkeypatch.setattr(folderhash, "_walk", walk_then_change)


def test_h11_file_truncated_after_listing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tree = make_tree(tmp_path / "basic", BASIC)

    def truncate() -> None:
        (tree / "SKILL.md").write_bytes(b"short")

    _after_listing(monkeypatch, truncate)
    with pytest.raises(HashRefused) as caught:
        folder_hash(tree)
    assert caught.value.reason is HashRefusalReason.UNREADABLE_MEMBER


def test_file_replaced_by_another_inode_after_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tree = make_tree(tmp_path / "basic", BASIC)

    def swap() -> None:
        impostor = tmp_path / "impostor"
        impostor.write_bytes(b"x" * len(SKILL_BODY))  # same size, different inode and content
        os.replace(impostor, tree / "SKILL.md")

    _after_listing(monkeypatch, swap)
    with pytest.raises(HashRefused) as caught:
        folder_hash(tree)
    assert caught.value.reason is HashRefusalReason.UNREADABLE_MEMBER


def test_file_replaced_by_a_symlink_after_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tree = make_tree(tmp_path / "basic", BASIC)
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"outside the tree")

    def swap() -> None:
        (tree / "SKILL.md").unlink()
        (tree / "SKILL.md").symlink_to(secret)

    _after_listing(monkeypatch, swap)
    with pytest.raises(HashRefused) as caught:
        folder_hash(tree)  # O_NOFOLLOW refuses to open the link, so the outside file is never read
    assert caught.value.reason is HashRefusalReason.UNREADABLE_MEMBER


def test_file_that_shrinks_while_it_is_being_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tree = make_tree(tmp_path / "basic", BASIC)
    real_read = os.read

    def short_read(fd: int, size: int) -> bytes:
        data = real_read(fd, size)
        return data[:-1]

    monkeypatch.setattr(folderhash, "os", fake_os(read=short_read))
    with pytest.raises(HashRefused) as caught:
        folder_hash(tree)
    assert caught.value.reason is HashRefusalReason.UNREADABLE_MEMBER


def test_file_that_grows_while_it_is_being_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tree = make_tree(tmp_path / "basic", BASIC)
    real_read = os.read

    def long_read(fd: int, size: int) -> bytes:
        data = real_read(fd, size)
        return data + b"extra" if data else data

    monkeypatch.setattr(folderhash, "os", fake_os(read=long_read))
    with pytest.raises(HashRefused) as caught:
        folder_hash(tree)
    assert caught.value.reason is HashRefusalReason.UNREADABLE_MEMBER


def test_a_file_name_that_is_not_utf8_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Simulated listing: macOS refuses to create such a name on disk (see the next test)."""
    tree = make_tree(tmp_path / "basic", BASIC)
    real_walk = folderhash._walk

    def walk_with_a_bad_name(root: Path | str) -> Any:
        listing = real_walk(root)
        real_member = listing.members[0]
        bad = folderhash._Member("bad-\udcff", real_member.path, real_member.ino, real_member.size)
        return folderhash._Listing(
            (*listing.members, bad), listing.symlinks, listing.special, listing.total_bytes
        )

    monkeypatch.setattr(folderhash, "_walk", walk_with_a_bad_name)
    with pytest.raises(HashRefused) as caught:
        folder_hash(tree)
    assert caught.value.reason is HashRefusalReason.UNREADABLE_MEMBER
    assert "UTF-8" in caught.value.detail


def test_a_non_utf8_file_name_on_disk_is_refused_where_the_filesystem_allows_it(
    tmp_path: Path,
) -> None:
    root = tmp_path / "odd"
    root.mkdir()
    try:
        fd = os.open(os.fsencode(root) + b"/bad-\xff", os.O_CREAT | os.O_WRONLY, 0o644)
    except OSError:
        pytest.skip("this filesystem rejects file names that are not valid UTF-8")
    os.close(fd)
    with pytest.raises(HashRefused) as caught:
        folder_hash(root)
    assert caught.value.reason is HashRefusalReason.UNREADABLE_MEMBER


# --- manifest and wrapper -----------------------------------------------------------------------


def test_manifest_describes_every_file(tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "basic", BASIC)
    manifest = tree_manifest(tree)
    assert manifest.folder_hash == H1
    assert manifest.total_bytes == sum(len(data) for data, _ in BASIC.values())
    by_rel = {f.rel: f for f in manifest.files}
    assert set(by_rel) == set(BASIC)
    assert by_rel["scripts/run.sh"].executable is True
    assert by_rel["SKILL.md"].executable is False
    assert by_rel["SKILL.md"].sha256 == hashlib.sha256(SKILL_BODY).hexdigest()
    assert by_rel["SKILL.md"].size == len(SKILL_BODY)


def test_folder_hasher_is_the_same_function(tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "basic", BASIC)
    hasher = FolderHasher()
    assert hasher.hash(tree) == H1
    assert hasher.manifest(tree).folder_hash == H1
    shutil.rmtree(tree)
    with pytest.raises(HashRefused):
        hasher.hash(tree)
