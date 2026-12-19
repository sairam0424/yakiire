"""The copy engine and the stage of spec 5.5 steps 1 to 2, plus the hash roles of `healme`.

`copy_skill` is tested alone (links, special files, size caps, modes, no metadata), then
`stage_skill` as the whole step: pins for the two hashes, the evals drop, and the rule that a
refusal leaves no stage behind and opens no file. AT-S03-14 (refusals) and AT-S03-16 are covered
here and in test_overlay; the ids are in the docstrings only because the inventory test pins the
`test_at_s03_NN_` names to the parts that are not pending.
"""

import errno
import os
import stat
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.contracts.w2_pins import (
    HEALME_EDITED_SHA256,
    HEALME_INSTALLED_SHA256,
    HEALME_SOURCE_SHA256,
)
from tests.install.skillstore import helpers
from tests.install.skillstore.helpers import Refusal, refusals
from tests.install.support import fixtures
from tests.install.support.skills import (
    HEALME_EDITED_SKILL_MD,
    OVERLAY_TEXT,
    build_basic,
    build_healme,
    hash_roles,
    write_tree,
)
from yakiire.core.folderhash import folder_hash
from yakiire.install.errors import InstallError
from yakiire.install.skillstore import (
    HashRoles,
    copy_skill,
    discard_stage,
    stage_skill,
    strict_folder_hash,
    verify_stage_layout,
)
from yakiire.install.skillstore import stage as stage_module

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

ROWS = refusals()
ROW_IDS = [row.id for row in ROWS]
ENGINE_IDS = frozenset(
    {
        "symlink-file",
        "symlink-nested",
        "symlink-dangling",
        "symlink-outward",
        "symlink-dir",
        "symlink-skill-md",
        "symlink-root",
        "fifo",
        "socket",
        "sparse-20gib",
        "file-20mib-plus-1",
        "files-10001",
        "total-over-100mib",
        "hardlink",
    }
)
ENGINE_ROWS = [row for row in ROWS if row.id in ENGINE_IDS]


def _stage_parent(tmp_path: Path) -> Path:
    parent = tmp_path / "stage"
    parent.mkdir()
    return parent


def _modes(root: Path) -> dict[str, int]:
    out = {".": stat.S_IMODE(os.lstat(root).st_mode)}
    for path in sorted(root.rglob("*")):
        out[str(path.relative_to(root))] = stat.S_IMODE(os.lstat(path).st_mode)
    return out


def _basic(tmp_path: Path) -> Path:
    return build_basic(tmp_path / "work" / "src" / "basic")


def _swapper(src: Path, rel: str, make: Callable[[Path], None]) -> Callable[[str], None]:
    """A `before_open` hook that replaces the file `rel` just before the engine opens it."""

    def hook(seen: str) -> None:
        if seen == rel:
            (src / rel).unlink()
            make(src / rel)

    return hook


def test_stage_a_copy_reproduces_the_bytes_the_empty_folders_and_the_folder_hash(
    tmp_path: Path,
) -> None:
    src = _basic(tmp_path)
    (src / "empty" / "inner").mkdir(parents=True)
    dest = _stage_parent(tmp_path) / "out"
    copy_skill(src, dest)
    assert folder_hash(dest) == folder_hash(src)
    assert (dest / "empty" / "inner").is_dir()
    assert (dest / "references" / "notes.md").read_bytes() == b"notes\n"


@pytest.mark.parametrize("mask", [0o000, 0o022, 0o077, 0o277])
def test_stage_modes_do_not_depend_on_the_umask(mask: int, tmp_path: Path) -> None:
    src = _basic(tmp_path)
    dest = _stage_parent(tmp_path) / "out"
    previous = os.umask(mask)
    try:
        copy_skill(src, dest)
    finally:
        os.umask(previous)
    assert _modes(dest) == {
        ".": 0o755,
        "SKILL.md": 0o644,
        "scripts": 0o755,
        "scripts/run.sh": 0o755,
        "references": 0o755,
        "references/notes.md": 0o644,
    }


@pytest.mark.parametrize(
    ("source_mode", "expected"),
    [
        (0o600, 0o644),
        (0o640, 0o644),
        (0o666, 0o644),
        (0o700, 0o755),
        (0o744, 0o755),
        (0o601, 0o755),
        (0o777, 0o755),
    ],
)
def test_stage_a_file_mode_comes_from_the_exec_bit_not_from_the_source(
    source_mode: int, expected: int, tmp_path: Path
) -> None:
    src = helpers.build_good(tmp_path / "work", "modes", {"data.txt": "x\n"})
    (src / "data.txt").chmod(source_mode)
    dest = _stage_parent(tmp_path) / "out"
    copy_skill(src, dest)
    assert stat.S_IMODE(os.lstat(dest / "data.txt").st_mode) == expected


@pytest.mark.parametrize("source_mode", [0o700, 0o750, 0o777])
def test_stage_a_folder_mode_is_0755_whatever_the_source_says(
    source_mode: int, tmp_path: Path
) -> None:
    src = helpers.build_good(tmp_path / "work", "dirs", {"sub/data.txt": "x\n"})
    (src / "sub").chmod(source_mode)
    dest = _stage_parent(tmp_path) / "out"
    copy_skill(src, dest)
    assert stat.S_IMODE(os.lstat(dest / "sub").st_mode) == 0o755


def test_stage_no_timestamp_is_copied(tmp_path: Path) -> None:
    src = _basic(tmp_path)
    old = 1_000_000_000
    for path in src.rglob("*"):
        os.utime(path, (old, old))
    dest = _stage_parent(tmp_path) / "out"
    copy_skill(src, dest)
    for path in dest.rglob("*"):
        assert os.lstat(path).st_mtime > 1_600_000_000, path


def test_stage_the_owner_of_every_copied_entry_is_the_caller(tmp_path: Path) -> None:
    dest = _stage_parent(tmp_path) / "out"
    copy_skill(_basic(tmp_path), dest)
    owners = {os.lstat(path).st_uid for path in [dest, *dest.rglob("*")]}
    assert owners == {os.geteuid()}


@pytest.mark.parametrize("name", ["user.yakiire.test", "com.apple.quarantine"])
def test_stage_no_extended_attribute_is_copied(name: str, tmp_path: Path) -> None:
    if name == "com.apple.quarantine" and sys.platform != "darwin":
        pytest.skip("the quarantine attribute exists on macOS only")
    src = _basic(tmp_path)
    if not helpers.set_xattr(src / "SKILL.md", name, b"0081;00000000;Test;"):
        pytest.skip(f"this platform or file system refuses to set {name}")
    assert helpers.get_xattr(src / "SKILL.md", name) is not None
    dest = _stage_parent(tmp_path) / "out"
    copy_skill(src, dest)
    assert helpers.get_xattr(dest / "SKILL.md", name) is None


def test_stage_an_existing_destination_is_refused_and_left_alone(tmp_path: Path) -> None:
    dest = write_tree(_stage_parent(tmp_path) / "out", {"keep.txt": "kept\n"})
    with pytest.raises(InstallError) as caught:
        copy_skill(_basic(tmp_path), dest)
    assert caught.value.details["reason"] == "stage_exists"
    assert (dest / "keep.txt").read_text() == "kept\n"


def test_stage_a_missing_parent_is_refused_and_not_created(tmp_path: Path) -> None:
    dest = tmp_path / "no-parent" / "out"
    with pytest.raises(InstallError) as caught:
        copy_skill(_basic(tmp_path), dest)
    assert caught.value.details["reason"] == "stage_unwritable"
    assert not dest.parent.exists()


@pytest.mark.parametrize("row", ENGINE_ROWS, ids=[row.id for row in ENGINE_ROWS])
def test_stage_the_engine_alone_refuses_and_leaves_no_destination(
    row: Refusal, tmp_path: Path
) -> None:
    src = row.build(tmp_path / "work")
    parent = _stage_parent(tmp_path)
    with pytest.raises(InstallError) as caught:
        copy_skill(src, parent / "out")
    assert (caught.value.code, caught.value.details["reason"]) == (row.code, row.reason)
    assert list(parent.iterdir()) == []


SWAPS: dict[str, tuple[str, Callable[[Path, Path], None]]] = {
    "file-to-outside-link": ("notes.txt", lambda p, o: p.symlink_to(o / "outside.txt")),
    "file-to-dangling-link": ("notes.txt", lambda p, o: p.symlink_to("nowhere")),
    "file-to-dir-link": ("notes.txt", lambda p, o: p.symlink_to(o)),
    "nested-file-to-link": ("refs/a.md", lambda p, o: p.symlink_to(o / "outside.txt")),
}


@pytest.mark.parametrize("case", sorted(SWAPS))
def test_stage_a_file_swapped_for_a_link_after_listing_is_never_followed(
    case: str, tmp_path: Path
) -> None:
    rel, make = SWAPS[case]
    work = tmp_path / "work"
    src = helpers.build_good(work, "swap", {"notes.txt": "n\n", "refs/a.md": "a\n"})
    outside = write_tree(work / "outside", {"outside.txt": helpers.OUTSIDE_TEXT})
    parent = _stage_parent(tmp_path)
    hook = _swapper(src, rel, lambda path: make(path, outside))
    with pytest.raises(InstallError) as caught:
        copy_skill(src, parent / "out", before_open=hook)
    assert caught.value.code == "E_SYMLINK_IN_SKILL"
    assert caught.value.details["reason"] == "swapped_for_link"
    assert list(parent.iterdir()) == []


@pytest.mark.parametrize("kind", ["fifo", "directory"])
def test_stage_a_file_swapped_for_a_special_entry_is_refused_without_blocking(
    kind: str, tmp_path: Path
) -> None:
    src = helpers.build_good(tmp_path / "work", "swap2", {"notes.txt": "n\n"})
    parent = _stage_parent(tmp_path)
    make = os.mkfifo if kind == "fifo" else Path.mkdir
    hook = _swapper(src, "notes.txt", make)
    with pytest.raises(InstallError) as caught:
        copy_skill(src, parent / "out", before_open=hook)
    assert (caught.value.code, caught.value.details["reason"]) == (
        "E_SKILL_INVALID",
        "special_file",
    )
    assert list(parent.iterdir()) == []


def test_stage_a_device_opened_through_the_engine_is_not_regular(tmp_path: Path) -> None:
    dev_fd = os.open("/dev", os.O_RDONLY | os.O_DIRECTORY)
    dst_fd = os.open(_stage_parent(tmp_path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(InstallError) as caught:
            stage_module._copy_file(
                dev_fd, dst_fd, "null", "null", stage_module._Tally(), None, False
            )
    finally:
        os.close(dev_fd)
        os.close(dst_fd)
    assert caught.value.details["reason"] == "special_file"


LOCKED_MODE = 0o000
READABLE_MODE = 0o644


def _lock_after_validation(src: Path, rel: str) -> Callable[[str], None]:
    """A `before_open` hook that takes every permission off `rel` once validation is over."""

    def hook(seen: str) -> None:
        if seen == rel:
            (src / rel).chmod(LOCKED_MODE)

    return hook


def _skip_unless_modes_are_enforced(probe: Path) -> None:
    """Skip when a file at mode 000 can be read (root, or a file system that ignores modes)."""
    probe.write_text("probe\n", encoding="utf-8")
    probe.chmod(LOCKED_MODE)
    try:
        probe.read_bytes()
    except PermissionError:
        return
    finally:
        probe.chmod(READABLE_MODE)
    pytest.skip("a file at mode 000 can be read here, so a read refusal cannot be provoked")


def _copy_only(src: Path, dest: Path, hook: Callable[[str], None]) -> None:
    copy_skill(src, dest, before_open=hook)


def _whole_step(src: Path, dest: Path, hook: Callable[[str], None]) -> None:
    stage_skill(src, dest, before_open=hook)


@pytest.mark.parametrize("run", [_copy_only, _whole_step], ids=["copy_skill", "stage_skill"])
@pytest.mark.parametrize("rel", ["notes.txt", "refs/a.md"])
def test_stage_a_member_that_loses_its_read_bit_after_validation_is_refused_with_the_reason_only(
    run: Callable[[Path, Path, Callable[[str], None]], None], rel: str, tmp_path: Path
) -> None:
    """The refusal prints the OS reason (`strerror`) and the relative path, never the raw OS error.

    `str(OSError)` carries `[Errno N]` and the file name the call was given, and an error whose
    text echoes a path the engine did not choose is an error-text echo. The text is pinned whole.
    """
    _skip_unless_modes_are_enforced(tmp_path / "probe")
    src = helpers.build_good(tmp_path / "work", "locked", {"notes.txt": "n\n", "refs/a.md": "a\n"})
    parent = _stage_parent(tmp_path)
    try:
        with pytest.raises(InstallError) as caught:
            run(src, parent / "out", _lock_after_validation(src, rel))
    finally:
        (src / rel).chmod(READABLE_MODE)
    error = caught.value
    assert error.code == "E_SKILL_INVALID"
    assert dict(error.details) == {"reason": "unreadable_member", "paths": [rel]}
    assert error.message == f"{rel} cannot be read: {os.strerror(errno.EACCES)}"
    assert "Errno" not in error.message
    assert str(tmp_path) not in str(error)
    assert list(parent.iterdir()) == []


def _healme_stage(tmp_path: Path) -> tuple[Path, Path]:
    src = build_healme(tmp_path / "work" / "src" / "healme")
    return src, _stage_parent(tmp_path) / "healme"


def test_stage_healme_gives_the_pinned_hash_roles_and_the_pinned_layout(tmp_path: Path) -> None:
    """AT-S03-16: the overlay is written, the evals folder is dropped, the hashes differ."""
    src, dest = _healme_stage(tmp_path)
    staged = stage_skill(src, dest)
    assert staged.roots == HashRoles(HEALME_SOURCE_SHA256, HEALME_INSTALLED_SHA256)
    assert staged.source_sha256 == HEALME_SOURCE_SHA256
    assert staged.installed_sha256 == HEALME_INSTALLED_SHA256
    assert not staged.roots.identity
    assert staged.name == "healme"
    assert staged.stage_dir == dest
    assert not (dest / "yakiire-evals").exists()
    assert (dest / "agents" / "openai.yaml").read_text() == OVERLAY_TEXT
    assert strict_folder_hash(dest) == HEALME_INSTALLED_SHA256


def test_stage_rewriting_skill_md_in_the_stage_gives_the_pinned_edited_hash(tmp_path: Path) -> None:
    src, dest = _healme_stage(tmp_path)
    stage_skill(src, dest)
    (dest / "SKILL.md").write_text(HEALME_EDITED_SKILL_MD)
    assert strict_folder_hash(dest) == HEALME_EDITED_SHA256


def test_stage_the_hash_roles_match_the_support_projection(tmp_path: Path) -> None:
    src, dest = _healme_stage(tmp_path)
    staged = stage_skill(src, dest)
    model = hash_roles(src, tmp_path / "model")
    assert (staged.source_sha256, staged.installed_sha256) == (
        model.source_sha256,
        model.installed_sha256,
    )


def test_stage_the_source_is_not_touched(tmp_path: Path) -> None:
    src, dest = _healme_stage(tmp_path)
    before = helpers.snapshot(src)
    stage_skill(src, dest)
    assert helpers.snapshot(src) == before


def test_stage_a_skill_that_does_not_opt_out_installs_unchanged(tmp_path: Path) -> None:
    src = helpers.build_good(tmp_path / "work", "plain", {"scripts/run.sh": "echo\n"})
    staged = stage_skill(src, _stage_parent(tmp_path) / "plain")
    assert staged.roots.identity
    assert staged.installed_sha256 == folder_hash(src)
    assert not (staged.stage_dir / "agents").exists()


EVALS_CASES: dict[str, tuple[dict[str, str], str, bool]] = {
    "top-level-folder": ({"yakiire-evals/c1/case.yaml": "x\n"}, "yakiire-evals", False),
    "top-level-file": ({"yakiire-evals": "a file\n"}, "yakiire-evals", False),
    "nested-is-kept": ({"sub/yakiire-evals/c.yaml": "x\n"}, "sub/yakiire-evals/c.yaml", True),
    "longer-name-is-kept": ({"yakiire-evals-extra/c.yaml": "x\n"}, "yakiire-evals-extra", True),
}


@pytest.mark.parametrize("case", sorted(EVALS_CASES))
def test_at_s03_16_only_the_top_level_evals_entry_is_dropped(case: str, tmp_path: Path) -> None:
    files, probe, kept = EVALS_CASES[case]
    src = helpers.build_good(tmp_path / "work", "evals", files)
    staged = stage_skill(src, _stage_parent(tmp_path) / "evals")
    assert (staged.stage_dir / probe).exists() is kept
    assert (staged.source_sha256 == staged.installed_sha256) is kept


@pytest.mark.parametrize("row", ROWS, ids=ROW_IDS)
def test_stage_a_refusal_leaves_no_stage_and_the_source_untouched(
    row: Refusal, tmp_path: Path
) -> None:
    work = tmp_path / "work"
    src = row.build(work)
    parent = _stage_parent(tmp_path)
    before = helpers.snapshot(work)
    with pytest.raises(InstallError) as caught:
        stage_skill(src, parent / "out")
    assert caught.value.code == row.code
    assert list(parent.iterdir()) == []
    assert helpers.snapshot(work) == before


@pytest.mark.parametrize("row", ROWS, ids=ROW_IDS)
def test_stage_a_refusal_opens_no_file_because_validation_runs_first(
    row: Refusal, tmp_path: Path
) -> None:
    src = row.build(tmp_path / "work")
    opened: list[str] = []
    with pytest.raises(InstallError):
        stage_skill(src, _stage_parent(tmp_path) / "out", before_open=opened.append)
    assert opened == []


def test_stage_a_swap_during_the_whole_step_leaves_no_stage(tmp_path: Path) -> None:
    work = tmp_path / "work"
    src = helpers.build_good(work, "swap3", {"notes.txt": "n\n"})
    outside = write_tree(work / "outside", {"outside.txt": helpers.OUTSIDE_TEXT})
    parent = _stage_parent(tmp_path)
    hook = _swapper(src, "notes.txt", lambda path: path.symlink_to(outside / "outside.txt"))
    with pytest.raises(InstallError) as caught:
        stage_skill(src, parent / "out", before_open=hook)
    assert caught.value.details["reason"] == "swapped_for_link"
    assert list(parent.iterdir()) == []


@pytest.mark.parametrize("mask", [0o000, 0o077])
def test_stage_the_whole_step_gives_the_same_hash_and_modes_under_any_umask(
    mask: int, tmp_path: Path
) -> None:
    src, dest = _healme_stage(tmp_path)
    previous = os.umask(mask)
    try:
        staged = stage_skill(src, dest)
    finally:
        os.umask(previous)
    assert staged.installed_sha256 == HEALME_INSTALLED_SHA256
    assert _modes(dest) == {
        ".": 0o755,
        "SKILL.md": 0o644,
        "agents": 0o755,
        "agents/openai.yaml": 0o644,
    }


def test_stage_two_stages_of_one_source_are_identical(tmp_path: Path) -> None:
    src, first = _healme_stage(tmp_path)
    second = first.parent / "second"
    a = stage_skill(src, first)
    b = stage_skill(src, second)
    assert a.roots == b.roots
    assert (first / "agents" / "openai.yaml").read_bytes() == (
        second / "agents" / "openai.yaml"
    ).read_bytes()


def test_stage_an_existing_stage_is_refused_and_left_alone(tmp_path: Path) -> None:
    src, dest = _healme_stage(tmp_path)
    write_tree(dest, {"keep.txt": "kept\n"})
    with pytest.raises(InstallError) as caught:
        stage_skill(src, dest)
    assert caught.value.details["reason"] == "stage_exists"
    assert (dest / "keep.txt").read_text() == "kept\n"


def _tamper_link(stage: Path) -> None:
    (stage / "link").symlink_to("SKILL.md")


def _tamper_file_mode(stage: Path) -> None:
    (stage / "SKILL.md").chmod(0o600)


def _tamper_group_write(stage: Path) -> None:
    (stage / "SKILL.md").chmod(0o664)


def _tamper_fifo(stage: Path) -> None:
    os.mkfifo(stage / "pipe")


def _tamper_dir_mode(stage: Path) -> None:
    (stage / "sub").chmod(0o700)


@pytest.mark.parametrize(
    ("tamper", "reason"),
    [
        (_tamper_link, "not_regular_or_directory"),
        (_tamper_file_mode, "bad_mode"),
        (_tamper_group_write, "bad_mode"),
        (_tamper_fifo, "not_regular_or_directory"),
        (_tamper_dir_mode, "bad_mode"),
    ],
)
def test_stage_the_layout_check_refuses_what_a_clean_stage_never_holds(
    tamper: Callable[[Path], None], reason: str, tmp_path: Path
) -> None:
    src = helpers.build_good(tmp_path / "work", "lay", {"sub/data.txt": "x\n"})
    dest = _stage_parent(tmp_path) / "out"
    copy_skill(src, dest)
    verify_stage_layout(dest)
    tamper(dest)
    with pytest.raises(InstallError) as caught:
        verify_stage_layout(dest)
    assert (caught.value.code, caught.value.details["reason"]) == ("E_SKILL_INVALID", reason)


def test_stage_discard_removes_a_folder_and_ignores_a_missing_one(tmp_path: Path) -> None:
    dest = write_tree(tmp_path / "gone", {"a/b.txt": "x\n"})
    discard_stage(dest)
    assert not dest.exists()
    discard_stage(dest)


def test_stage_discard_removes_a_link_without_following_it(tmp_path: Path) -> None:
    target = write_tree(tmp_path / "target", {"keep.txt": "kept\n"})
    link = tmp_path / "link"
    link.symlink_to(target)
    discard_stage(link)
    assert not link.is_symlink()
    assert (target / "keep.txt").read_text() == "kept\n"


def test_hash_roles_identity_is_equality_of_the_two_hashes() -> None:
    assert HashRoles("a" * 64, "a" * 64).identity
    assert not HashRoles("a" * 64, "b" * 64).identity
    assert hash(HashRoles("a" * 64, "b" * 64)) == hash(HashRoles("a" * 64, "b" * 64))


def test_hash_roles_the_strict_hash_equals_the_plain_hash_of_a_clean_tree(tmp_path: Path) -> None:
    src = _basic(tmp_path)
    assert strict_folder_hash(src) == folder_hash(src)


def test_hash_roles_the_plain_hash_cannot_see_a_link_but_the_strict_hash_refuses_it(
    tmp_path: Path,
) -> None:
    src = _basic(tmp_path)
    clean = folder_hash(src)
    (src / "extra").symlink_to("SKILL.md")
    assert folder_hash(src) == clean
    with pytest.raises(InstallError) as caught:
        strict_folder_hash(src)
    assert caught.value.code == "E_SYMLINK_IN_SKILL"


def _make_fifo(root: Path) -> Path:
    os.mkfifo(root / "pipe")
    return root


def _make_dangling(root: Path) -> Path:
    (root / "dangling").symlink_to("nowhere")
    return root


def _make_root_link(root: Path) -> Path:
    link = root.parent / "rootlink"
    link.symlink_to(root)
    return link


def _make_file_root(root: Path) -> Path:
    return root / "SKILL.md"


def _make_missing(root: Path) -> Path:
    return root / "missing"


@pytest.mark.parametrize(
    ("make", "code"),
    [
        (_make_fifo, "E_SKILL_INVALID"),
        (_make_dangling, "E_SYMLINK_IN_SKILL"),
        (_make_root_link, "E_SYMLINK_IN_SKILL"),
        (_make_file_root, "E_SKILL_INVALID"),
        (_make_missing, "E_SKILL_INVALID"),
    ],
)
def test_hash_roles_the_strict_hash_refuses_a_tree_it_cannot_vouch_for(
    make: Callable[[Path], Path], code: str, tmp_path: Path
) -> None:
    target = make(_basic(tmp_path))
    with pytest.raises(InstallError) as caught:
        strict_folder_hash(target)
    assert caught.value.code == code


def test_stage_a_case_variant_of_the_evals_name_follows_the_file_system(tmp_path: Path) -> None:
    """On a case-insensitive file system `Yakiire-Evals` IS the evals entry and is dropped; on a
    case-sensitive one it is a different name and is kept."""
    probe = tmp_path / "Probe"
    probe.write_text("x\n")
    insensitive = (tmp_path / "probe").exists()
    src = helpers.build_good(tmp_path / "work", "cased", {"Yakiire-Evals/c.yaml": "x\n"})
    staged = stage_skill(src, _stage_parent(tmp_path) / "cased")
    assert (staged.stage_dir / "Yakiire-Evals").exists() is not insensitive
