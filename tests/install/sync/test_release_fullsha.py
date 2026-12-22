"""A release folder is trusted only for the FULL commit it was built from (security finding 5).

A folder is named by the first 12 hex digits of its commit, so two commits that share those digits
(a prefix a hostile repository can grind for) name the same folder. The full commit is recorded in
a sidecar `.yakiire/<r|x>-<sha12>.<NAME>.sha` that lives beside the lock and the log, never inside
the extracted tree (the repository controls the tree), and a folder is reused only when the sidecar
equals the requested commit exactly; anything else rebuilds it.

The two commits of these tests are forced to share their first 12 digits by hand (the real grind
is not needed). The mutants this module is written against (each turns a named test red): the
sidecar is compared on its first 12 digits only; the sidecar is not consulted; a missing sidecar
counts as a match; `prune` leaves the sidecar of a folder it removed; a colliding rebuild removes
the old folder before the new archive was judged.
"""

import os
import stat
from pathlib import Path

import pytest

from tests.install.support import fixtures
from tests.install.support.sync_release_kit import (
    MARKER,
    Kit,
    build_kit,
    install_experiment,
    install_release,
    make_sha,
    release_files,
    release_tar,
)
from tests.install.support.sync_tars import snapshot, tree
from yakiire.install.catalog import validate_release
from yakiire.install.errors import InstallError
from yakiire.install.sync.release import (
    flip_current,
    install_archive,
    prune,
    release_name,
    sidecar_rel,
)
from yakiire.install.sync.tarsafe import TarCaps

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

FOLDERS = ("releases", "experiments")
PREFIX = "abcdef012345"
SHA_A = PREFIX + "1" * 28
SHA_B = PREFIX + "2" * 28
SIDECAR_MODE = 0o600
EXPERIMENT_FILE = "trees/e/SKILL.md"
OLD_STAMP = 1.0


@pytest.fixture
def kit(tmp_path: Path) -> Kit:
    return build_kit(tmp_path)


def build(kit: Kit, sha: str, marker: str, folder: str, *, stamp: float = 1.0) -> Path:
    """Install `sha` from a tree whose marker text is `marker` (it tells the commits apart)."""
    if folder == "releases":
        data, validate = release_tar(marker), validate_release
    else:
        data, validate = tree({"experiments.json": b"{}", EXPERIMENT_FILE: marker.encode()}), None
    return install_archive(
        kit.layout,
        kit.jail,
        kit.name,
        sha,
        data,
        TarCaps(),
        folder=folder,
        validate=validate,
        clock=lambda: stamp,
    )


def marker_of(path: Path, folder: str) -> str:
    return (path / (MARKER if folder == "releases" else EXPERIMENT_FILE)).read_text()


def sidecar_path(kit: Kit, sha: str, folder: str) -> Path:
    return kit.jail.path(sidecar_rel(kit.name, sha, folder=folder))


def sidecar_names(kit: Kit) -> list[str]:
    folder = kit.layout.root / ".yakiire"
    return sorted(name for name in os.listdir(folder) if name.endswith(".sha"))


# --- the two commits really collide ------------------------------------------------------------


def test_the_two_test_commits_share_their_folder_name_but_not_their_commit() -> None:
    assert SHA_A != SHA_B
    assert release_name(SHA_A) == release_name(SHA_B) == PREFIX


# --- a prefix collision never reuses the other commit's folder ---------------------------------


@pytest.mark.parametrize("folder", FOLDERS)
def test_two_commits_with_equal_12_digit_prefixes_never_reuse_each_others_folder(
    kit: Kit, folder: str
) -> None:
    first = build(kit, SHA_A, "a", folder)
    assert marker_of(first, folder) == "a"
    second = build(kit, SHA_B, "b", folder)
    assert second == first
    assert marker_of(second, folder) == "b"
    assert sidecar_path(kit, SHA_B, folder).read_bytes() == SHA_B.encode()
    third = build(kit, SHA_A, "a-again", folder)
    assert marker_of(third, folder) == "a-again"
    assert sidecar_path(kit, SHA_A, folder).read_bytes() == SHA_A.encode()


@pytest.mark.parametrize("folder", FOLDERS)
def test_the_same_full_commit_is_reused_and_its_age_refreshed(kit: Kit, folder: str) -> None:
    first = build(kit, SHA_A, "a", folder, stamp=100.0)
    again = install_archive(
        kit.layout,
        kit.jail,
        kit.name,
        SHA_A,
        b"not a tar",
        TarCaps(),
        folder=folder,
        validate=validate_release if folder == "releases" else None,
        clock=lambda: 200.0,
    )
    assert again == first
    assert marker_of(first, folder) == "a"
    assert first.stat().st_mtime == 200.0
    assert sidecar_path(kit, SHA_A, folder).read_bytes() == SHA_A.encode()


def test_a_colliding_commit_that_is_refused_leaves_the_other_commit_served(kit: Kit) -> None:
    folder = build(kit, SHA_A, "a", "releases")
    flip_current(kit.layout, kit.jail, kit.name, release_name(SHA_A))
    before = snapshot(kit.base)
    hostile = tree({**release_files("b"), "plugins/p/.mcp.json": b"{}"})
    with pytest.raises(InstallError) as caught:
        install_archive(kit.layout, kit.jail, kit.name, SHA_B, hostile, TarCaps())
    assert caught.value.code == "E_MCP_IN_PLUGIN"
    assert snapshot(kit.base) == before
    assert (kit.layout.current(kit.name) / MARKER).read_text() == "a"
    reused = install_archive(kit.layout, kit.jail, kit.name, SHA_A, b"not a tar", TarCaps())
    assert reused == folder and marker_of(reused, "releases") == "a"


# --- the sidecar is the proof: anything but the exact commit rebuilds --------------------------


def tamper(kit: Kit, shape: str) -> None:
    path = sidecar_path(kit, SHA_A, "releases")
    os.unlink(path)
    if shape == "missing":
        return
    if shape == "linked_to_the_right_commit":
        real = kit.outside / "real.sha"
        real.write_bytes(SHA_A.encode())
        os.utime(real, (OLD_STAMP, OLD_STAMP))
        os.symlink(real, path)
    elif shape == "directory":
        os.mkdir(path)
    else:
        path.write_bytes(
            {
                "colliding_commit": SHA_B.encode(),
                "first_12_digits_only": PREFIX.encode(),
                "empty": b"",
                "newline_suffix": SHA_A.encode() + b"\n",
                "upper_case": SHA_A.upper().encode(),
                "oversized": SHA_A.encode() + b"0" * 4096,
            }[shape]
        )


TAMPER_SHAPES = (
    "missing",
    "colliding_commit",
    "first_12_digits_only",
    "empty",
    "newline_suffix",
    "upper_case",
    "oversized",
    "linked_to_the_right_commit",
    "directory",
)


@pytest.mark.parametrize("shape", TAMPER_SHAPES)
def test_a_sidecar_that_is_missing_or_not_exactly_the_commit_rebuilds_the_folder(
    kit: Kit, shape: str
) -> None:
    build(kit, SHA_A, "a", "releases")
    tamper(kit, shape)
    rebuilt = build(kit, SHA_A, "rebuilt", "releases")
    assert marker_of(rebuilt, "releases") == "rebuilt"
    path = sidecar_path(kit, SHA_A, "releases")
    assert path.read_bytes() == SHA_A.encode()
    assert stat.S_ISREG(path.lstat().st_mode)
    real = kit.outside / "real.sha"
    # The audit resolves a link when it records the jail's report, so the removal of the link
    # shows the file it pointed to; the file itself must not have been written.
    assert set(kit.audit.outside()) <= {real}
    assert sorted(os.listdir(kit.outside)) in (["keep.txt"], ["keep.txt", "real.sha"])
    if shape == "linked_to_the_right_commit":
        assert real.read_bytes() == SHA_A.encode() and real.stat().st_mtime == OLD_STAMP


def test_a_folder_that_was_built_without_a_sidecar_is_not_trusted(kit: Kit) -> None:
    kit.jail.mkdirs(f"{kit.name}/releases")
    squatter = kit.layout.releases(kit.name) / release_name(SHA_A)
    for relative, data in release_files("planted").items():
        target = squatter / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    rebuilt = build(kit, SHA_A, "built", "releases")
    assert marker_of(rebuilt, "releases") == "built"


# --- where the sidecar lives -------------------------------------------------------------------


def test_the_sidecar_is_a_private_file_beside_the_lock_and_never_inside_the_tree(
    kit: Kit,
) -> None:
    folder = build(kit, SHA_A, "a", "releases")
    rel = sidecar_rel(kit.name, SHA_A)
    assert rel.startswith(".yakiire/") and rel.count("/") == 1
    path = kit.layout.root / rel
    assert stat.S_ISREG(path.lstat().st_mode)
    assert stat.S_IMODE(path.lstat().st_mode) == SIDECAR_MODE
    assert path.read_bytes() == SHA_A.encode()
    for found in folder.rglob("*"):
        if found.is_file():
            assert found.read_bytes() != SHA_A.encode()
    assert not any(found.name == path.name for found in folder.rglob("*"))
    assert kit.audit.outside() == ()


def test_a_sidecar_forged_inside_the_archive_is_not_consulted(kit: Kit) -> None:
    forged = {name: SHA_B.encode() for name in (Path(sidecar_rel(kit.name, SHA_B)).name, "sha")}
    install_archive(
        kit.layout,
        kit.jail,
        kit.name,
        SHA_A,
        tree({**release_files("a"), **forged}),
        TarCaps(),
    )
    second = build(kit, SHA_B, "b", "releases")
    assert marker_of(second, "releases") == "b"


def test_the_sidecar_name_tells_kind_commit_and_marketplace_apart() -> None:
    assert sidecar_rel("acme", SHA_A) == sidecar_rel("acme", SHA_B)
    assert sidecar_rel("acme", SHA_A) != sidecar_rel("beta", SHA_A)
    assert sidecar_rel("acme", SHA_A) != sidecar_rel("acme", SHA_A, folder="experiments")
    assert sidecar_rel("acme", SHA_A) != sidecar_rel("acme", make_sha(7))


@pytest.mark.parametrize("sha", ["", "abc", "A" * 40, "a" * 64, "a" * 39 + "\n"])
def test_a_sidecar_name_needs_a_full_lower_case_commit(sha: str) -> None:
    with pytest.raises(InstallError) as caught:
        sidecar_rel("acme", sha)
    assert caught.value.details["reason"] == "bad_sha"


@pytest.mark.parametrize("name", ["", "..", "a/b", "-x", "a..b"])
def test_a_sidecar_name_needs_a_safe_marketplace_name(name: str) -> None:
    with pytest.raises(InstallError):
        sidecar_rel(name, SHA_A)


# --- prune keeps no sidecar of a folder it removed ---------------------------------------------


def test_prune_removes_the_sidecar_of_each_release_it_removes(kit: Kit) -> None:
    for number in (1, 2, 3, 4):
        install_release(kit, number)
    assert len(sidecar_names(kit)) == 4
    assert prune(kit.layout, kit.jail, kit.name) == (release_name(make_sha(1)),)
    kept = sorted(Path(sidecar_rel(kit.name, make_sha(n))).name for n in (2, 3, 4))
    assert sidecar_names(kit) == kept


def test_prune_removes_the_sidecar_of_each_experiment_it_removes(kit: Kit) -> None:
    install_experiment(kit, 5)
    install_experiment(kit, 6)
    assert prune(kit.layout, kit.jail, kit.name, keep=1, folder="experiments") == (
        release_name(make_sha(5)),
    )
    assert sidecar_names(kit) == [
        Path(sidecar_rel(kit.name, make_sha(6), folder="experiments")).name
    ]
