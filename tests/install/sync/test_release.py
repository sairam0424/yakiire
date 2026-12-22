"""The release store: install from a hand-built tar, every hostile tar, the stage sweep, squatters.

Each refusal test checks the whole arena (the jail's home and the folder beside it) before and
after: a refused archive leaves no stage, no half release, and `current` where it was. The mutants
this module is written against (each turns a named test red): the stage is left on a failure; the
release is validated after it is moved; a squatter is not removed; a stage-named link is followed
or removed; the stage lives outside `.yakiire/tmp`; the jail of another layout is accepted.
"""

import os
import stat
from pathlib import Path

import pytest

from tests.install.support import fixtures
from tests.install.support.sync_release_kit import (
    MARKER,
    OUTSIDE_FILE,
    OUTSIDE_TEXT,
    Kit,
    build_kit,
    folder_names,
    install_experiment,
    install_release,
    make_sha,
    release_files,
    release_tar,
    sha12_of,
    stage_names,
)
from tests.install.support.sync_tars import (
    CANARY_NAME,
    DEFAULT_CAPS,
    hostile_cases,
    snapshot,
    tree,
)
from yakiire.install.errors import InstallError
from yakiire.install.skillstore import locks
from yakiire.install.sync.release import (
    SyncLayout,
    flip_current,
    install_archive,
    prune,
    release_name,
    sweep_stages,
    sync_jail,
)
from yakiire.install.sync.tarsafe import TarCaps

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

CASE_NAMES = sorted(hostile_cases(Path("/arena/outside")))
BAD_SHAS = ("", "abc", "A" * 40, "g" * 40, "a" * 41, "a" * 64, "a" * 39 + "\n")
BAD_NAMES = ("", "..", ".hidden", "a/b", "-x", "a..b", "x" * 65, "a b")


@pytest.fixture
def kit(tmp_path: Path) -> Kit:
    return build_kit(tmp_path)


def put_current(kit: Kit, number: int) -> None:
    install_release(kit, number)
    flip_current(kit.layout, kit.jail, kit.name, sha12_of(number))


def refusal_of(kit: Kit, number: int, data: bytes, caps: TarCaps = DEFAULT_CAPS) -> InstallError:
    with pytest.raises(InstallError) as caught:
        install_archive(kit.layout, kit.jail, kit.name, make_sha(number), data, caps)
    return caught.value


# --- install ----------------------------------------------------------------------------------


def test_a_release_is_installed_below_releases_and_no_stage_is_left(kit: Kit) -> None:
    path = install_release(kit, 1)
    assert path == kit.layout.releases(kit.name) / sha12_of(1)
    assert (path / MARKER).read_text() == "1"
    assert (path / ".claude-plugin" / "marketplace.json").is_file()
    assert stage_names(kit) == []
    assert folder_names(kit) == [sha12_of(1)]


def test_the_stage_is_below_the_stage_area_and_judged_before_the_release_exists(kit: Kit) -> None:
    seen: list[tuple[Path, bool]] = []

    def judge(path: Path) -> object:
        seen.append((path, (kit.layout.releases(kit.name) / sha12_of(1)).exists()))
        return None

    install_archive(
        kit.layout, kit.jail, kit.name, make_sha(1), release_tar(), TarCaps(), validate=judge
    )
    stage = kit.layout.root / ".yakiire" / "tmp" / f"r-{sha12_of(1)}"
    assert seen == [(stage, False)]


def test_an_experiment_tree_is_installed_below_experiments_in_an_x_stage(kit: Kit) -> None:
    seen: list[Path] = []

    def judge(path: Path) -> object:
        seen.append(path)
        return None

    install_archive(
        kit.layout,
        kit.jail,
        kit.name,
        make_sha(5),
        tree({"experiments.json": b"{}"}),
        TarCaps(),
        folder="experiments",
        validate=judge,
    )
    assert [path.name for path in seen] == [f"x-{sha12_of(5)}"]
    path = install_experiment(kit, 6)
    assert path == kit.layout.experiments(kit.name) / sha12_of(6)
    assert (path / "experiments.json").read_bytes() == b"{}"
    assert stage_names(kit) == []


def test_an_unknown_folder_is_a_caller_bug(kit: Kit) -> None:
    with pytest.raises(ValueError):
        install_archive(
            kit.layout, kit.jail, kit.name, make_sha(1), release_tar(), TarCaps(), folder="repo.git"
        )
    assert not kit.layout.market_dir(kit.name).exists()


# --- refusals ---------------------------------------------------------------------------------


@pytest.mark.parametrize("case_name", CASE_NAMES)
def test_a_hostile_archive_is_refused_and_current_and_the_arena_stay(
    kit: Kit, case_name: str
) -> None:
    case = hostile_cases(kit.outside)[case_name]
    put_current(kit, 1)
    before = snapshot(kit.base)
    error = refusal_of(kit, 2, case.data, case.caps)
    assert error.code == "E_MARKETPLACE_INVALID"
    assert error.details["reason"] in case.allowed
    assert snapshot(kit.base) == before
    assert not (kit.outside / CANARY_NAME).exists()
    assert stage_names(kit) == []
    assert os.readlink(kit.layout.current(kit.name)) == f"releases/{sha12_of(1)}"


def test_an_invalid_catalog_is_refused_before_anything_is_put_in_place(kit: Kit) -> None:
    put_current(kit, 1)
    before = snapshot(kit.base)
    bad = tree({**release_files(), ".claude-plugin/marketplace.json": b"{not json"})
    assert refusal_of(kit, 2, bad).code == "E_MARKETPLACE_INVALID"
    assert snapshot(kit.base) == before


def test_a_plugin_that_installs_mcp_servers_is_refused_before_any_flip(kit: Kit) -> None:
    put_current(kit, 1)
    before = snapshot(kit.base)
    bad = tree({**release_files(), "plugins/p/.mcp.json": b"{}"})
    assert refusal_of(kit, 2, bad).code == "E_MCP_IN_PLUGIN"
    assert snapshot(kit.base) == before
    assert stage_names(kit) == []


def test_a_refusal_names_no_member_and_no_path_of_the_archive(kit: Kit) -> None:
    case = hostile_cases(kit.outside)["absolute-name"]
    shown = str(refusal_of(kit, 2, case.data, case.caps))
    assert str(kit.outside) not in shown
    assert CANARY_NAME not in shown


def test_a_commit_that_is_not_40_lowercase_hex_is_refused() -> None:
    for text in BAD_SHAS:
        with pytest.raises(InstallError) as caught:
            release_name(text)
        assert caught.value.details["reason"] == "bad_sha"
    assert release_name(make_sha(255)) == make_sha(255)[:12]


# --- the stage sweep --------------------------------------------------------------------------


def test_stale_stages_are_swept_and_foreign_entries_stay(kit: Kit) -> None:
    install_release(kit, 1)
    kit.jail.write_file(f".yakiire/tmp/r-{sha12_of(7)}/deep/er/file.txt", b"x")
    kit.jail.mkdirs(f".yakiire/tmp/x-{sha12_of(8)}")
    kit.jail.mkdirs(".yakiire/tmp/keep-me")
    kit.jail.write_file(".yakiire/tmp/r-aaaaaaaaaaaa.txt", b"f")
    install_release(kit, 2)
    assert stage_names(kit) == ["keep-me", "r-aaaaaaaaaaaa.txt"]


def test_a_link_named_like_a_stage_is_neither_followed_nor_removed(kit: Kit) -> None:
    install_release(kit, 1)
    target = kit.outside / "linked"
    target.mkdir()
    (target / "a.txt").write_text("keep")
    link_rel = f".yakiire/tmp/r-{sha12_of(7)}"
    kit.jail.symlink(link_rel, str(target))
    assert sweep_stages(kit.jail) == ()
    install_release(kit, 2)
    assert os.path.islink(kit.jail.path(link_rel))
    assert os.listdir(target) == ["a.txt"]


def test_a_link_named_like_the_stage_in_use_fails_closed_and_stays(kit: Kit) -> None:
    install_release(kit, 1)
    target = kit.outside / "linked"
    target.mkdir()
    link_rel = f".yakiire/tmp/r-{sha12_of(3)}"
    kit.jail.symlink(link_rel, str(target))
    with pytest.raises(InstallError) as caught:
        install_release(kit, 3)
    assert caught.value.code == "E_PATH_ESCAPE"
    assert os.path.islink(kit.jail.path(link_rel))
    assert os.listdir(target) == []
    assert folder_names(kit) == [sha12_of(1)]


# --- existing destinations --------------------------------------------------------------------


def test_an_existing_valid_release_is_reused_and_its_age_is_refreshed(kit: Kit) -> None:
    first = install_release(kit, 1, stamp=100.0)
    again = install_archive(
        kit.layout, kit.jail, kit.name, make_sha(1), b"not a tar", TarCaps(), clock=lambda: 200.0
    )
    assert again == first
    assert (first / MARKER).read_text() == "1"
    assert first.stat().st_mtime == 200.0


@pytest.mark.parametrize("shape", ["file", "link", "invalid_folder", "empty_folder"])
def test_a_squatter_at_the_destination_is_removed_and_the_release_rebuilt(
    kit: Kit, shape: str
) -> None:
    kit.jail.mkdirs(f"{kit.name}/releases")
    dest = kit.layout.releases(kit.name) / sha12_of(1)
    if shape == "file":
        dest.write_text("squat")
    elif shape == "link":
        os.symlink(kit.outside, dest)
    else:
        dest.mkdir()
        if shape == "invalid_folder":
            (dest / "junk.txt").write_text("junk")
    path = install_release(kit, 1)
    assert not path.is_symlink() and path.is_dir()
    assert (path / MARKER).read_text() == "1"
    assert not (path / "junk.txt").exists()
    assert os.listdir(kit.outside) == [OUTSIDE_FILE]
    assert (kit.outside / OUTSIDE_FILE).read_text() == OUTSIDE_TEXT


# --- the jail and the fresh home --------------------------------------------------------------


def test_a_fresh_home_needs_no_folder_made_by_hand(tmp_path: Path) -> None:
    layout = SyncLayout(tmp_path.resolve() / "fresh" / "home")
    assert not layout.home.exists()
    jail = sync_jail(layout, "acme")
    assert stat.S_IMODE(layout.root.stat().st_mode) == 0o700
    lock = locks.try_lock(jail)
    assert lock is not None
    lock.release()
    os.close(jail.open_private_file(".yakiire/acme.log"))
    path = install_archive(layout, jail, "acme", make_sha(1), release_tar("1"), TarCaps())
    assert (path / MARKER).read_text() == "1"
    assert stat.S_IMODE((layout.root / ".yakiire").stat().st_mode) == 0o700
    assert (layout.root / ".yakiire" / "install.lock").is_file()
    assert not (layout.home / ".yakiire").exists()


def test_the_jail_writes_only_the_marketplace_folders_and_dot_yakiire(kit: Kit) -> None:
    assert kit.jail.scope_root == kit.layout.root
    assert kit.jail.skills_roots == ("acme", "acme/releases", "acme/experiments")
    for number in (1, 2, 3, 4):
        put_current(kit, number)
    install_experiment(kit, 5)
    prune(kit.layout, kit.jail, kit.name)
    assert kit.audit.writes()
    assert kit.audit.outside() == ()
    assert sorted(os.listdir(kit.layout.root)) == [".yakiire", "acme"]
    assert sorted(os.listdir(kit.layout.market_dir(kit.name))) == [
        "current",
        "experiments",
        "releases",
    ]


@pytest.mark.parametrize("name", BAD_NAMES)
def test_a_marketplace_name_that_is_not_one_safe_component_makes_no_jail(
    tmp_path: Path, name: str
) -> None:
    layout = SyncLayout(tmp_path.resolve() / "home")
    with pytest.raises(InstallError) as caught:
        sync_jail(layout, name)
    assert caught.value.code == "E_MARKETPLACE_INVALID"
    assert not layout.root.exists()


def test_the_layout_names_every_path_below_one_home(tmp_path: Path) -> None:
    layout = SyncLayout(tmp_path / "home")
    market = tmp_path / "home" / "marketplaces" / "acme"
    assert layout.root == tmp_path / "home" / "marketplaces"
    assert layout.repo_git("acme") == market / "repo.git"
    assert layout.releases("acme") == market / "releases"
    assert layout.current("acme") == market / "current"
    assert layout.experiments("acme") == market / "experiments"
    assert layout.state_dir == tmp_path / "home" / "state"
    assert layout.experiments_state == tmp_path / "home" / "state" / "experiments.json"
    with pytest.raises(InstallError):
        layout.market_dir("../x")


def test_a_jail_of_another_layout_or_marketplace_is_a_caller_bug(kit: Kit, tmp_path: Path) -> None:
    other = SyncLayout(tmp_path.resolve() / "other-home")
    with pytest.raises(ValueError):
        install_archive(other, kit.jail, kit.name, make_sha(1), release_tar(), TarCaps())
    with pytest.raises(ValueError):
        install_archive(kit.layout, kit.jail, "beta", make_sha(1), release_tar(), TarCaps())
    with pytest.raises(ValueError):
        flip_current(kit.layout, kit.jail, "beta", sha12_of(1))
    with pytest.raises(ValueError):
        prune(other, kit.jail, kit.name)
