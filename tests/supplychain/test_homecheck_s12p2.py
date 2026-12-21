"""S12G-2: the check of the yakiire home folder, and the one place that says where its files are.

A scan that reads or records under a home must know that the folder is a real directory of this
user that nobody else can enter. The seven reasons are checked in a fixed order, only the FINAL path
component is looked at with `lstat` (a link in a parent is the user's own choice), a read never
repairs anything, and `ensure_safe_home` only creates a folder that is missing. The code under test
is imported inside the test bodies, so that each test fails on its own while the module is absent.
"""

import dataclasses
import os
import stat
from pathlib import Path

import pytest

from tests.supplychain.lock_support import umask

REASONS = (
    "home_relative",
    "home_missing",
    "home_unreadable",
    "home_is_symlink",
    "home_not_directory",
    "home_not_owned",
    "home_mode_open",
)


def _home(tmp_path: Path, mode: int = 0o700, name: str = "home") -> Path:
    folder = tmp_path / name
    folder.mkdir()
    folder.chmod(mode)
    return folder


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def _reason(home: Path | str, *, euid: int | None = None) -> str | None:
    from yakiire.supplychain.homecheck import home_problem

    problem = home_problem(home, euid=euid)
    return None if problem is None else problem.reason


def _names(folder: Path) -> list[str]:
    return sorted(each.name for each in folder.iterdir())


def test_the_seven_reasons_are_exactly_these_in_this_order() -> None:
    from yakiire.supplychain.homecheck import HOME_REASONS

    assert HOME_REASONS == REASONS


def test_owned_private_folder_passes_and_the_same_path_comes_back(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import ensure_safe_home, home_problem, require_safe_home

    home = _home(tmp_path)
    assert home_problem(home) is None
    assert require_safe_home(home) == home
    assert ensure_safe_home(home) == home
    assert _mode(home) == 0o700


@pytest.mark.parametrize("mode", [0o700, 0o500, 0o600, 0o300])
def test_a_folder_with_no_group_or_other_bit_passes(tmp_path: Path, mode: int) -> None:
    home = _home(tmp_path, mode)
    try:
        assert _reason(home) is None
    finally:
        home.chmod(0o700)


@pytest.mark.parametrize("mode", [0o710, 0o701, 0o750, 0o770, 0o777, 0o755, 0o705, 0o740, 0o704])
def test_any_group_or_other_bit_is_home_mode_open(tmp_path: Path, mode: int) -> None:
    home = _home(tmp_path, mode)
    assert _reason(home) == "home_mode_open"


def test_symlink_to_a_good_folder_is_refused_and_the_target_is_untouched(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe, require_safe_home

    target = _home(tmp_path, name="real")
    (target / "keep").write_text("x")
    link = tmp_path / "link"
    link.symlink_to(target)
    assert _reason(link) == "home_is_symlink"
    with pytest.raises(HomeUnsafe) as caught:
        require_safe_home(link)
    assert caught.value.reason == "home_is_symlink"
    assert _mode(target) == 0o700
    assert _names(target) == ["keep"]


def test_dangling_symlink_is_a_symlink_and_ensure_does_not_create_its_target(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe, ensure_safe_home

    link = tmp_path / "link"
    link.symlink_to(tmp_path / "nowhere")
    assert _reason(link) == "home_is_symlink"
    with pytest.raises(HomeUnsafe) as caught:
        ensure_safe_home(link)
    assert caught.value.reason == "home_is_symlink"
    assert _names(tmp_path) == ["link"]
    assert not (tmp_path / "nowhere").exists()


def test_a_regular_file_is_not_a_directory(tmp_path: Path) -> None:
    file = tmp_path / "home"
    file.write_text("x")
    assert _reason(file) == "home_not_directory"


def test_missing_path_is_home_missing_and_a_read_creates_nothing(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe, require_safe_home

    home = tmp_path / "home"
    assert _reason(home) == "home_missing"
    assert _reason(tmp_path / "a" / "b") == "home_missing"
    with pytest.raises(HomeUnsafe) as caught:
        require_safe_home(home)
    assert caught.value.reason == "home_missing"
    assert _names(tmp_path) == []


def test_a_parent_that_is_a_file_is_home_missing(tmp_path: Path) -> None:
    (tmp_path / "parent").write_text("x")
    assert _reason(tmp_path / "parent" / "home") == "home_missing"


@pytest.mark.parametrize("shown", ["home", "rel/home", "~/home", "./home", ""])
def test_a_relative_path_is_home_relative_even_when_it_does_not_exist(shown: str) -> None:
    assert _reason(shown) == "home_relative"
    assert _reason(Path(shown)) == "home_relative"


def test_another_owner_is_home_not_owned_and_nothing_is_chowned(tmp_path: Path) -> None:
    home = _home(tmp_path)
    owner = os.lstat(home).st_uid
    assert _reason(home, euid=os.geteuid() + 1) == "home_not_owned"
    assert _reason(home, euid=owner) is None
    assert os.lstat(home).st_uid == owner


def test_a_link_in_a_parent_is_the_users_choice_and_passes(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    _home(real)
    link = tmp_path / "link"
    link.symlink_to(real)
    assert _reason(link / "home") is None


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory modes, nothing is unreadable")
def test_an_unreadable_parent_is_home_unreadable_not_missing(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    parent.mkdir()
    _home(parent)
    parent.chmod(0o000)
    try:
        assert _reason(parent / "home") == "home_unreadable"
    finally:
        parent.chmod(0o700)
    assert _reason(parent / "home") is None


def test_a_link_loop_a_long_name_and_a_nul_are_home_unreadable_not_missing(tmp_path: Path) -> None:
    loop = tmp_path / "loop"
    loop.symlink_to(loop)
    assert _reason(loop / "home") == "home_unreadable"
    assert _reason(tmp_path / ("n" * 5000)) == "home_unreadable"
    assert _reason(f"{tmp_path}/a\0b") == "home_unreadable"


def test_the_checks_run_in_the_documented_order(tmp_path: Path) -> None:
    other = os.geteuid() + 1
    assert _reason("not/absolute", euid=other) == "home_relative"
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "gone")
    assert _reason(link, euid=other) == "home_is_symlink"
    file = tmp_path / "file"
    file.write_text("x")
    file.chmod(0o777)
    assert _reason(file, euid=other) == "home_not_directory"
    wide = _home(tmp_path, 0o777, name="wide")
    assert _reason(wide, euid=other) == "home_not_owned"
    assert _reason(wide) == "home_mode_open"


def test_a_read_never_repairs_a_folder(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe, require_safe_home

    home = _home(tmp_path, 0o755)
    with pytest.raises(HomeUnsafe):
        require_safe_home(home)
    assert _reason(home) == "home_mode_open"
    assert _mode(home) == 0o755


@pytest.mark.parametrize("mask", [0o000, 0o077, 0o022, 0o277])
def test_ensure_creates_a_missing_home_with_mode_exactly_0700(tmp_path: Path, mask: int) -> None:
    from yakiire.supplychain.homecheck import ensure_safe_home

    home = tmp_path / "home"
    before = os.umask(0o022)
    os.umask(before)
    with umask(mask):
        assert ensure_safe_home(home) == home
    assert _mode(home) == 0o700
    assert _reason(home) is None
    assert os.umask(before) == before


def test_ensure_refuses_an_open_existing_home_and_leaves_its_mode(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe, ensure_safe_home

    home = _home(tmp_path, 0o755)
    with pytest.raises(HomeUnsafe) as caught:
        ensure_safe_home(home)
    assert caught.value.reason == "home_mode_open"
    assert _mode(home) == 0o755


def test_ensure_does_not_build_a_missing_parent_and_names_it_missing(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe, ensure_safe_home

    with pytest.raises(HomeUnsafe) as caught:
        ensure_safe_home(tmp_path / "a" / "home")
    assert caught.value.reason == "home_missing"
    assert _names(tmp_path) == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write into a folder of mode 0500")
def test_ensure_that_cannot_create_says_home_unreadable_and_leaves_the_parent(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe, ensure_safe_home

    parent = _home(tmp_path, name="parent")
    parent.chmod(0o500)
    try:
        with pytest.raises(HomeUnsafe) as caught:
            ensure_safe_home(parent / "home")
    finally:
        parent.chmod(0o700)
    assert caught.value.reason == "home_unreadable"
    assert _names(parent) == []


def test_ensure_refuses_a_home_of_another_owner(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe, ensure_safe_home

    home = _home(tmp_path)
    with pytest.raises(HomeUnsafe) as caught:
        ensure_safe_home(home, euid=os.geteuid() + 1)
    assert caught.value.reason == "home_not_owned"


def test_the_error_is_a_supplychain_error_with_exit_2_and_a_reason_prefix(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import SupplychainError
    from yakiire.supplychain.homecheck import HomeUnsafe, require_safe_home

    with pytest.raises(HomeUnsafe) as caught:
        require_safe_home(tmp_path / "home")
    error = caught.value
    assert isinstance(error, SupplychainError)
    assert error.exit_code == 2
    assert str(error) == f"home_missing: {tmp_path / 'home'}"


def test_a_hostile_name_is_shown_once_as_visible_escapes(tmp_path: Path) -> None:
    from yakiire.core.terminal import printable
    from yakiire.supplychain.homecheck import HomeUnsafe, require_safe_home

    hostile = tmp_path / "evil\x1b[31m\nred\\name"
    hostile.mkdir()
    hostile.chmod(0o755)
    cases = [(hostile, "home_mode_open"), (tmp_path / "gone\x07\x1b]0;x", "home_missing")]
    for home, reason in cases:
        with pytest.raises(HomeUnsafe) as caught:
            require_safe_home(home)
        message = str(caught.value)
        assert message == f"{reason}: {printable(str(home))}"
        assert not any(char in message for char in "\x1b\x07\n")
    with pytest.raises(HomeUnsafe) as relative:
        require_safe_home("rel\nhome")
    assert str(relative.value) == "home_relative: rel\\nhome"


def test_home_problem_is_a_frozen_value() -> None:
    from yakiire.supplychain.homecheck import HomeProblem

    problem = HomeProblem("home_missing")
    assert problem == HomeProblem("home_missing")
    assert problem.reason == "home_missing"
    with pytest.raises(dataclasses.FrozenInstanceError):
        problem.__setattr__("reason", "home_relative")


def test_the_layout_is_defined_once_and_pinned_to_the_store_and_the_test_ledger(
    tmp_path: Path,
) -> None:
    from tests.supplychain.ledger_support import make_store
    from yakiire.core.config import db_path
    from yakiire.supplychain import store
    from yakiire.supplychain.homecheck import (
        LEDGER_MIRROR_PARTS,
        ledger_mirror_path,
        store_file_path,
    )

    assert LEDGER_MIRROR_PARTS == ("security", "ledger.jsonl")
    state = tmp_path / "state"
    assert store_file_path(state).name == store.STORE_FILE
    assert store_file_path(state) == db_path(state) == state / store.STORE_FILE
    assert ledger_mirror_path(state) == state.joinpath(*LEDGER_MIRROR_PARTS)
    built = make_store(tmp_path)
    try:
        assert store_file_path(built.db_path.parent) == built.db_path
        assert ledger_mirror_path(built.db_path.parent) == built.mirror
    finally:
        built.conn.close()
