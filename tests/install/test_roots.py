"""Roots: absolute paths only, stable scope keys and containment through symlinked parents."""

import dataclasses
import hashlib
import os
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.install.skillstore.ambient_guard import ambient_allowed
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.core.errors import ConfigError
from yakiire.install.roots import Roots, default_roots, is_within, real, scope_key

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


def test_a_relative_home_is_refused() -> None:
    with pytest.raises(ConfigError, match="absolute"):
        Roots(home=Path("relative/home"))


def test_a_relative_project_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="absolute"):
        Roots(home=tmp_path, project=Path("repo"))


def test_roots_are_frozen(tmp_path: Path) -> None:
    roots = Roots(home=tmp_path)
    attribute = "home"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(roots, attribute, tmp_path / "other")


def test_the_user_scope_root_is_the_home_and_the_project_scope_root_is_the_project(
    tmp_path: Path,
) -> None:
    roots = Roots(home=tmp_path / "h", project=tmp_path / "p")
    assert roots.scope_root("user") == tmp_path / "h"
    assert roots.scope_root("project") == tmp_path / "p"


def test_project_scope_without_a_project_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="project"):
        Roots(home=tmp_path).scope_root("project")


def test_default_roots_is_the_home_the_process_sees(world: TempWorld) -> None:
    with ambient_allowed():  # default_roots reads the process: the world guard needs the opt-in
        assert default_roots().home == world.home
        assert default_roots().project is None
        assert default_roots(world.root / "repo").project == world.root / "repo"


def test_scope_key_is_twelve_hex_characters_of_the_sha256_of_the_realpath(tmp_path: Path) -> None:
    key = scope_key(tmp_path)
    assert key == hashlib.sha256(os.fsencode(os.path.realpath(tmp_path))).hexdigest()[:12]
    assert len(key) == 12
    assert set(key) <= set("0123456789abcdef")


def test_different_roots_have_different_keys(tmp_path: Path) -> None:
    assert scope_key(tmp_path / "a") != scope_key(tmp_path / "b")


def _var_shape(tmp_path: Path) -> tuple[Path, Path]:
    """`<tmp>/var` is a symlink to `<tmp>/private/var`, the macOS /var -> /private/var shape."""
    resolved = tmp_path.resolve()
    target = resolved / "private" / "var"
    (target / "home").mkdir(parents=True)
    link = resolved / "var"
    link.symlink_to(target)
    return link, target


def test_scope_key_is_the_same_through_a_symlinked_parent(tmp_path: Path) -> None:
    link, target = _var_shape(tmp_path)
    assert scope_key(link / "home") == scope_key(target / "home")
    assert real(link / "home") == target / "home"


def test_containment_agrees_with_realpath_through_a_symlinked_parent(tmp_path: Path) -> None:
    link, target = _var_shape(tmp_path)
    assert is_within(link / "home", target / "home" / "a" / "b")
    assert is_within(target / "home", link / "home" / "a")
    assert not is_within(link / "home", target / "elsewhere")


def test_a_sibling_with_the_same_prefix_is_not_inside(tmp_path: Path) -> None:
    (tmp_path / "root").mkdir()
    (tmp_path / "root-evil").mkdir()
    assert not is_within(tmp_path / "root", tmp_path / "root-evil")


def test_a_symlink_that_leaves_the_root_is_not_inside(tmp_path: Path) -> None:
    (tmp_path / "root").mkdir()
    (tmp_path / "outside").mkdir()
    (tmp_path / "root" / "skills").symlink_to(tmp_path / "outside")
    assert not is_within(tmp_path / "root", tmp_path / "root" / "skills" / "x")


def test_dot_dot_segments_are_collapsed_before_the_check(tmp_path: Path) -> None:
    (tmp_path / "root").mkdir()
    assert not is_within(tmp_path / "root", tmp_path / "root" / ".." / "x")
    assert is_within(tmp_path / "root", tmp_path / "root" / "a" / ".." / "b")


def test_a_path_that_does_not_exist_yet_is_judged_by_its_resolvable_part(tmp_path: Path) -> None:
    (tmp_path / "root").mkdir()
    assert is_within(tmp_path / "root", tmp_path / "root" / "new" / "deep")


def test_default_roots_models_state_cwd_tmp_and_the_agent_dirs(world: TempWorld) -> None:
    with ambient_allowed():
        roots = default_roots()
    assert roots.state_home == world.yakiire_home
    assert roots.cwd == world.cwd
    assert roots.tmp == world.tmp
    assert roots.agent_dir("CLAUDE_CONFIG_DIR") == world.home / ".claude"
    assert roots.agent_dir("CODEX_HOME") == world.home / ".codex"
    assert roots.agent_dir("XDG_CONFIG_HOME") == world.home / ".config"
    assert roots.agent_dir("NOT_A_VARIABLE") is None


def test_roots_built_by_hand_have_no_ambient_fields(tmp_path: Path) -> None:
    roots = Roots(home=tmp_path)
    assert (roots.state_home, roots.cwd, roots.tmp, roots.agent_dirs) == (None, None, None, ())
    assert roots.agent_dir("CLAUDE_CONFIG_DIR") is None


@pytest.mark.parametrize("field", ["state_home", "cwd", "tmp"])
def test_a_relative_ambient_root_is_refused(tmp_path: Path, field: str) -> None:
    relative = Path("relative")
    builders: dict[str, Callable[[], Roots]] = {
        "state_home": lambda: Roots(home=tmp_path, state_home=relative),
        "cwd": lambda: Roots(home=tmp_path, cwd=relative),
        "tmp": lambda: Roots(home=tmp_path, tmp=relative),
    }
    with pytest.raises(ConfigError, match=field):
        builders[field]()


def test_a_relative_agent_dir_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="CODEX_HOME"):
        Roots(home=tmp_path, agent_dirs=(("CODEX_HOME", Path("relative")),))


def test_roots_with_agent_dirs_stay_hashable_and_equal(tmp_path: Path) -> None:
    first = Roots(home=tmp_path, agent_dirs=(("CODEX_HOME", tmp_path / ".codex"),))
    second = Roots(home=tmp_path, agent_dirs=(("CODEX_HOME", tmp_path / ".codex"),))
    assert first == second
    assert hash(first) == hash(second)
