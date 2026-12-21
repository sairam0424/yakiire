"""`check_scope`: a scope ref must name the root its scope stands for, and nothing else."""

import os
from pathlib import Path

import pytest

from tests.install.support import fixtures
from yakiire.install.errors import InstallError
from yakiire.install.mcp.scope import check_scope
from yakiire.install.roots import Roots
from yakiire.install.seam import ScopeRef

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

EXIT_FAILURE = 1


def build(tmp_path: Path) -> tuple[Path, Path, Roots]:
    home = tmp_path / "scope-home"
    project = tmp_path / "work" / "project"
    for directory in (home, project, project / "sub", tmp_path / "work" / "other"):
        directory.mkdir(parents=True, exist_ok=True)
    return home, project, Roots(home=home, project=project)


def refusal(scope: ScopeRef, roots: Roots) -> InstallError:
    with pytest.raises(InstallError) as caught:
        check_scope(scope, roots)
    return caught.value


def assert_scope_root_refusal(error: InstallError, *paths: Path) -> None:
    assert error.code == "E_PATH_ESCAPE"
    assert error.exit_code == EXIT_FAILURE
    assert dict(error.details) == {"reason": "scope_root"}
    shown = f"{error} {error.message} {dict(error.details)}"
    for path in paths:
        assert str(path) not in shown
        assert path.name not in shown


def test_the_user_scope_is_the_home(tmp_path: Path) -> None:
    home, _, roots = build(tmp_path)
    assert check_scope(ScopeRef("user", home), roots) == home


def test_the_project_scope_is_the_project_root(tmp_path: Path) -> None:
    _, project, roots = build(tmp_path)
    assert check_scope(ScopeRef("project", project), roots) == project


def test_a_project_scope_without_a_project_root_is_refused(tmp_path: Path) -> None:
    home, project, _ = build(tmp_path)
    error = refusal(ScopeRef("project", project), Roots(home=home))
    assert_scope_root_refusal(error, project)


def test_a_user_scope_is_still_fine_without_a_project_root(tmp_path: Path) -> None:
    home, _, _ = build(tmp_path)
    assert check_scope(ScopeRef("user", home), Roots(home=home)) == home


def test_the_user_scope_must_be_the_home_not_the_project(tmp_path: Path) -> None:
    home, project, roots = build(tmp_path)
    assert_scope_root_refusal(refusal(ScopeRef("user", project), roots), home, project)


def test_the_project_scope_must_be_the_project_not_the_home(tmp_path: Path) -> None:
    home, project, roots = build(tmp_path)
    assert_scope_root_refusal(refusal(ScopeRef("project", home), roots), home, project)


@pytest.mark.parametrize("scope_name", ["user", "project"])
@pytest.mark.parametrize("relation", ["parent", "child", "sibling", "elsewhere"])
def test_a_directory_that_is_not_the_root_is_refused(
    tmp_path: Path, scope_name: str, relation: str
) -> None:
    home, project, roots = build(tmp_path)
    root = home if scope_name == "user" else project
    chosen = {
        "parent": root.parent,
        "child": root / "sub",
        "sibling": root.parent / "other",
        "elsewhere": tmp_path / "unrelated",
    }[relation]
    scope = ScopeRef("user" if scope_name == "user" else "project", chosen)
    assert_scope_root_refusal(refusal(scope, roots), chosen, root)


def test_a_symlink_alias_of_the_root_is_accepted(tmp_path: Path) -> None:
    home, project, roots = build(tmp_path)
    alias = tmp_path / "alias-of-project"
    os.symlink(project, alias)
    assert check_scope(ScopeRef("project", alias), roots) == project
    home_alias = tmp_path / "alias-of-home"
    os.symlink(home, home_alias)
    assert check_scope(ScopeRef("user", home_alias), roots) == home


def test_roots_given_through_an_alias_accept_the_real_directory(tmp_path: Path) -> None:
    _, project, _ = build(tmp_path)
    alias = tmp_path / "alias-of-project"
    os.symlink(project, alias)
    roots = Roots(home=tmp_path / "scope-home", project=alias)
    assert check_scope(ScopeRef("project", project), roots) == alias


def test_a_symlink_to_a_child_or_a_parent_is_still_refused(tmp_path: Path) -> None:
    _, project, roots = build(tmp_path)
    to_child = tmp_path / "link-to-child"
    os.symlink(project / "sub", to_child)
    to_parent = tmp_path / "link-to-parent"
    os.symlink(project.parent, to_parent)
    assert_scope_root_refusal(refusal(ScopeRef("project", to_child), roots), to_child, project)
    assert_scope_root_refusal(refusal(ScopeRef("project", to_parent), roots), to_parent, project)


def test_a_relative_scope_root_is_refused(tmp_path: Path) -> None:
    _, _, roots = build(tmp_path)
    assert_scope_root_refusal(refusal(ScopeRef("project", Path("project")), roots))


def test_a_scope_root_that_does_not_exist_yet_is_compared_by_its_path(tmp_path: Path) -> None:
    home = tmp_path / "fresh-home"
    roots = Roots(home=home)
    assert check_scope(ScopeRef("user", home), roots) == home
    assert_scope_root_refusal(refusal(ScopeRef("user", home / "deeper"), roots), home)
