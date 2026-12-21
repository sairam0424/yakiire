"""LENS-3 residual cases that no older test names (hardening wave H2-S03, W7).

The jail follows a link at a skills root only when it names another skills root of the same
scope, compared by equality. The older tests pin a link that leaves the scope root
(test_fsjail.py) and a link to the canonical root; this module adds links that stay INSIDE the
scope root but name a folder that is not a skills root (a user scope with `.claude/skills`
pointing at `.ssh`), a project nested in the home whose root link climbs into the home's own
skills root, and the control that the refusal is the allow-list's own (the same link is followed
once its target is allow-listed).

LENS-1 (adoption of an unrecorded folder that hashes like the clean tree) is pinned by
test_adopt.py for links, dangling links, a FIFO, a link in place of the folder and off-mode
files. The hard-link member is NOT here: adoption does not refuse it today, so the case is a
finding of this wave and not a test.
"""

import os
from pathlib import Path

import pytest

from tests.install.skillstore.helpers import snapshot
from tests.install.skillstore.write_helpers import (
    CANONICAL,
    LINK_ROOT,
    SKILLS_ROOTS,
    Recorder,
    make_scope,
    new_jail,
    staged,
    tmp_entries,
)
from tests.install.support import fixtures
from yakiire.install.errors import InstallError
from yakiire.install.fsjail import FsJail
from yakiire.install.skillstore.swap import install_staged

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

AUTHORIZED_KEYS = b"ssh-ed25519 AAAA-not-a-real-key owner@example.invalid\n"


def user_scope(base: Path) -> Path:
    """A user scope (the home): an `.ssh` folder that holds a key and a `.claude` folder."""
    home = make_scope(base, "home")
    ssh = home / ".ssh"
    ssh.mkdir()
    ssh.chmod(0o700)
    (ssh / "authorized_keys").write_bytes(AUTHORIZED_KEYS)
    (home / ".claude").mkdir()
    (home / ".claude").chmod(0o755)
    return home


def escape_reason(info: pytest.ExceptionInfo[InstallError]) -> str:
    assert info.value.code == "E_PATH_ESCAPE"
    return str(info.value.details.get("reason"))


@pytest.mark.parametrize("spelling", ["relative", "absolute", "home_itself"])
@pytest.mark.parametrize("verb", ["write_file", "mkdirs", "install_staged"])
def test_a_user_scope_skills_link_to_a_home_folder_that_is_not_a_skills_root_is_refused(
    tmp_path: Path, verb: str, spelling: str
) -> None:
    home = user_scope(tmp_path)
    target = {"relative": "../.ssh", "absolute": str(home / ".ssh"), "home_itself": ".."}[spelling]
    os.symlink(target, home / ".claude" / "skills")
    sink = Recorder()
    jail = new_jail(home, sink)
    skill = staged(jail, tmp_path / "w1") if verb == "install_staged" else None
    ssh_before = snapshot(home / ".ssh")
    link_before = os.readlink(home / ".claude" / "skills")
    with pytest.raises(InstallError) as info:
        if skill is not None:
            install_staged(jail, skill, skills_root=LINK_ROOT)
        elif verb == "write_file":
            jail.write_file(f"{LINK_ROOT}/note", b"planted")
        else:
            jail.mkdirs(f"{LINK_ROOT}/slugify")
    assert escape_reason(info) == "skills_root_link"
    assert LINK_ROOT in str(info.value)
    assert snapshot(home / ".ssh") == ssh_before
    assert os.readlink(home / ".claude" / "skills") == link_before
    assert [path.name for path in (home / ".ssh").iterdir()] == ["authorized_keys"]
    assert tmp_entries(home) == []
    assert not any(path.name in {"note", "slugify"} for path in home.rglob("*"))
    assert [path for path in sink.writes if path.parent.name == "skills"] == []


def test_the_refusal_is_the_allow_lists_own_the_same_link_is_followed_once_allow_listed(
    tmp_path: Path,
) -> None:
    """Widening the allowed set to include the link target makes the refused case succeed."""
    home = user_scope(tmp_path)
    os.symlink("../.ssh", home / ".claude" / "skills")
    with pytest.raises(InstallError) as info:
        new_jail(home).write_file(f"{LINK_ROOT}/note", b"planted")
    assert escape_reason(info) == "skills_root_link"
    assert not (home / ".ssh" / "note").exists()
    widened = FsJail(home, (*SKILLS_ROOTS, ".ssh"))
    widened.write_file(f"{LINK_ROOT}/note", b"planted")
    assert (home / ".ssh" / "note").read_bytes() == b"planted"


@pytest.mark.parametrize("spelling", ["relative", "absolute"])
def test_a_project_root_link_into_the_homes_own_skills_root_is_refused_naming_the_link(
    tmp_path: Path, spelling: str
) -> None:
    home = make_scope(tmp_path, "home")
    home_skills = home / ".agents" / "skills"
    home_skills.mkdir(parents=True)
    home_skills.chmod(0o755)
    (home / ".agents").chmod(0o755)
    project = home / "project"
    project.mkdir()
    project.chmod(0o755)
    (project / ".agents").mkdir()
    (project / ".agents").chmod(0o755)
    target = {"relative": "../../.agents/skills", "absolute": str(home_skills)}[spelling]
    os.symlink(target, project / ".agents" / "skills")
    sink = Recorder()
    home_before = snapshot(home_skills)
    with pytest.raises(InstallError) as info:
        new_jail(project, sink).write_file(f"{CANONICAL}/note", b"planted")
    assert escape_reason(info) == "skills_root_link"
    assert CANONICAL in str(info.value)
    assert snapshot(home_skills) == home_before
    assert list(home_skills.iterdir()) == []
    assert not (project / ".yakiire").exists()
    assert sink.writes == []
