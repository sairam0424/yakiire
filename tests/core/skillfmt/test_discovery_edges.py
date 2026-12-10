"""The small decisions of the discovery walk, each pinned on its own (S01 5.2).

What a link may be named to be looked at at all, how a folder that passes the ceiling is treated and
how much of it is read, what the skill file name is compared with, the words of the usage errors,
what a refused read of the working folder or of a manifest becomes, and that the path given is a
skill whatever the cap says.
"""

import errno
import os
from pathlib import Path
from typing import Any

import pytest

import yakiire.core.skillfmt.discovery as discovery_module
from tests.core.skillfmt.link_graph_helpers import SKILL, make_repo, make_skills, pull_log
from tests.core.skillfmt.walk_helpers import link
from tests.support.adversarial import fake_os
from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills
from yakiire.core.skillfmt.errors import SkillIOError, UsageError

CEILING = 10
WIDE_ENTRIES = 30  # more entries than the ceiling
LONG_S = "\u017f"  # the long s: casefolds to `s`, but `lower` leaves it as it is


# --- which links are looked at ----------------------------------------------------------------


def test_a_link_that_is_neither_below_a_skills_folder_nor_named_skills_is_not_looked_at(
    tmp_path: Path,
) -> None:
    repo = make_repo(tmp_path)
    link(repo / "plain" / "gone", "../nowhere")
    link(repo / "plain" / "out", "../../outside")
    link(repo / "plain" / "again", "again")
    link(repo / "skills" / ".hidden", "../nowhere")
    make_skills(repo, "skills/real")
    found = discover_skills(repo)
    assert [ref.path.name for ref in found.skills] == ["real"]
    assert (found.partial, found.notes) == (False, ())


# --- the ceiling -----------------------------------------------------------------------------


def test_a_folder_that_passes_the_ceiling_is_not_taken_in_and_only_one_entry_over_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_tree(tmp_path / "wide", {"SKILL.md": SKILL})
    write_tree(root, {f"f{number:02d}": b"" for number in range(WIDE_ENTRIES)})
    monkeypatch.setattr(discovery_module, "WALK_ENTRY_CAP", CEILING)
    pulls = pull_log(monkeypatch, discovery_module)
    found = discover_skills(root)
    assert found.skills == ()
    assert found.partial is True
    assert pulls == [CEILING + 1]


# --- names -----------------------------------------------------------------------------------


def test_the_skill_file_name_is_compared_casefolded_and_not_only_lowercased(
    tmp_path: Path,
) -> None:
    try:
        folder = write_tree(tmp_path / "x", {f"{LONG_S}kill.md": SKILL})
    except OSError as error:
        pytest.skip(f"this file system cannot hold the name: {error}")
    assert [ref.path for ref in discover_skills(folder).skills] == [folder]


# --- the path given --------------------------------------------------------------------------


def test_the_usage_errors_say_exactly_which_path_and_why(tmp_path: Path) -> None:
    write_tree(tmp_path, {"file.txt": b"x"})
    with pytest.raises(UsageError) as missing:
        discover_skills(tmp_path / "missing")
    assert str(missing.value) == f"no such folder: {tmp_path / 'missing'}"
    with pytest.raises(UsageError) as not_folder:
        discover_skills(tmp_path / "file.txt")
    assert str(not_folder.value) == f"not a folder: {tmp_path / 'file.txt'}"


def test_the_path_given_is_a_skill_even_when_the_cap_is_zero(tmp_path: Path) -> None:
    folder = write_tree(tmp_path / "x", {"SKILL.md": SKILL})
    found = discover_skills(folder, entry_cap=0)
    assert [ref.path for ref in found.skills] == [folder]
    assert (found.partial, found.notes) == (False, ())


def test_a_working_folder_that_is_gone_is_a_read_error_naming_the_dot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = write_tree(tmp_path / "x", {"SKILL.md": SKILL})
    gone = tmp_path / "gone"
    gone.mkdir()
    monkeypatch.chdir(gone)
    gone.rmdir()
    with pytest.raises(SkillIOError) as caught:
        discover_skills(target)
    assert caught.value.path == "."


# --- a manifest that the system cannot look at -----------------------------------------------


def test_a_manifest_below_what_became_a_file_is_not_a_manifest_and_not_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_tree(tmp_path / "plug", {".claude-plugin/plugin.json": b"{}"})
    real_lstat = os.lstat

    def lstat(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        if os.fsdecode(path).endswith("plugin.json"):
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), os.fsdecode(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(discovery_module, "os", fake_os(lstat=lstat))
    assert discover_skills(root).plugins == ()
