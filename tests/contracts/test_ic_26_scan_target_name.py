"""IC-26, the name the scanner gives a skill whose skill file is spelled in another case.

Contract text (plan, section D of the L3 behaviours):

    "IC-26 Case folding of SKILL.md, .mcp.json, .git, __pycache__, .PY."

test_ic_26_case_folding.py pins which files count as the skill file. This file pins what the
scanner does with the one it finds: the report names its target after the `name` in the
frontmatter of the skill file (S12: `target_name` "is the skill or plugin name"; the example report
has `"name": "demo"`), and the skill file is `SKILL.md` in every case, so a `skill.md` names the
target exactly as a `SKILL.md` does. When the case of the file name was not folded at this one
place, the report would show the name of the folder instead of the name the author wrote, and no
rule would say so.

Two things are pinned, each in the report of `scan skill` and of `scan plugin`:

* the frontmatter name of the skill file of any case is the name of the target;
* a file that only has the name of the skill file, one folder down (`references/skill.md`), is not
  the skill file and names nothing: the target keeps the name of its folder.

Each spelling is built in a tree of its own, because on a case-insensitive disk two spellings of a
name cannot sit side by side.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import (
    CliRun,
    Sandbox,
    as_list,
    as_object,
    as_text,
    plugin_files,
    skill_text,
)

SKILL: Final = "demo"
WRITTEN_NAME: Final = "a-name"  # differs from the folder, so the report shows which one it used
NESTED_NAME: Final = "nested-name"
NO_NAME: Final = "---\ndescription: Use when asked to run the demo.\n---\n# Demo\n"
SKILL_SPELLINGS: Final = ("SKILL.md", "skill.md", "Skill.md", "SKILL.MD")
NESTED_SPELLINGS: Final = ("SKILL.md", "skill.md", "Skill.md")


def target_name(report: dict[str, object]) -> str:
    return as_text(as_object(report["target"])["name"])


def skill_target_names(run: CliRun) -> list[str]:
    """The names of the targets of the skills of a plugin report, in the order it lists them."""
    return [target_name(as_object(item)) for item in as_list(run.document["skills"])]


@pytest.mark.parametrize("spelling", SKILL_SPELLINGS)
def test_the_scan_of_a_skill_names_it_after_the_frontmatter_of_its_skill_file_in_any_case(
    spelling: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/{spelling}": skill_text(WRITTEN_NAME)})
    run = box.run("scan", "skill", SKILL, "--json")
    assert run.exit_code == 0
    assert target_name(run.document) == WRITTEN_NAME
    assert as_text(as_object(run.document["target"])["path"]) == SKILL


@pytest.mark.parametrize("spelling", SKILL_SPELLINGS)
def test_the_scan_of_a_plugin_names_each_skill_after_its_skill_file_in_any_case(
    spelling: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({**plugin_files(), f"plug/skills/x/{spelling}": skill_text(WRITTEN_NAME)})
    run = box.run("scan", "plugin", "plug", "--json")
    assert run.exit_code == 0
    assert skill_target_names(run) == [WRITTEN_NAME]


@pytest.mark.parametrize("spelling", NESTED_SPELLINGS)
def test_a_file_with_the_name_of_the_skill_file_one_folder_down_names_nothing(
    spelling: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write(
        {
            f"{SKILL}/SKILL.md": NO_NAME,
            f"{SKILL}/references/{spelling}": skill_text(NESTED_NAME),
        }
    )
    run = box.run("scan", "skill", SKILL, "--json")
    assert target_name(run.document) == SKILL


@pytest.mark.parametrize("spelling", NESTED_SPELLINGS)
def test_the_same_holds_for_each_skill_of_a_plugin(
    spelling: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write(
        {
            **plugin_files(),
            "plug/skills/x/SKILL.md": NO_NAME,
            f"plug/skills/x/references/{spelling}": skill_text(NESTED_NAME),
        }
    )
    run = box.run("scan", "plugin", "plug", "--json")
    assert skill_target_names(run) == ["x"]


def test_a_skill_file_without_a_name_leaves_the_name_of_its_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/skill.md": NO_NAME})
    run = box.run("scan", "skill", SKILL, "--json")
    assert target_name(run.document) == SKILL
