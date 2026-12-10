"""IC-26, what the lint check does with a skill file whose name is spelled in another case.

Contract text (plan, section D of the L3 behaviours):

    "IC-26 Case folding of SKILL.md, .mcp.json, .git, __pycache__, .PY."

Spec (S01, rule table): "SK-LAY-001 | error | SKILL.md exists with exactly that (upper-case) name;
`skill.md` alone fails with a rename hint". The data reasons of the rule are `lowercase_name`,
`missing`, `not_regular_file` and `escapes_root`.

test_ic_26_case_folding.py pins that the folder is a skill and that SK-LAY-001 is reported. This
file pins what the check says and does about the file it found under another spelling:

* the reason is `lowercase_name` and not `missing` (a folder with no skill file at all is the
  other reason), the finding names the spelling it found and the hint says to rename it to
  `SKILL.md`, and the check fails (exit 1);
* the file is read all the same: the frontmatter of `skill.md` gives the skill its name, and the
  rules that read the frontmatter run, so a name that differs from the folder is reported
  (SK-NAME-003);
* a file that only looks like the skill file (`SKILL.md.bak`, `SKILLS.md`, `my-skill.md`,
  `skill.mdx`) is no spelling of it, so only the case is folded: a folder that holds nothing else
  is no skill (a plugin lists the skills beside it, `lint check` of the folder itself ends with the
  usage error that there is no skill file), and the rename finding is not made for it.

Each spelling is built in a tree of its own, because on a case-insensitive disk two spellings of a
name cannot sit side by side.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import (
    CliRun,
    Sandbox,
    as_int,
    as_list,
    as_object,
    as_text,
    lint_findings,
    lint_skill_paths,
    plugin_files,
    skill_text,
)
from yakiire.core.exitcodes import ExitCode

SKILL: Final = "demo"
WRITTEN_NAME: Final = "a-name"  # differs from the folder, so the rules about the name have a say
RENAMED_SPELLINGS: Final = ("skill.md", "Skill.md", "SKILL.MD", "sKILL.mD")
LOOK_ALIKES: Final = (
    "SKILL.md.bak",
    "SKILLS.md",
    "my-skill.md",
    "skill.mdx",
    "SKILL.md~",
    "kill.md",
)
# look-alikes that sort before `skill.md`, so that one taken for the skill file would be taken first
BESIDE: Final = ("SKILL.md.bak", "OLD-SKILL.md", "#SKILL.md#", "Skill.mdx")
LAYOUT_RULE: Final = "SK-LAY-001"
NAME_RULE: Final = "SK-NAME-003"


def findings_of(run: CliRun, rule: str) -> list[dict[str, object]]:
    return [finding for finding in lint_findings(run) if finding["rule_id"] == rule]


def lint_demo(box: Sandbox, *select: str) -> CliRun:
    rules = [argument for rule in select for argument in ("--select", rule)]
    return box.run("lint", "check", SKILL, "--json", *rules)


@pytest.mark.parametrize("spelling", RENAMED_SPELLINGS)
def test_a_skill_file_in_another_case_is_reported_as_misnamed_with_a_rename_hint(
    spelling: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/{spelling}": skill_text(WRITTEN_NAME)})
    run = lint_demo(box, LAYOUT_RULE)
    assert run.exit_code == ExitCode.NEGATIVE
    (finding,) = findings_of(run, LAYOUT_RULE)
    assert finding["severity"] == "error"
    assert finding["blocking"] is True
    assert finding["file"] == f"{SKILL}/{spelling}"
    assert as_object(finding["data"]) == {"reason": "lowercase_name", "name": spelling}
    hint = as_text(finding["hint"])
    assert hint.startswith("rename ")
    assert spelling in hint
    assert hint.endswith("SKILL.md")


@pytest.mark.parametrize("spelling", RENAMED_SPELLINGS)
def test_the_file_is_read_all_the_same_and_gives_the_skill_its_name(
    spelling: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/{spelling}": skill_text(WRITTEN_NAME)})
    run = lint_demo(box)
    (entry,) = (as_object(item) for item in as_list(run.document["skills"]))
    assert entry["name"] == WRITTEN_NAME
    assert as_int(as_object(as_object(entry["stages"])["stage1"])["name_chars"]) == len(
        WRITTEN_NAME
    )
    (mismatch,) = findings_of(run, NAME_RULE)
    assert mismatch["file"] == f"{SKILL}/{spelling}"
    assert as_object(mismatch["data"]) == {"reason": "mismatch", "name": WRITTEN_NAME, "dir": SKILL}


@pytest.mark.parametrize("beside", BESIDE)
def test_a_look_alike_beside_the_misnamed_file_is_not_mistaken_for_it(
    beside: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write(
        {
            f"{SKILL}/skill.md": skill_text(WRITTEN_NAME),
            f"{SKILL}/{beside}": skill_text("other-name"),
        }
    )
    run = lint_demo(box, LAYOUT_RULE)
    (finding,) = findings_of(run, LAYOUT_RULE)
    assert finding["file"] == f"{SKILL}/skill.md"
    assert as_object(finding["data"]) == {"reason": "lowercase_name", "name": "skill.md"}
    (entry,) = (as_object(item) for item in as_list(run.document["skills"]))
    assert entry["name"] == WRITTEN_NAME


@pytest.mark.parametrize("name", LOOK_ALIKES)
def test_a_file_that_only_looks_like_the_skill_file_makes_no_skill_of_its_folder(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({**plugin_files("alpha"), f"plug/skills/x/{name}": skill_text(WRITTEN_NAME)})
    run = box.run("lint", "check", "plug", "--json", "--select", LAYOUT_RULE)
    assert lint_skill_paths(run) == ("plug/skills/alpha",)
    assert findings_of(run, LAYOUT_RULE) == []


@pytest.mark.parametrize("name", LOOK_ALIKES)
def test_the_lint_check_of_a_folder_with_only_such_a_file_finds_no_skill_file(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/{name}": skill_text(WRITTEN_NAME)})
    run = lint_demo(box, LAYOUT_RULE)
    assert run.exit_code == ExitCode.USAGE
    assert run.stdout == ""
    assert f"no SKILL.md found under {SKILL}" in run.stderr


def test_a_skill_file_in_capitals_is_neither_missing_nor_misnamed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write({f"{SKILL}/SKILL.md": skill_text(SKILL)})
    run = lint_demo(box, LAYOUT_RULE)
    assert run.exit_code == ExitCode.OK
    assert findings_of(run, LAYOUT_RULE) == []
