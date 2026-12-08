"""IC-26, the order the scanner reads the files in: the skill file first, in any case.

Contract text (plan, section D of the L3 behaviours):

    "IC-26 Case folding of SKILL.md, .mcp.json, .git, __pycache__, .PY."

S12 5.2, step 3 (plan, section C): "SKILL.md first, then other text files in sorted order". The
order matters at one place only: the scan stops reading files once its findings reach the cap of
10,000 (IC-27, decision D10), so a file that comes after a flood of findings is never read. The
skill file is read first so that what it holds, which is what an agent loads and runs, cannot be
pushed out by a flood in a file that sorts before it.

The skill file is `SKILL.md` in every case (test_ic_26_case_folding.py pins that both commands
find it, test_ic_26_scan_target_name.py that the scanner takes the name of the target from it).
This file pins the third place that matches the name: the order of the reading. A scan order that
compared the name of the file exactly would still find `skill.md` and name the target after it,
but would read it in the place of its name, after a file called `a-flood.md`, and lose its
finding behind the cap.

Each case is one skill folder with the skill file in one spelling that carries a critical finding
(a download piped to a shell, joined from parts at run time: no file of the repository holds the
line whole) and a flood file of more lines than the cap, each with a minor finding. The files are
read in the order of their names as bytes (capital letters before lower-case ones), so a flood
file has to be named so that it sorts before the skill file, or the order of the reading would
not matter: `A-flood.md` sorts before every spelling, and `a-flood.md` before `skill.md` (the
spelling that the order of names alone would leave behind the flood for all but the capital
letters). The critical finding must be in the report, the verdict must be DO_NOT_INSTALL and the
exit code 1 (IC-27: a cut never turns a verdict into a pass), and the report must still say that
it cut.

The same cases pin the other side of the rule: only the file of the root is moved to the front,
and only when its whole name is the skill file's in some case. A rule that matched wider would put
a flood in front of the skill file as well, and the flood would be read first and push the finding
out. Three names look like the skill file without being it, and each sorts before the spelling it
is set against, so that moving it to the front would be seen: `A/skill.md` (a file of that name in
a folder, which the end of a path would match), `SKILL-flood.md` (a name that starts with the
name of the skill file, `-` sorting before `.`) and `SKILL.md.bak` against `skill.md` (a name that
starts with the whole name, capital letters sorting before lower-case ones).

Each spelling is built in a tree of its own, because on a case-insensitive disk two spellings of a
name cannot sit side by side.
"""

import os
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import (
    DOWNLOAD_PIPED_TO_SHELL,
    CliRun,
    Sandbox,
    as_object,
    as_text,
    scan_issues,
    scan_rule_ids,
    skill_text,
)
from yakiire.security.models import MAX_FINDINGS

SKILL: Final = "demo"
FLOOD_LINES: Final = MAX_FINDINGS + 50
FLOOD_LINE: Final = "token is $API_TOKEN here\n"
PARTIAL_EXIT: Final = 3
# (spelling of the skill file, name of the flood file): the flood sorts first in every case
CASES: Final = (
    ("SKILL.md", "A-flood.md"),
    ("skill.md", "A-flood.md"),
    ("Skill.md", "A-flood.md"),
    ("SKILL.MD", "A-flood.md"),
    ("skill.md", "a-flood.md"),
    ("SKILL.md", "A/skill.md"),
    ("SKILL.md", "SKILL-flood.md"),
    ("skill.md", "SKILL.md.bak"),
)
CASE_IDS: Final = tuple(f"{spelling} behind {flood}" for spelling, flood in CASES)


def scan_behind_flood(box: Sandbox, spelling: str, flood: str) -> CliRun:
    """`scan skill --json` of the skill with `spelling` as its skill file (a serious finding) and
    `flood` as the flood file."""
    box.write(
        {
            f"{SKILL}/{spelling}": skill_text(SKILL, DOWNLOAD_PIPED_TO_SHELL),
            f"{SKILL}/{flood}": FLOOD_LINE * FLOOD_LINES,
        }
    )
    return box.run("scan", "skill", SKILL, "--json")


@pytest.mark.parametrize(("spelling", "flood"), CASES, ids=CASE_IDS)
def test_the_flood_file_sorts_before_the_skill_file_in_the_order_of_names(
    spelling: str, flood: str
) -> None:
    """The premise of the cases: the order of names alone would read the flood first, so that only
    the rule of reading the skill file first can put it in front."""
    assert os.fsencode(flood) < os.fsencode(spelling)


@pytest.mark.parametrize(("spelling", "flood"), CASES, ids=CASE_IDS)
def test_the_skill_file_is_read_before_a_flood_whatever_the_case_of_its_name(
    spelling: str, flood: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = scan_behind_flood(Sandbox.create(tmp_path, monkeypatch), spelling, flood)
    assert "SCAN-EXEC-001" in scan_rule_ids(run)
    assert as_object(run.document["risk_assessment"])["recommendation"] == "DO_NOT_INSTALL"
    assert run.exit_code == 1


@pytest.mark.parametrize(("spelling", "flood"), CASES, ids=CASE_IDS)
def test_the_flood_is_cut_and_the_report_says_so_whatever_the_case_of_the_skill_file(
    spelling: str, flood: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cut is the cap's: the listing holds the cap, the serious finding is among them and the
    rest are the minor ones of the flood."""
    run = scan_behind_flood(Sandbox.create(tmp_path, monkeypatch), spelling, flood)
    issues = scan_issues(run)
    assert len(issues) == MAX_FINDINGS
    assert {as_text(issue["rule_id"]) for issue in issues} == {"SCAN-EXEC-001", "SCAN-ENV-002"}
    completeness = as_object(run.document["analysis_completeness"])
    assert completeness["is_complete"] is False
    assert completeness["reasons"] == ["findings_cap"]


def test_without_a_serious_finding_in_the_skill_file_the_same_flood_ends_with_the_cut_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control of the two above: the flood and its cut are what the skill file has to beat. The
    same tree with a skill file that holds nothing serious is safe and incomplete (exit 3)."""
    box = Sandbox.create(tmp_path, monkeypatch)
    box.write(
        {
            f"{SKILL}/skill.md": skill_text(SKILL),
            f"{SKILL}/A-flood.md": FLOOD_LINE * FLOOD_LINES,
        }
    )
    run = box.run("scan", "skill", SKILL, "--json")
    assert scan_rule_ids(run) == {"SCAN-ENV-002"}
    assert as_object(run.document["risk_assessment"])["recommendation"] != "DO_NOT_INSTALL"
    assert run.exit_code == PARTIAL_EXIT
