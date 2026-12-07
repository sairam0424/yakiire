"""IC-24 skill enumeration.

Contract text (plan, section D of the L3 behaviours):

    "IC-24 Skill enumeration agreement between `lint check` and `scan plugin` on: one skill, three
    skills, empty skills/x, skills/.hidden, a symlinked skills/x, 501 directories."

Reading. Given one plugin root, `yakiire lint check PLUGIN --json` and `yakiire scan plugin PLUGIN
--json` must name the same skill folders (the folders the lint report calls scope `skill` and the
folders the scan report scanned one by one). Each case below says which folders that is, from the
rules of the plan alone: a skill is a folder `skills/<name>` that holds `SKILL.md`; a folder
without one, a name that starts with a dot and a link that leads out of the plugin are not skills;
at most 500 skills are read, in the order of their names, and one more makes both reports partial.

A symlinked `skills/x` is built the one way the plan settles for both lanes: the link leads out of
the plugin, so the lint check does not enter it (SK-LAY-003, coverage partial) and the scan does
not follow it (SCAN-AST-003).

Reworded by decision of the lead (the plan text is wider than either lane, a plan defect): the
contract holds for ordinary folders and for a `skills/x` that is a link leading OUT of the plugin,
which is what this file asserts. Three other shapes differ BY DESIGN and are pinned, not asserted
equal, in test_ic_24_documented_differences.py: a link `skills/x` that leads to a folder inside the
plugin (the lint check follows it, decision D22; `scan plugin` never follows a link, S12 step 2,
and reports it as SCAN-AST-003), a `skills` folder that is itself a link (the same split), and a
plugin whose folder is spelled `Skills` (`scan plugin` folds the case of the name, the lint check
compares it exactly).
"""

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import (
    CliRun,
    Sandbox,
    as_list,
    as_object,
    as_text,
    lint_findings,
    lint_skill_paths,
    plugin_files,
    scan_skill_paths,
    skill_text,
)

PLUGIN: Final = "plug"
SKILLS_CAP: Final = 500
OVER_THE_CAP: Final = SKILLS_CAP + 1
PARTIAL_EXIT: Final = 3

type Build = Callable[[Sandbox], None]


def names(*skills: str) -> tuple[str, ...]:
    return tuple(f"{PLUGIN}/skills/{name}" for name in skills)


@dataclass(frozen=True, slots=True)
class Case:
    """A plugin to build, the skill folders both lists must hold, and how each report ends."""

    id: str
    build: Build
    skills: tuple[str, ...]
    lint_exit: int = 0
    lint_coverage: str = "complete"
    scan_exit: int = 0
    scan_complete: bool = True


def build_skills(*skills: str) -> Build:
    def build(box: Sandbox) -> None:
        box.write(plugin_files(*skills))

    return build


def build_with_an_empty_folder(box: Sandbox) -> None:
    box.write(plugin_files("alpha"))
    (box.work / PLUGIN / "skills" / "empty").mkdir()


def build_with_a_folder_that_holds_no_skill_file(box: Sandbox) -> None:
    box.write(plugin_files("alpha"))
    box.write({f"{PLUGIN}/skills/notes/README.md": "Notes, and no skill file.\n"})


def build_with_a_hidden_folder(box: Sandbox) -> None:
    box.write(plugin_files("alpha"))
    box.write({f"{PLUGIN}/skills/.hidden/SKILL.md": skill_text("hidden")})


def build_with_a_link_out_of_the_plugin(box: Sandbox) -> None:
    box.write(plugin_files("alpha"))
    box.write({"outside/linked/SKILL.md": skill_text("linked")})
    os.symlink("../../outside/linked", box.work / PLUGIN / "skills" / "linked")


def numbered(count: int) -> tuple[str, ...]:
    return tuple(f"s{index:03d}" for index in range(count))


CASES: Final = (
    Case("one skill", build_skills("alpha"), names("alpha")),
    Case(
        "three skills",
        build_skills("alpha", "bravo", "charlie"),
        names("alpha", "bravo", "charlie"),
    ),
    Case("empty skills/x", build_with_an_empty_folder, names("alpha")),
    Case(
        "skills/x with files and no SKILL.md",
        build_with_a_folder_that_holds_no_skill_file,
        names("alpha"),
    ),
    Case("skills/.hidden", build_with_a_hidden_folder, names("alpha")),
    Case(
        "a symlinked skills/x that leaves the plugin",
        build_with_a_link_out_of_the_plugin,
        names("alpha"),
        lint_exit=PARTIAL_EXIT,
        lint_coverage="partial",
    ),
    Case("500 directories", build_skills(*numbered(SKILLS_CAP)), names(*numbered(SKILLS_CAP))),
    Case(
        "501 directories",
        build_skills(*numbered(OVER_THE_CAP)),
        names(*numbered(SKILLS_CAP)),
        lint_exit=PARTIAL_EXIT,
        lint_coverage="partial",
        scan_exit=PARTIAL_EXIT,
        scan_complete=False,
    ),
)


def both_views(box: Sandbox) -> tuple[CliRun, CliRun]:
    """The lint check and the plugin scan of the plugin built in the sandbox, as JSON."""
    lint = box.run("lint", "check", PLUGIN, "--json", "--select", "SK-LAY-001")
    scan = box.run("scan", "plugin", PLUGIN, "--json")
    return lint, scan


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.id)
def test_both_commands_list_the_same_skill_folders(
    case: Case, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    case.build(box)
    lint, scan = both_views(box)
    assert lint_skill_paths(lint) == case.skills
    assert scan_skill_paths(scan) == case.skills


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.id)
def test_both_reports_end_the_same_way_for_the_same_reason(
    case: Case, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    case.build(box)
    lint, scan = both_views(box)
    assert (lint.exit_code, lint.document["coverage"]) == (case.lint_exit, case.lint_coverage)
    assert scan.exit_code == case.scan_exit
    assert scan.document["is_complete"] is case.scan_complete


def test_a_link_out_of_the_plugin_is_reported_by_each_command_and_entered_by_neither(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    build_with_a_link_out_of_the_plugin(box)
    lint, scan = both_views(box)
    assert "SK-LAY-003" in lint.stderr
    assert f"{PLUGIN}/skills/linked" in lint.stderr
    tree = as_object(scan.document["plugin"])
    issues = [as_object(item) for item in as_list(tree["issues"])]
    assert [(as_text(item["rule_id"]), as_text(item["file"])) for item in issues] == [
        ("SCAN-AST-003", "skills/linked")
    ]


def test_the_cap_keeps_the_first_skills_by_name_in_both_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    build_skills(*numbered(OVER_THE_CAP))(box)
    lint, scan = both_views(box)
    dropped = f"{PLUGIN}/skills/{numbered(OVER_THE_CAP)[-1]}"
    assert dropped not in lint_skill_paths(lint)
    assert dropped not in scan_skill_paths(scan)
    assert str(SKILLS_CAP) in lint.stderr
    assert "partial_coverage" in scan.stderr


def test_the_skills_the_cases_are_built_from_pass_the_rules_of_the_spec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """So that a skill is missing from a list only for the reason the case is about."""
    box = Sandbox.create(tmp_path, monkeypatch)
    build_skills("alpha", "bravo")(box)
    run = box.run("lint", "check", PLUGIN, "--json", "--select", "@spec")
    assert run.exit_code == 0
    assert lint_skill_paths(run) == names("alpha", "bravo")
    assert lint_findings(run) == []
