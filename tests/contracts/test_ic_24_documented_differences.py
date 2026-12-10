"""IC-24, the three shapes on which the two lanes differ by design, pinned.

Contract text (plan, section D of the L3 behaviours), as the plan states it:

    "IC-24 Skill enumeration agreement between `lint check` and `scan plugin` on: one skill, three
    skills, empty skills/x, skills/.hidden, a symlinked skills/x, 501 directories."

Plan defect, and the reading the lead decided. The plan text is wider than either lane: the lint
lane follows its plan entry (decision D22) and the scan lane follows its own (S12 step 2, rule 5 of
`security/plugin.py`), and the two differ on three shapes. The contract is therefore reworded: it
holds for ordinary folders and for a `skills/x` that is a link leading OUT of the plugin (both are
asserted in test_ic_24_skill_enumeration.py). For the three shapes below the lanes differ BY DESIGN:

    lint follows a link whose real path stays inside the repository and compares `skills` exactly;
    scan reports a link it cannot follow as SCAN-AST-003 and never follows it, and folds the case
    of the folder name.

 1. `skills/x` is a link to a folder inside the plugin: lint lists it as a skill; scan does not
    follow it, so it lists no skill for it and says SCAN-AST-003 for the link.
 2. the `skills` folder is itself a link (`skills -> real-skills`): lint follows it and lists the
    skills behind it; scan lists none and says SCAN-AST-003 for the link `skills`.
 3. the folder is spelled `Skills`: lint compares the name exactly and lists none; scan folds the
    case of the name and lists the skill. No link is involved, so there is nothing to report.

This file is a tripwire. Each test states what each lane lists TODAY, so that the day a lane is
changed to agree with the other (scan follows the link, or the names are compared the same way),
the test for the shape turns red, and the contract and this pin are to be changed together. Where
a link is not followed, the scan names it: no skill is dropped without a word.
"""

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import (
    MANIFEST,
    MANIFEST_FILE,
    CliRun,
    Sandbox,
    as_list,
    as_object,
    as_text,
    lint_skill_paths,
    plugin_files,
    scan_skill_paths,
    skill_text,
)

PLUGIN: Final = "plug"
LINK_RULE: Final = "SCAN-AST-003"
OK_EXIT: Final = 0

type Build = Callable[[Sandbox], None]


@dataclass(frozen=True, slots=True)
class Shape:
    """A plugin to build, and what each command lists and says about it today."""

    id: str
    build: Build
    lint_skills: tuple[str, ...]
    scan_skills: tuple[str, ...]
    scan_reports: tuple[tuple[str, str], ...]  # (rule id, file) of the whole-tree report


def build_with_a_link_inside_the_plugin(box: Sandbox) -> None:
    box.write(plugin_files("alpha"))
    box.write({f"{PLUGIN}/shared/linked/SKILL.md": skill_text("linked")})
    os.symlink("../shared/linked", box.work / PLUGIN / "skills" / "linked")


def build_with_a_linked_skills_folder(box: Sandbox) -> None:
    box.write(plugin_files("alpha"))
    os.rename(box.work / PLUGIN / "skills", box.work / PLUGIN / "real-skills")
    os.symlink("real-skills", box.work / PLUGIN / "skills")


def build_with_a_capitalised_skills_folder(box: Sandbox) -> None:
    box.write(
        {
            f"{PLUGIN}/{MANIFEST_FILE}": MANIFEST,
            f"{PLUGIN}/Skills/alpha/SKILL.md": skill_text("alpha"),
        }
    )


SHAPES: Final = (
    Shape(
        "skills/x is a link to a folder inside the plugin",
        build_with_a_link_inside_the_plugin,
        lint_skills=(f"{PLUGIN}/skills/alpha", f"{PLUGIN}/skills/linked"),
        scan_skills=(f"{PLUGIN}/skills/alpha",),
        scan_reports=((LINK_RULE, "skills/linked"),),
    ),
    Shape(
        "the skills folder is itself a link",
        build_with_a_linked_skills_folder,
        lint_skills=(f"{PLUGIN}/skills/alpha",),
        scan_skills=(),
        scan_reports=((LINK_RULE, "skills"),),
    ),
    Shape(
        "the folder is spelled Skills",
        build_with_a_capitalised_skills_folder,
        lint_skills=(),
        scan_skills=(f"{PLUGIN}/Skills/alpha",),
        scan_reports=(),
    ),
)


def both_views(box: Sandbox) -> tuple[CliRun, CliRun]:
    """The lint check and the plugin scan of the plugin built in the sandbox, as JSON."""
    lint = box.run("lint", "check", PLUGIN, "--json", "--select", "SK-LAY-001")
    scan = box.run("scan", "plugin", PLUGIN, "--json")
    return lint, scan


def plugin_tree_reports(scan: CliRun) -> tuple[tuple[str, str, bool], ...]:
    """(rule id, file, suppressed) of each finding of the whole-tree report of `scan plugin`."""
    tree = as_object(scan.document["plugin"])
    findings = (as_object(item) for item in as_list(tree["issues"]))
    return tuple(
        (as_text(item["rule_id"]), as_text(item["file"]), item["suppressed"] is True)
        for item in findings
    )


@pytest.mark.parametrize("shape", SHAPES, ids=lambda shape: shape.id)
def test_each_command_lists_what_its_own_rules_make_a_skill(
    shape: Shape, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    shape.build(box)
    lint, scan = both_views(box)
    assert lint_skill_paths(lint) == shape.lint_skills
    assert scan_skill_paths(scan) == shape.scan_skills


@pytest.mark.parametrize("shape", SHAPES, ids=lambda shape: shape.id)
def test_the_two_lists_differ_for_the_shape(
    shape: Shape, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The shape is a real difference: were the lanes aligned, the contract would hold for it
    and belongs in test_ic_24_skill_enumeration.py instead."""
    box = Sandbox.create(tmp_path, monkeypatch)
    shape.build(box)
    lint, scan = both_views(box)
    assert lint_skill_paths(lint) != scan_skill_paths(scan)


@pytest.mark.parametrize("shape", SHAPES, ids=lambda shape: shape.id)
def test_the_scan_names_each_link_it_does_not_follow_and_nothing_else(
    shape: Shape, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    shape.build(box)
    _, scan = both_views(box)
    reports = plugin_tree_reports(scan)
    assert [(rule, file) for rule, file, _ in reports] == list(shape.scan_reports)
    assert not any(suppressed for _, _, suppressed in reports)


@pytest.mark.parametrize("shape", SHAPES, ids=lambda shape: shape.id)
def test_neither_report_is_partial_for_the_shape(
    shape: Shape, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A difference by design is not a failure to read: both reports end complete and exit 0."""
    box = Sandbox.create(tmp_path, monkeypatch)
    shape.build(box)
    lint, scan = both_views(box)
    assert (lint.exit_code, lint.document["coverage"]) == (OK_EXIT, "complete")
    assert (scan.exit_code, scan.document["is_complete"]) == (OK_EXIT, True)
