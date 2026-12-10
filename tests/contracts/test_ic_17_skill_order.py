"""IC-17, the skills of a report are listed by path first and by scope after it.

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-17 Determinism: two runs on the same tree with a fixed clock give byte-identical stdout;
    arrays have stated sort keys.

and the key the plan states for S01 (spec defects and ambiguities, number 13): `skills[]` by
`(path, scope)`.

`test_ic_17_determinism.py` checks that the pairs `(path, scope)` of a report are sorted, on a tree
whose plugin path sorts before every skill path it is given. There the key `(path, scope)` and the
key `(scope, path)` (every plugin, then every skill) give one order, so a program that listed the
plugins first passed. This file gives the program plugins whose paths sort between and after the
paths of skills, in an order on the command line that is not the order of the report, and holds
the report to the list written out here, by hand, from the key:

    alpha, aplug (a plugin), the skills of aplug, mid, zplug (a plugin), the skills of zplug.

Each list is the same in three interpreters (three hash seeds) with one clock. Two more lists
follow from the same key:

- `scan plugin` lists the skills of a plugin by the bytes of their paths: a plugin whose skills are
  called `Zed`, `alpha`, `beta` and `one` (the one the helper writes) gives them in that order,
  which is not the order of their names without regard to case, nor the order they are written in,
  nor the reverse of the byte order;
- `lint stages` lists one entry for each real folder, under the first spelling of its path, in
  the order of the paths: a repository whose skills are linked from two other folders is listed by
  `.agents/skills/alpha` and `.agents/skills/beta`, not by the spelling that comes last.
"""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import (
    as_dict,
    as_list,
    as_str,
    first_line_object,
    parse_object,
    skill_md,
    write_plugin,
    write_skill,
)
from tests.contracts.helpers_a_probe import run_fixed_clock
from tests.support.adversarial import CliResult
from tests.support.trees import write_tree

FIXED_MS: Final = 1_700_000_000_000
SEED_RUNS: Final = (0.0, 31_536_000.0, 63_072_000.0)
SKILL: Final = "skill"
PLUGIN: Final = "plugin"
PLUGIN_SKILL: Final = "skills/{}/SKILL.md"
LISTED_BY_PATH_THEN_SCOPE: Final = (
    ("alpha", SKILL),
    ("aplug", PLUGIN),
    ("aplug/skills/one", SKILL),
    ("aplug/skills/three", SKILL),
    ("mid", SKILL),
    ("zplug", PLUGIN),
    ("zplug/skills/one", SKILL),
    ("zplug/skills/two", SKILL),
)
GIVEN_IN_THIS_ORDER: Final = ("mid", "zplug", "alpha", "aplug")
PLUGIN_SKILLS_WRITTEN: Final = ("beta", "Zed", "alpha", "one")
PLUGIN_SKILLS_BY_BYTES: Final = ("Zed", "alpha", "beta", "one")
BYTE_ORDER_PLUGIN: Final = "bytes"
LINKED_REPO: Final = "linked"
LINKED_SKILLS_WRITTEN: Final = ("beta", "alpha")
LINKED_FIRST_SPELLINGS: Final = ("linked/.agents/skills/alpha", "linked/.agents/skills/beta")
LINKING_FOLDERS: Final = (".claude", ".cursor")


@dataclass(frozen=True, slots=True, eq=False)
class Trees:
    base: Path
    home: Path


@pytest.fixture(scope="module")
def trees(tmp_path_factory: pytest.TempPathFactory) -> Trees:
    base = tmp_path_factory.mktemp("skill-order")
    write_skill(base, "mid")
    write_skill(base, "alpha")
    for plugin, skill in (("zplug", "two"), ("aplug", "three")):
        files = {PLUGIN_SKILL.format(skill): skill_md(skill).encode("utf-8")}
        write_plugin(base, plugin, files=files)
    extra = [name for name in PLUGIN_SKILLS_WRITTEN if name != "one"]
    by_name = {PLUGIN_SKILL.format(name): skill_md(name).encode("utf-8") for name in extra}
    write_plugin(base, BYTE_ORDER_PLUGIN, files=by_name)
    linked = base / LINKED_REPO
    for name in LINKED_SKILLS_WRITTEN:
        write_tree(linked / ".agents" / "skills" / name, {"SKILL.md": skill_md(name).encode()})
    for folder in LINKING_FOLDERS:
        (linked / folder).mkdir()
        os.symlink("../.agents/skills", linked / folder / "skills")
    home = base / "home"
    home.mkdir()
    return Trees(base, home)


def _three_runs(trees: Trees, argv: list[str]) -> CliResult:
    """`argv` in three interpreters with one clock: one exit code 0 and one standard output."""
    runs = [
        run_fixed_clock(argv, cwd=trees.base, home=trees.home, fixed_ms=FIXED_MS, skew_s=skew)
        for skew in SEED_RUNS
    ]
    assert [run.returncode for run in runs] == [0] * len(SEED_RUNS)
    assert [run.stdout for run in runs[1:]] == [runs[0].stdout] * (len(runs) - 1)
    return runs[0]


def test_the_skills_and_plugins_of_a_report_are_listed_by_path_and_then_by_scope(
    trees: Trees,
) -> None:
    done = _three_runs(trees, ["lint", "check", *GIVEN_IN_THIS_ORDER, "--json"])
    results = [as_dict(item) for item in as_list(parse_object(done.stdout)["skills"])]
    listed = tuple((as_str(item["path"]), as_str(item["scope"])) for item in results)
    assert listed == LISTED_BY_PATH_THEN_SCOPE


def test_scan_plugin_lists_the_skills_of_a_plugin_by_the_bytes_of_their_paths(
    trees: Trees,
) -> None:
    done = _three_runs(trees, ["scan", "plugin", BYTE_ORDER_PLUGIN, "--json"])
    skills = as_list(first_line_object(done.stdout)["skills"])
    names = tuple(as_str(as_dict(as_dict(item)["target"])["name"]) for item in skills)
    assert names == PLUGIN_SKILLS_BY_BYTES
    assert list(names) != sorted(names, key=str.casefold)
    assert names != PLUGIN_SKILLS_WRITTEN
    assert list(names) != list(reversed(names))


def test_lint_stages_lists_each_real_folder_once_by_its_first_spelling_in_path_order(
    trees: Trees,
) -> None:
    done = _three_runs(trees, ["lint", "stages", LINKED_REPO, "--json"])
    entries = [as_dict(item) for item in as_list(parse_object(done.stdout)["skills"])]
    assert tuple(as_str(entry["path"]) for entry in entries) == LINKED_FIRST_SPELLINGS
    assert list(LINKED_SKILLS_WRITTEN) != sorted(LINKED_SKILLS_WRITTEN)


def test_the_list_is_not_the_order_of_the_command_line_nor_the_scopes_first() -> None:
    """The tree puts the key apart from the orders a program could take instead: the order it was
    given the paths in, and every plugin before every skill."""
    paths = [path for path, _ in LISTED_BY_PATH_THEN_SCOPE]
    assert paths == sorted(paths)
    given = [path for path in paths if path in GIVEN_IN_THIS_ORDER]
    assert given != list(GIVEN_IN_THIS_ORDER)
    scopes = [scope for _, scope in LISTED_BY_PATH_THEN_SCOPE]
    assert scopes != sorted(scopes)
    assert scopes[0] == SKILL
