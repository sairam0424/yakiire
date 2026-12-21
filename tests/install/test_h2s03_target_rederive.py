"""MISSED-seam (H2-S03, wave W7): a removal target is re-derived from `Roots`, never trusted.

`reconcile._remove_op` copies `row.target_path` from the stored row into a remove op, so a row
that was edited on disk (state file, hostile peer) could point a removal at `/etc` or `~/.ssh`.
`targets.verified_target` and `targets.refuse_poisoned` rebuild the folder from the scope root of
`Roots`, the mode and the skill name, compare it with the stored path by EQUALITY and refuse
anything else with E_PATH_ESCAPE; they read nothing and delete nothing.
"""

import os
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures, pure_reconcile
from tests.install.support.pure_reconcile import (
    COMPANY_REF,
    REPO_REF,
    applied_state,
    build_config,
    run_plan,
    want,
)
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError
from yakiire.install.reconcile import CLAUDE_DIR, STORE_DIR, plan_remove
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import InstalledRow, InstalledState, InstallMode, ItemKind, PlannedOp
from yakiire.install.targets import refuse_poisoned, verified_target

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
market = pure_reconcile.market
roots = pure_reconcile.roots
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SKILL: Final = "slugify"


def make_roots(base: Path, *, project: bool = True) -> Roots:
    home = base / "home"
    home.mkdir(parents=True)
    if not project:
        return Roots(home=home)
    repo = base / "repo"
    repo.mkdir()
    return Roots(home=home, project=repo)


def folder_of(scope_root: Path, mode: InstallMode, skill: str = SKILL) -> Path:
    """The literal folder of the contract, spelled out here and not taken from `reconcile`."""
    if mode == "symlink":
        return scope_root / ".claude" / "skills" / skill
    return scope_root / ".agents" / "skills" / skill


def make_row(
    scope_root: Path,
    *,
    scope: Scope = "user",
    mode: InstallMode = "symlink",
    skill: str | None = SKILL,
    kind: ItemKind = "skill",
    target: Path | None = None,
) -> InstalledRow:
    return InstalledRow(
        id="ins000",
        scope=scope,
        scope_root=scope_root,
        agent="codex",
        kind=kind,
        marketplace="acme",
        version="1.0.0",
        source_sha256="a" * 64,
        installed_sha256="b" * 64,
        mode=mode,
        target_path=folder_of(scope_root, mode, skill or "x") if target is None else target,
        status="installed",
        plugin="acme-pack" if kind == "plugin" or skill is None else None,
        skill=skill,
    )


def remove_op(row: InstalledRow) -> PlannedOp:
    """The remove op of a row, as `reconcile._remove_op` builds it (the target is copied)."""
    return PlannedOp(
        op="remove",
        agent=row.agent,
        kind=row.kind,
        name=row.skill or "",
        marketplace=row.marketplace,
        version=row.version,
        mode=row.mode,
        scope=row.scope,
        scope_root=row.scope_root,
        targets=(row.target_path,),
        plugin=row.plugin,
        skill=row.skill,
    )


def build_tree(roots_: Roots) -> None:
    """Real folders (with a file in each) for every target and every poisoned neighbour."""
    assert roots_.project is not None
    for scope_root in (roots_.home, roots_.project):
        for rel in (".claude/skills/slugify", ".agents/skills/slugify", ".claude/skills/other"):
            folder = scope_root / rel
            folder.mkdir(parents=True)
            (folder / "SKILL.md").write_text("keep\n")
    (roots_.home / ".ssh").mkdir()
    (roots_.home / ".ssh" / "id").write_text("keep\n")
    os.symlink(roots_.home / ".agents" / "skills" / "slugify", roots_.home / "link-to-store")


def snapshot(base: Path) -> dict[str, tuple[str, str]]:
    seen: dict[str, tuple[str, str]] = {}
    for folder, dirs, files in os.walk(base):
        for name in (*dirs, *files):
            path = Path(folder) / name
            rel = str(path.relative_to(base))
            if path.is_symlink():
                seen[rel] = ("link", os.readlink(path))
            elif path.is_dir():
                seen[rel] = ("dir", "")
            else:
                seen[rel] = ("file", path.read_text())
    return seen


def refused(call: Callable[[], object], reason: str) -> None:
    with pytest.raises(InstallError) as caught:
        call()
    assert caught.value.code == "E_PATH_ESCAPE"
    assert caught.value.details["reason"] == reason


POISONED: Final[dict[str, Callable[[Roots], Path]]] = {
    "etc": lambda r: Path("/etc"),
    "dot_ssh": lambda r: r.home / ".ssh",
    "sibling_skill": lambda r: r.home / ".claude" / "skills" / "other",
    "skills_root": lambda r: r.home / ".claude" / "skills",
    "skills_parent": lambda r: r.home / ".claude",
    "home_itself": lambda r: r.home,
    "dotdot_spelling": lambda r: r.home / ".claude" / "skills" / ".." / "skills" / "slugify",
    "dotdot_escape": lambda r: (
        r.home / ".claude" / "skills" / "slugify" / ".." / ".." / ".." / ".ssh"
    ),
    "case_twin": lambda r: r.home / ".claude" / "skills" / "Slugify",
    "child_of_target": lambda r: r.home / ".claude" / "skills" / "slugify" / "nested",
    "string_prefix_sibling": lambda r: r.home / ".claude" / "skills" / "slugify-evil",
    "other_mode_folder": lambda r: r.home / ".agents" / "skills" / "slugify",
    "other_scope_folder": lambda r: (r.project or r.home) / ".claude" / "skills" / "slugify",
    "relative_spelling": lambda r: Path(".claude") / "skills" / "slugify",
    "through_symlink": lambda r: r.home / "link-to-store",
}


def test_the_literal_folders_of_the_contract_are_the_public_constants() -> None:
    assert CLAUDE_DIR == (".claude", "skills")
    assert STORE_DIR == (".agents", "skills")


@pytest.mark.parametrize("scope", ["user", "project"])
@pytest.mark.parametrize("mode", ["symlink", "skills-dir"])
def test_a_legitimate_row_returns_the_literal_folder(
    tmp_path: Path, scope: Scope, mode: InstallMode
) -> None:
    roots_ = make_roots(tmp_path)
    scope_root = roots_.home if scope == "user" else roots_.project
    assert scope_root is not None
    row = make_row(scope_root, scope=scope, mode=mode)
    expected = scope_root / (".claude" if mode == "symlink" else ".agents") / "skills" / SKILL
    assert verified_target(row, roots_) == expected
    assert verified_target(row, roots_) == row.target_path


def test_a_trailing_slash_spelling_is_the_same_path_and_is_accepted(tmp_path: Path) -> None:
    roots_ = make_roots(tmp_path)
    row = make_row(roots_.home)
    slashed = replace(row, target_path=Path(str(row.target_path) + "/"))
    assert verified_target(slashed, roots_) == row.target_path


@pytest.mark.parametrize("name", sorted(POISONED))
def test_a_poisoned_target_path_is_refused_as_target_mismatch(tmp_path: Path, name: str) -> None:
    roots_ = make_roots(tmp_path)
    row = replace(make_row(roots_.home), target_path=POISONED[name](roots_))
    refused(lambda: verified_target(row, roots_), "target_mismatch")


def test_a_skills_dir_row_pointing_at_the_claude_folder_is_refused(tmp_path: Path) -> None:
    roots_ = make_roots(tmp_path)
    wrong = replace(
        make_row(roots_.home, mode="skills-dir"),
        target_path=folder_of(roots_.home, "symlink"),
    )
    refused(lambda: verified_target(wrong, roots_), "target_mismatch")


def test_a_scope_root_that_is_neither_the_home_nor_the_project_is_refused(tmp_path: Path) -> None:
    roots_ = make_roots(tmp_path)
    foreign = tmp_path / "elsewhere"
    foreign.mkdir()
    refused(lambda: verified_target(make_row(foreign), roots_), "target_mismatch")
    # a foreign scope root next to a target that is the right folder of the real root
    right_folder = folder_of(roots_.home, "symlink")
    inconsistent = make_row(foreign, target=right_folder)
    refused(lambda: verified_target(inconsistent, roots_), "target_mismatch")
    refused(lambda: verified_target(make_row(foreign, scope="project"), roots_), "target_mismatch")


def test_a_row_whose_scope_names_the_other_root_is_refused(tmp_path: Path) -> None:
    roots_ = make_roots(tmp_path)
    project = roots_.project
    assert project is not None
    refused(
        lambda: verified_target(make_row(project, scope="user"), roots_),
        "target_mismatch",
    )
    refused(
        lambda: verified_target(make_row(roots_.home, scope="project"), roots_),
        "target_mismatch",
    )


def test_a_project_row_without_a_project_root_is_refused(tmp_path: Path) -> None:
    roots_ = make_roots(tmp_path, project=False)
    row = make_row(tmp_path / "repo", scope="project")
    refused(lambda: verified_target(row, roots_), "scope_unavailable")
    assert verified_target(make_row(roots_.home), roots_) == folder_of(roots_.home, "symlink")


@pytest.mark.parametrize("bad", ["a/b", "..", "", "A\n", "x" * 65, "-a", "a--b", "a b"])
def test_a_bad_skill_name_is_refused_as_bad_name(tmp_path: Path, bad: str) -> None:
    roots_ = make_roots(tmp_path)
    row = make_row(roots_.home, skill=bad, target=folder_of(roots_.home, "symlink", bad))
    refused(lambda: verified_target(row, roots_), "bad_name")


def test_native_rows_and_rows_without_a_skill_have_no_folder_target(tmp_path: Path) -> None:
    roots_ = make_roots(tmp_path)
    native = make_row(roots_.home, mode="native", target=Path("/etc"))
    assert verified_target(native, roots_) is None
    plugin = make_row(roots_.home, kind="plugin", skill=None, target=Path("/etc"))
    assert verified_target(plugin, roots_) is None
    assert verified_target(replace(plugin, mode="skills-dir"), roots_) is None


def test_nothing_is_deleted_or_written_whatever_the_verdict(tmp_path: Path) -> None:
    roots_ = make_roots(tmp_path)
    build_tree(roots_)
    before = snapshot(tmp_path)
    assert len(before) >= 12
    good = make_row(roots_.home)
    assert verified_target(good, roots_) == folder_of(roots_.home, "symlink")
    for name in sorted(POISONED):
        poisoned = replace(good, target_path=POISONED[name](roots_))
        with pytest.raises(InstallError):
            verified_target(poisoned, roots_)
    with pytest.raises(InstallError):
        refuse_poisoned([remove_op(replace(good, target_path=Path("/etc")))], roots_)
    assert snapshot(tmp_path) == before


def clean_pair(roots_: Roots) -> tuple[PlannedOp, PlannedOp]:
    assert roots_.project is not None
    user = remove_op(make_row(roots_.home))
    project = remove_op(make_row(roots_.project, scope="project", mode="skills-dir"))
    return user, project


def test_refuse_poisoned_passes_a_clean_plan_and_returns_the_folders_in_order(
    tmp_path: Path,
) -> None:
    roots_ = make_roots(tmp_path)
    build_tree(roots_)
    before = snapshot(tmp_path)
    assert roots_.project is not None
    user, project = clean_pair(roots_)
    install = replace(user, op="install", targets=(Path("/etc"),))
    native = remove_op(make_row(roots_.home, mode="native", target=Path("/etc")))
    plan = [install, user, native, project]
    assert refuse_poisoned(plan, roots_) == (
        roots_.home / ".claude" / "skills" / SKILL,
        roots_.project / ".agents" / "skills" / SKILL,
    )
    assert refuse_poisoned([], roots_) == ()
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("position", [0, 1, 2])
def test_refuse_poisoned_raises_when_any_op_of_the_plan_is_poisoned(
    tmp_path: Path, position: int
) -> None:
    roots_ = make_roots(tmp_path)
    user, project = clean_pair(roots_)
    poisoned = replace(user, targets=(roots_.home / ".ssh",))
    plan = [user, project, user]
    plan[position] = poisoned
    refused(lambda: refuse_poisoned(plan, roots_), "target_mismatch")


def test_refuse_poisoned_catches_the_second_op_before_the_first_is_acted_on(
    tmp_path: Path,
) -> None:
    roots_ = make_roots(tmp_path)
    build_tree(roots_)
    before = snapshot(tmp_path)
    user, project = clean_pair(roots_)
    acted_on: list[Path] = []

    def remove_all(plan: list[PlannedOp]) -> None:
        refuse_poisoned(plan, roots_)  # the whole plan is validated before the first removal
        acted_on.extend(path for op in plan for path in op.targets)

    refused(
        lambda: remove_all([user, replace(project, targets=(Path("/etc"),))]), "target_mismatch"
    )
    assert acted_on == []
    remove_all([user, project])
    assert len(acted_on) == 2
    assert snapshot(tmp_path) == before


TARGET_SHAPES: Final[dict[str, Callable[[Path], tuple[Path, ...]]]] = {
    "no_target": lambda own: (),
    "only_foreign": lambda own: (Path("/etc"),),
    "own_then_foreign": lambda own: (own, Path("/etc")),
    "foreign_then_own": lambda own: (Path("/etc"), own),
    "own_twice": lambda own: (own, own),
}


@pytest.mark.parametrize("shape", sorted(TARGET_SHAPES))
def test_refuse_poisoned_requires_exactly_the_one_derived_target(
    tmp_path: Path, shape: str
) -> None:
    roots_ = make_roots(tmp_path)
    user, _ = clean_pair(roots_)
    odd = replace(user, targets=TARGET_SHAPES[shape](user.targets[0]))
    refused(lambda: refuse_poisoned([odd], roots_), "target_mismatch")


def test_refuse_poisoned_refuses_a_foreign_scope_root_a_bad_name_and_a_missing_project(
    tmp_path: Path,
) -> None:
    roots_ = make_roots(tmp_path)
    user, project = clean_pair(roots_)
    foreign = tmp_path / "elsewhere"
    refused(
        lambda: refuse_poisoned(
            [replace(user, scope_root=foreign, targets=(folder_of(foreign, "symlink"),))], roots_
        ),
        "target_mismatch",
    )
    refused(lambda: refuse_poisoned([replace(user, scope_root=foreign)], roots_), "target_mismatch")
    bad = replace(user, skill="A\n", targets=(folder_of(roots_.home, "symlink", "A\n"),))
    refused(lambda: refuse_poisoned([bad], roots_), "bad_name")
    refused(
        lambda: refuse_poisoned([project], make_roots(tmp_path / "solo", project=False)),
        "scope_unavailable",
    )


def planned_rows(market: Catalog, roots: Roots, ref: str) -> tuple[InstalledRow, ...]:
    cfg = build_config(
        agents=("codex", "claude-code", "gemini"),
        skills=[want("skill", SKILL, declared_by=(ref,))],
    )
    rows = applied_state(run_plan(market, roots, cfg)).rows
    return tuple(row for row in rows if row.skill == SKILL and row.mode != "native")


@pytest.mark.parametrize("ref", [COMPANY_REF, REPO_REF])
def test_the_rows_and_remove_ops_of_a_real_plan_pass_and_a_poisoned_row_does_not(
    market: Catalog, roots: Roots, ref: str
) -> None:
    rows = planned_rows(market, roots, ref)
    assert len(rows) >= 2
    for row in rows:
        assert verified_target(row, roots) == row.target_path
    plan = plan_remove(build_config(), InstalledState(rows), [want("skill", SKILL)], roots=roots)
    assert {op.op for op in plan.ops} == {"remove"}
    assert refuse_poisoned(plan.ops, roots) == tuple(row.target_path for row in rows)
    poisoned = InstalledState((*rows[:-1], replace(rows[-1], target_path=Path("/etc"))))
    bad = plan_remove(build_config(), poisoned, [want("skill", SKILL)], roots=roots)
    refused(lambda: refuse_poisoned(bad.ops, roots), "target_mismatch")
