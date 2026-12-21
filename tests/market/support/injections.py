"""The full-engine harness of the CI tests: real adapters, injected callables, PR worlds.

Every smoke and injection test of the CI goes through `run_full`, which runs `ci.run_ci` the way the
later wiring wave will: the real `CoreFolderHasher`, `CoreSkillInspector` and `CoreScanner` behind
the ports, `core.mcpsurfaces.find_mcp_surfaces` as the MCP finder and a three-line wrapper over
`core.lint.claude_validate.run_validate` as the Claude validator. The default mode of the validator
is `never`, so no program is started; a test that wants the validator says so and brings a stand-in.

`inject(tmp_path, ops)` makes a pull-request world (a real bare repository with a base commit and a
head commit, and both trees on disk) from a fixture and the ops of the head; `run_world` runs the
engine on it with the real `SubprocessGit`. The helpers at the end read a report the way the
assertions of the tests do.

This is test support only: nothing here is imported by `src/`.
"""

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from tests.market import oracles
from tests.market.support import prworld
from tests.market.support.fakegit import FakeGit
from tests.market.support.prworld import Ops, PrWorld
from yakiire.core.lint.claude_validate import run_validate
from yakiire.core.mcpsurfaces import find_mcp_surfaces
from yakiire.market import ci
from yakiire.market.ci_model import (
    CiEvent,
    CiOptions,
    ClaudeMode,
    ClaudeValidator,
    McpFinder,
    PullContext,
    ValidatorOutcomeLike,
)
from yakiire.market.codeowners import CODEOWNERS_PATH
from yakiire.market.discover import CoreFolderHasher
from yakiire.market.gh_port import GitHubPort
from yakiire.market.git_port import GitRunner
from yakiire.market.ports import Ports
from yakiire.market.report import CheckFinding, CiReport, Severity
from yakiire.market.signal_adapters import CoreScanner, CoreSkillInspector

__all__ = [
    "CLEAN_ROOT",
    "MIN_ROOT",
    "PULL",
    "clean_tree",
    "clean_world",
    "errors_of",
    "inject",
    "local_git",
    "of_check",
    "plugin_files",
    "pull_of",
    "real_claude_validator",
    "real_ports",
    "run_full",
    "run_world",
    "skill_text",
    "skipped_pairs",
    "warnings_of",
]

MIN_ROOT: Final = oracles.FIXTURE_ROOT
CLEAN_ROOT: Final = oracles.FIXTURE_ROOT.parent / "market-clean"
FIXED_NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
PULL: Final = PullContext(
    repo="acme/skills", number=7, head_sha="9f3c1d2" + "0" * 33, author="octo"
)


def _now() -> datetime:
    return FIXED_NOW


def real_ports(git: GitRunner | None = None) -> Ports:
    """The real hasher, inspector and scanner of the core, a fixed clock and the given git."""
    return Ports(
        hasher=CoreFolderHasher(),
        inspector=CoreSkillInspector(),
        scanner=CoreScanner(),
        git=git,
        clock=_now,
    )


def real_claude_validator(
    path: Path, claude_bin: str | None, timeout_s: float
) -> ValidatorOutcomeLike:
    """The adapter of the later wiring wave: `run_validate` behind the three-argument callable."""
    return run_validate(path, claude_bin=claude_bin, timeout_s=timeout_s)


def local_git() -> FakeGit:
    """A git that knows only `HEAD`: enough for a run with no base, which asks it for one commit."""
    return FakeGit.from_files({"README.md": b"hello\n"})


def run_full(
    root: Path,
    *,
    base: str | None = None,
    head: str = "HEAD",
    event: CiEvent = CiEvent.LOCAL,
    pr: PullContext | None = None,
    git: GitRunner | None = None,
    github: GitHubPort | None = None,
    options: CiOptions | None = None,
    claude_validate: ClaudeMode | str = ClaudeMode.NEVER,
    claude_bin: str | None = None,
    mcp_finder: McpFinder | None = find_mcp_surfaces,
    claude_validator: ClaudeValidator | None = real_claude_validator,
) -> CiReport:
    """Run the whole registry on `root` with the real adapters and the real injected callables.

    With no base and no git given the run gets `local_git()`; with a base a missing git is left
    missing, so the engine's own refusal stays visible. The judging configuration is read the way
    `ci.load_ci_config` reads it, so a base run is judged by the base file.
    """
    runner = git if git is not None or base is not None else local_git()
    judging, head_cfg = ci.load_ci_config(root, base=base, git=runner)
    return ci.run_ci(
        root,
        judging,
        base=base,
        head=head,
        event=event,
        pr=pr,
        ports=real_ports(runner),
        claude_validate=claude_validate,
        github=github,
        options=options,
        head_cfg=head_cfg,
        claude_bin=claude_bin,
        mcp_finder=mcp_finder,
        claude_validator=claude_validator,
    )


def inject(
    tmp_path: Path,
    ops: Ops,
    *,
    base_ops: Ops = (),
    fixture: str | None = prworld.DEFAULT_FIXTURE,
) -> PrWorld:
    """A pull-request world: the fixture plus `base_ops` is the base, plus `ops` is the head."""
    return prworld.build_pr(tmp_path, base_files=base_ops, head_files=ops, fixture=fixture)


def run_world(
    world: PrWorld,
    *,
    pr: PullContext | None = None,
    event: CiEvent = CiEvent.PULL_REQUEST,
    github: GitHubPort | None = None,
    options: CiOptions | None = None,
    claude_validate: ClaudeMode | str = ClaudeMode.NEVER,
) -> CiReport:
    """`run_full` on a world: its head tree, its base and head commits and its real git."""
    return run_full(
        world.root,
        base=world.base,
        head=world.head,
        event=event,
        pr=pr,
        git=world.git,
        github=github,
        options=options,
        claude_validate=claude_validate,
    )


def errors_of(report: CiReport) -> list[CheckFinding]:
    """The findings of severity error, skipped or not (a strict-skips conversion is one)."""
    return [item for item in report.checks if item.severity is Severity.ERROR]


def warnings_of(report: CiReport) -> list[CheckFinding]:
    """The findings of severity warn."""
    return [item for item in report.checks if item.severity is Severity.WARN]


def skipped_pairs(report: CiReport) -> Sequence[tuple[str, str | None]]:
    """`(id, skip kind)` of every skipped entry of the report, in report order."""
    return [
        (item.id, None if item.skip_kind is None else item.skip_kind.value)
        for item in report.checks
        if item.skipped
    ]


def clean_tree(dest: Path) -> Path:
    """A writable copy of `market-clean` that also holds the generated CODEOWNERS file.

    The pinned `market-clean` has no CODEOWNERS on purpose (its own test pins that), so a run on it
    reports MK-016. `market-clean` and `market-min` share the configuration and the one area, and
    the CODEOWNERS of `market-min` is the generated text of both, so the copy of that file makes
    the twin a tree on which every rule passes. The pinned fixtures are never touched.
    """
    tree = prworld.copy_fixture(dest, "market-clean")
    codeowners = (MIN_ROOT / CODEOWNERS_PATH).read_bytes()
    prworld.apply_ops(tree, {CODEOWNERS_PATH: codeowners})
    return tree


CLEAN_FIXTURE: Final = "market-clean"
CLEAN_SKILL: Final = "plugins/always-on/pr-tools/skills/review-pr/SKILL.md"
DEFAULT_AUTHOR: Final = "octo"
MANIFEST_PATH: Final = ".claude-plugin/plugin.json"


def _steps(ops: Ops) -> list[prworld.Op]:
    if isinstance(ops, Mapping):
        return [
            prworld.Remove(path) if data is None else prworld.Write(path, data)
            for path, data in ops.items()
        ]
    return list(ops)


def clean_world(tmp_path: Path, ops: Ops = (), *, base_ops: Ops = ()) -> PrWorld:
    """A pull-request world on `market-clean` whose base already holds the generated CODEOWNERS.

    Base and head are both clean (every rule passes), so what a run reports on the world comes
    from `ops` (the head) and nowhere else.
    """
    codeowners = prworld.Write(CODEOWNERS_PATH, (MIN_ROOT / CODEOWNERS_PATH).read_bytes())
    return inject(tmp_path, ops, base_ops=[codeowners, *_steps(base_ops)], fixture=CLEAN_FIXTURE)


def pull_of(world: PrWorld, *, author: str = DEFAULT_AUTHOR) -> PullContext:
    """The pull request of a world: reviews count on its head commit, `author` opened it."""
    return PullContext(repo="acme/skills", number=7, head_sha=world.head, author=author)


def of_check(report: CiReport, check_id: str) -> list[CheckFinding]:
    """The findings of one rule, in report order."""
    return [item for item in report.checks if item.id == check_id]


def skill_text(name: str) -> bytes:
    """The lint-clean SKILL.md of `market-clean` under another name."""
    template = (CLEAN_ROOT / CLEAN_SKILL).read_text(encoding="utf-8")
    assert "name: review-pr\n" in template
    return template.replace("name: review-pr\n", f"name: {name}\n", 1).encode("utf-8")


def plugin_files(
    path: str,
    name: str,
    *,
    version: str = "0.1.0",
    dependencies: Sequence[str] = (),
    skills: Sequence[str] = ("main-skill",),
) -> list[prworld.Op]:
    """The files of a small valid plugin at `path`: manifest, README and one clean skill each."""
    manifest: dict[str, object] = {
        "name": name,
        "version": version,
        "description": "A plugin for the failure-injection rows",
        "author": {"name": "Data team"},
        "license": "Apache-2.0",
    }
    if dependencies:
        manifest["dependencies"] = list(dependencies)
    files: list[prworld.Op] = [
        prworld.Write(f"{path}/{MANIFEST_PATH}", json.dumps(manifest).encode("utf-8")),
        prworld.Write(f"{path}/README.md", f"# {name}\n".encode()),
    ]
    files.extend(
        prworld.Write(f"{path}/skills/{skill}/SKILL.md", skill_text(skill)) for skill in skills
    )
    return files
