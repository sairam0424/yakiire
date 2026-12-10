"""The lint engine: one skill, one plugin root, or a whole run over paths (S01 5.6).

`lint_skill` takes a parsed skill and runs the rules of scope `skill` on it; `lint_plugin` takes a
plugin root and runs the rules of scope `plugin` (and the plugin side of a rule of scope `both`);
`lint_paths` checks the paths, resolves the rules, discovers the skills and plugin roots, merges
the ones that are one folder reached twice, lints each in sorted order within the run deadline,
and announces the result to the sinks of the context: `lint.gate.failed` for each result that
fails its gate, then `lint.report.ready` with counts only.

A rule never sees another rule's findings. What a rule is told about its input is in
`SkillFacts` and `PluginFacts`; what happens when a rule raises, a limit is reached or a file
cannot be read is in `runner` (a rule's error is an internal error and the run is partial; a read
error of the operating system ends the run, exit 2).
"""

import dataclasses
import json
import os
from collections.abc import Iterable, Mapping, Sequence
from functools import partial
from pathlib import Path
from types import MappingProxyType
from typing import Final

from yakiire.core.clock import format_utc_seconds
from yakiire.core.displaypath import display_path
from yakiire.core.folderhash import skill_sha256
from yakiire.core.lint.models import (
    REPORT_SCHEMA,
    AnyRule,
    Finding,
    LintContext,
    LintReport,
    Needs,
    PluginCheck,
    PluginFacts,
    PluginRule,
    ResultScope,
    Rule,
    SkillFacts,
    SkillResult,
)
from yakiire.core.lint.rules.common import long_line_count
from yakiire.core.lint.runner import Job, RunPlan, build_result, make_plan, run_jobs, shown_path
from yakiire.core.lint.suppress import IgnoreComment, apply_suppression, find_ignores
from yakiire.core.mcpsurfaces import MAX_MANIFEST_BYTES
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.core.skillfmt.constants import (
    LINT_TIME_BUDGET_S,
    MAX_REGEX_LINE_CHARS,
    RULESET_VERSION,
)
from yakiire.core.skillfmt.discovery import discover_skills
from yakiire.core.skillfmt.errors import UsageError
from yakiire.core.skillfmt.models import (
    Discovery,
    ParsedSkill,
    PluginRef,
    SkillRef,
    deep_freeze,
)
from yakiire.core.skillfmt.parser import SKILL_MD, parse_skill
from yakiire.core.skillfmt.stages import stage_report
from yakiire.core.skillfmt.tree import ReadBudget, SkillTree, build_tree
from yakiire.core.terminal import printable

MANIFEST_PATH: Final = ".claude-plugin/plugin.json"
GATE_FAILED_EVENT: Final = "lint.gate.failed"
REPORT_READY_EVENT: Final = "lint.report.ready"
NOTHING_FOUND: Final = "pass a skill folder, a folder named skills, a plugin root or a repository"

type _Entry = tuple[str, ResultScope, SkillRef | PluginRef]


# --- one skill ---------------------------------------------------------------------------------


def lint_skill(
    parsed: ParsedSkill,
    ctx: LintContext,
    *,
    display: str | None = None,
    tree: SkillTree | None = None,
    aliases: tuple[str, ...] = (),
    plan: RunPlan | None = None,
) -> SkillResult:
    """The result of the rules of `ctx` on `parsed`.

    `display` is the path the report shows (default: the folder relative to the working folder of
    `ctx`, or the directory name for a skill that was parsed from text); `tree` is the listing of
    the folder if the caller has one; `plan` is the run the skill belongs to (a run of its own by
    default). Raises SkillIOError when the folder cannot be listed or a file cannot be read.
    """
    run = plan if plan is not None else make_plan(ctx)
    shown = display if display is not None else _skill_display(parsed, ctx)
    walked = tree if tree is not None else _walk(parsed)
    budget = ReadBudget()
    stages = stage_report(parsed, walked, budget=budget)
    facts = SkillFacts(parsed, walked, stages, shown, budget)
    ignores = _ignores(parsed)
    skill_file = parsed.skill_md_name or SKILL_MD
    ran = run_jobs(_skill_jobs(run, facts, ctx), run, ctx, shown_path(shown, skill_file))
    return build_result(
        path=shown,
        scope="skill",
        name=_skill_name(parsed),
        skill_sha256=None if parsed.root is None else skill_sha256(parsed.root),
        aliases=aliases,
        stages=stages,
        ran=ran,
        ctx=ctx,
        suppress=partial(_suppress, ignores, parsed, ctx),
        long_lines=0 if parsed.body is None else long_line_count(parsed.body),
        ignored_comments=len(ignores) if ctx.tier == "always-on" else 0,
    )


def _skill_display(parsed: ParsedSkill, ctx: LintContext) -> str:
    if parsed.root is None:
        return parsed.dir_name
    return display_path(parsed.root, cwd=ctx.cwd, home=_home_folder())


def _home_folder() -> Path | None:
    try:
        home = Path.home()
    except RuntimeError:
        return None
    return home if home.is_absolute() else None


def _walk(parsed: ParsedSkill) -> SkillTree:
    if parsed.root is None:
        return SkillTree(files=(), dirs=(), symlinks=(), special=(), truncated=False)
    return build_tree(parsed.root)


def _skill_name(parsed: ParsedSkill) -> str:
    name = None if parsed.frontmatter is None else parsed.frontmatter.get("name")
    return name if isinstance(name, str) and name.strip() else parsed.dir_name


def _ignores(parsed: ParsedSkill) -> tuple[IgnoreComment, ...]:
    if parsed.body is None or parsed.body_first_line is None:
        return ()
    return find_ignores(parsed.body, parsed.body_first_line)[0]


def _suppress(
    ignores: Sequence[IgnoreComment],
    parsed: ParsedSkill,
    ctx: LintContext,
    findings: Sequence[Finding],
) -> tuple[Finding, ...]:
    return apply_suppression(
        findings,
        ignores,
        tier=ctx.tier,
        fm_last_line=parsed.fm_last_line,
        skill_file=parsed.skill_md_name or SKILL_MD,
    )


def _skill_jobs(plan: RunPlan, facts: SkillFacts, ctx: LintContext) -> tuple[Job, ...]:
    return tuple(
        Job(
            item.spec,
            item.spec.id in plan.selection.active,
            _has(facts.parsed, item.needs),
            partial(item.check, facts, ctx),
        )
        for item in plan.selection.for_scope("skill")
        if isinstance(item, Rule)
    )


def _has(parsed: ParsedSkill, need: Needs) -> bool:
    """Whether the skill has the input a rule asks for."""
    if need == "text":
        return bool(parsed.text)
    if need == "fm":
        return parsed.frontmatter is not None
    if need == "body":
        return parsed.body is not None
    return True


# --- one plugin root ---------------------------------------------------------------------------


def lint_plugin(ref: PluginRef, ctx: LintContext, *, plan: RunPlan | None = None) -> SkillResult:
    """The result of the plugin-scope rules of `ctx` on the plugin root `ref`."""
    run = plan if plan is not None else make_plan(ctx)
    manifest, failure = read_manifest(ref.path)
    facts = PluginFacts(ref.path, ref.display, manifest, failure)
    ran = run_jobs(_plugin_jobs(run, facts, ctx), run, ctx, shown_path(ref.display, MANIFEST_PATH))
    return build_result(
        path=ref.display,
        scope="plugin",
        name=None,
        skill_sha256=skill_sha256(ref.path),
        aliases=(),
        stages=None,
        ran=ran,
        ctx=ctx,
        suppress=_no_suppression,
    )


def _no_suppression(findings: Sequence[Finding]) -> tuple[Finding, ...]:
    """A plugin has no SKILL.md body to hold a comment, so nothing in its result is suppressed."""
    return tuple(findings)


def _plugin_jobs(plan: RunPlan, facts: PluginFacts, ctx: LintContext) -> tuple[Job, ...]:
    return tuple(
        Job(item.spec, item.spec.id in plan.selection.active, True, partial(check, facts, ctx))
        for item in plan.selection.for_scope("plugin")
        if (check := _plugin_side(item)) is not None
    )


def _plugin_side(item: AnyRule) -> PluginCheck | None:
    return item.check if isinstance(item, PluginRule) else item.plugin_check


def read_manifest(root: Path) -> tuple[Mapping[str, object] | None, str | None]:
    """The plugin manifest of `root` as a frozen mapping, or None and why it cannot be used:
    `missing`, `too_large`, `unreadable`, `unsafe` (a link or not a regular file), `not_json` or
    `not_object`. A byte order mark is accepted."""
    try:
        raw = read_untrusted_bytes(root / MANIFEST_PATH, max_bytes=MAX_MANIFEST_BYTES)
    except UnsafeFile as error:
        return None, _unusable(error)
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, "not_json"
    if not isinstance(document, dict):
        return None, "not_object"
    return MappingProxyType({key: deep_freeze(item) for key, item in document.items()}), None


def _unusable(error: UnsafeFile) -> str:
    if error.reason in ("symlink", "not_regular"):
        return "unsafe"
    if error.reason == "too_large":
        return "too_large"
    if isinstance(error.__cause__, FileNotFoundError | NotADirectoryError):
        return "missing"
    return "unreadable"


# --- a whole run -------------------------------------------------------------------------------


def lint_paths(paths: Sequence[Path], ctx: LintContext) -> LintReport:
    """Lint every skill and plugin root under `paths` and announce the report to the sinks.

    Raises UsageError for a bad path, a bad selection or a run that finds nothing to lint, and
    SkillIOError when the operating system refuses a read.
    """
    _check_paths(paths)
    plan = make_plan(ctx)
    found = _discover(paths, ctx)
    entries = _entries(found)
    if not entries:
        shown = ", ".join(printable(os.fspath(path)) for path in paths)
        raise UsageError(f"no SKILL.md found under {shown}; {NOTHING_FOUND}")
    results, omitted = _lint_entries(entries, ctx, plan)
    report = _report(ctx, plan, found, results, omitted, len(entries))
    _announce(report, ctx)
    return report


def _check_paths(paths: Sequence[Path]) -> None:
    if not paths:
        raise UsageError("give at least one path to check")
    for path in paths:
        if os.fspath(path).startswith("-"):
            raise UsageError(f"a path must not start with a hyphen: {printable(os.fspath(path))}")


def _discover(paths: Sequence[Path], ctx: LintContext) -> Discovery:
    found = [discover_skills(path, entry_cap=ctx.entry_cap) for path in paths]
    return Discovery(
        skills=_merge_skills(ref for item in found for ref in item.skills),
        plugins=_merge_plugins(ref for item in found for ref in item.plugins),
        partial=any(item.partial for item in found),
        notes=tuple(dict.fromkeys(note for item in found for note in item.notes)),
    )


def _merge_skills(skills: Iterable[SkillRef]) -> tuple[SkillRef, ...]:
    """One entry per real folder: the first name by text, the others as its aliases."""
    groups: dict[Path, list[SkillRef]] = {}
    for ref in skills:
        groups.setdefault(ref.real, []).append(ref)
    return tuple(_one_skill(group) for group in groups.values())


def _one_skill(group: Sequence[SkillRef]) -> SkillRef:
    canonical = min(group, key=lambda ref: ref.display)
    names = {name for ref in group for name in (ref.display, *ref.aliases)}
    aliases = tuple(sorted(names - {canonical.display}))
    return dataclasses.replace(canonical, aliases=aliases)


def _merge_plugins(plugins: Iterable[PluginRef]) -> tuple[PluginRef, ...]:
    groups: dict[str, list[PluginRef]] = {}
    for ref in plugins:
        groups.setdefault(os.path.realpath(ref.path), []).append(ref)
    return tuple(min(group, key=lambda ref: ref.display) for group in groups.values())


def _entries(found: Discovery) -> list[_Entry]:
    skills: list[_Entry] = [(ref.display, "skill", ref) for ref in found.skills]
    plugins: list[_Entry] = [(ref.display, "plugin", ref) for ref in found.plugins]
    return sorted([*skills, *plugins], key=lambda entry: (entry[0], entry[1]))


def _lint_entries(
    entries: Sequence[_Entry], ctx: LintContext, plan: RunPlan
) -> tuple[tuple[SkillResult, ...], int]:
    """The results in order, and how many entries were left unlinted when the run deadline hit."""
    results: list[SkillResult] = []
    for index, (_, _, ref) in enumerate(entries):
        if plan.expired(ctx.clock):
            return tuple(results), len(entries) - index
        results.append(_lint_entry(ref, ctx, plan))
    return tuple(results), 0


def _lint_entry(ref: SkillRef | PluginRef, ctx: LintContext, plan: RunPlan) -> SkillResult:
    if isinstance(ref, PluginRef):
        return lint_plugin(ref, ctx, plan=plan)
    parsed = parse_skill(ref.path)
    return lint_skill(parsed, ctx, display=ref.display, aliases=ref.aliases, plan=plan)


def _report(
    ctx: LintContext,
    plan: RunPlan,
    found: Discovery,
    results: tuple[SkillResult, ...],
    omitted: int,
    total: int,
) -> LintReport:
    errors = sorted(
        (error for result in results for error in result.internal_errors),
        key=lambda error: (error.rule_id, error.file),
    )
    partial_run = found.partial or omitted > 0 or any(result.partial for result in results)
    return LintReport(
        tier=ctx.tier,
        targets=ctx.targets,
        generated_at=format_utc_seconds(plan.started_ms),
        coverage="partial" if partial_run else "complete",
        skills=results,
        internal_errors=tuple(errors),
        notes=_run_notes(found, results, omitted, total),
    )


def _run_notes(
    found: Discovery, results: Sequence[SkillResult], omitted: int, total: int
) -> tuple[str, ...]:
    notes = [*found.notes, *(note for result in results for note in result.notes)]
    long_lines = sum(result.long_lines for result in results)
    if long_lines:
        notes.append(
            f"{long_lines} line(s) over {MAX_REGEX_LINE_CHARS:,} characters were not read "
            "by the pattern rules"
        )
    ignored = sum(result.ignored_comments for result in results)
    if ignored:
        notes.append(f"{ignored} suppression comment(s) were ignored at tier always-on")
    if omitted:
        notes.append(
            f"the time budget of {LINT_TIME_BUDGET_S} s ended the run: "
            f"{omitted} of {total} folders were not linted"
        )
    return tuple(notes)


# --- events ------------------------------------------------------------------------------------


def _announce(report: LintReport, ctx: LintContext) -> None:
    for result in report.skills:
        if result.summary.gate == "fail":
            blocking = sorted({item.rule_id for item in result.findings if item.blocking})
            _emit(
                ctx,
                GATE_FAILED_EVENT,
                {"path": result.path, "tier": report.tier, "blocking": blocking},
            )
    totals = report.totals
    _emit(
        ctx,
        REPORT_READY_EVENT,
        {
            "schema": REPORT_SCHEMA,
            "ruleset_version": RULESET_VERSION,
            "generated_at": report.generated_at,
            "tier": report.tier,
            "targets": list(report.targets),
            "coverage": report.coverage,
            "skills": totals.skills,
            "gate_failed": totals.gate_failed,
            "errors": totals.errors,
            "warnings": totals.warnings,
            "infos": totals.infos,
            "internal_errors": len(report.internal_errors),
        },
    )


def _emit(ctx: LintContext, name: str, payload: Mapping[str, object]) -> None:
    for sink in ctx.sinks:
        sink.emit(name, payload)
