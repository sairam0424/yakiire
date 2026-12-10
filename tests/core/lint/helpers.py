"""Synthetic rules, a stepping clock and small builders for the engine tests.

The engine tests run on a registry of invented rules (ids `SK-TST-nnn`), not on the 46 real ones,
so the numbers they assert come from the rule model alone and stay true as real rules are added.
`context` selects the `SK-TST` family when it is given rules, so a real rule that exists later is
deselected (`n/a`) and never changes a count.

The tests of the real rules (`test_rules_*.py`) start from the same skill: `copy_skill` copies the
`checking-api-health` fixture, which passes every rule at every tier, `edit_frontmatter` and
`write_file` change the copy, and `lint_folder` runs chosen rules of the registry on it. A rule
that is given a single input is called through `facts_of` (a skill made from text) or `facts_for`
(a parsed skill that a test built by hand).
"""

import dataclasses
import json
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Final

from tests.support.trees import copy_fixture, write_tree
from yakiire.core.clock import Clock, FixedClock
from yakiire.core.events import EventSink
from yakiire.core.lint.engine import lint_skill
from yakiire.core.lint.models import (
    DEFAULT_TARGETS,
    AnyRule,
    Finding,
    LintContext,
    Needs,
    PluginCheck,
    PluginFacts,
    PluginRule,
    Rule,
    RuleOutcome,
    RuleSpec,
    Scope,
    SkillCheck,
    SkillFacts,
    SkillResult,
)
from yakiire.core.skillfmt.constants import Severity, Target, Tier
from yakiire.core.skillfmt.models import ParsedSkill
from yakiire.core.skillfmt.parser import SKILL_MD, parse_skill, parse_text
from yakiire.core.skillfmt.stages import stage_report
from yakiire.core.skillfmt.tree import ReadBudget, SkillTree

FAMILY: Final = "SK-TST"
CLOCK_START_MS: Final = 1_795_000_000_000

GOOD_SKILL: Final = (
    "---\n"
    "name: demo\n"
    "description: Use when the user asks for a demo.\n"
    "---\n"
    "\n"
    "# Demo\n"
    "\n"
    "1. Run the demo.\n"
)


class StepClock:
    """A clock that stands still until a test moves it, so a deadline is tested without waiting."""

    def __init__(self, ms: int = CLOCK_START_MS) -> None:
        self.ms = ms
        self.reads = 0

    def now_ms(self) -> int:
        self.reads += 1
        return self.ms

    def advance(self, ms: int) -> None:
        self.ms += ms


def rule_id(number: int) -> str:
    return f"{FAMILY}-{number:03d}"


def spec(
    identifier: str,
    severity: Severity = "warn",
    blocking_at: Tier | None = None,
    *,
    scope: Scope = "skill",
    by_target: Mapping[Target, Severity] | None = None,
    tags: tuple[str, ...] = ("@ours",),
) -> RuleSpec:
    return RuleSpec(
        id=identifier,
        title=f"synthetic rule {identifier}",
        severity=severity,
        blocking_at=blocking_at,
        tags=tags,
        severity_by_target={} if by_target is None else by_target,
        scope=scope,
        rationale="An invented rule for a test.",
        fix="Nothing to fix.",
        citations=("OWN:test",),
        example_fail="a failing example",
        example_pass="a passing example",
    )


def finding(
    identifier: str,
    severity: Severity = "warn",
    *,
    file: str = "SKILL.md",
    line: int = 1,
    col: int = 1,
    reason: str = "synthetic",
    span: tuple[int, int] | None = None,
    message: str = "a synthetic finding",
) -> Finding:
    return Finding(
        rule_id=identifier,
        severity=severity,
        message=message,
        file=file,
        line=line,
        col=col,
        data={"reason": reason},
        span=span,
    )


def emits(findings: Sequence[Finding]) -> SkillCheck:
    """A check that returns the same findings every time (the ones given when it was made)."""
    kept = tuple(findings)

    def check(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        return kept

    return check


def rule(
    identifier: str,
    severity: Severity = "warn",
    blocking_at: Tier | None = None,
    *,
    findings: Sequence[Finding] = (),
    check: SkillCheck | None = None,
    needs: Needs = "none",
    by_target: Mapping[Target, Severity] | None = None,
) -> Rule:
    """A skill rule that returns `findings` (or runs `check`)."""
    chosen = check if check is not None else emits(findings)
    return Rule(
        spec=spec(identifier, severity, blocking_at, by_target=by_target),
        check=chosen,
        needs=needs,
    )


def plugin_rule(
    identifier: str,
    severity: Severity = "warn",
    *,
    check: PluginCheck | None = None,
) -> PluginRule:
    def silent_plugin(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
        return ()

    return PluginRule(
        spec=spec(identifier, severity, None, scope="plugin"),
        check=check if check is not None else silent_plugin,
    )


def both_rule(
    identifier: str,
    severity: Severity,
    *,
    skill: SkillCheck,
    plugin: PluginCheck,
) -> Rule:
    return Rule(
        spec=spec(identifier, severity, None, scope="both"),
        check=skill,
        plugin_check=plugin,
    )


def context(
    *rules: AnyRule,
    tier: Tier = "domain",
    clock: Clock | None = None,
    cwd: Path | None = None,
    select: tuple[str, ...] | None = None,
    ignore: tuple[str, ...] = (),
    targets: tuple[Target, ...] = ("claude-code", "agent-skills"),
    sinks: tuple[EventSink, ...] = (),
    claude_validate: bool = False,
    entry_cap: int = 500,
) -> LintContext:
    """A context that runs only the given synthetic rules (the whole `SK-TST` family is selected
    when there are any; with none given there is no family to name, and nothing is selected)."""
    chosen = select if select is not None else ((FAMILY,) if rules else ())
    return LintContext(
        tier=tier,
        targets=targets,
        select=chosen,
        ignore=ignore,
        claude_validate=claude_validate,
        clock=clock if clock is not None else FixedClock(CLOCK_START_MS),
        extra_rules=rules,
        sinks=sinks,
        cwd=cwd if cwd is not None else Path("/"),
        entry_cap=entry_cap,
    )


def parsed(text: str = GOOD_SKILL, *, dir_name: str = "demo") -> ParsedSkill:
    return parse_text(text, dir_name=dir_name)


def write_files(root: Path, files: Mapping[str, str | bytes]) -> Path:
    """`write_tree` that also takes text (written as UTF-8)."""
    return write_tree(
        root,
        {name: data.encode() if isinstance(data, str) else data for name, data in files.items()},
    )


def check_of(result: SkillResult, identifier: str) -> RuleOutcome:
    """The outcome of one rule in a result."""
    (outcome,) = [item for item in result.outcomes if item.spec.id == identifier]
    return outcome


def statuses(result: SkillResult) -> Mapping[str, str]:
    """Rule id -> status for the synthetic family only."""
    return {
        item.spec.id: item.status for item in result.outcomes if item.spec.id.startswith(FAMILY)
    }


# --- the real rules on a copy of the fixture ---------------------------------------------------

FIXTURE_SKILL: Final = "checking-api-health"
FIXTURE_PATH: Final = f"skills/{FIXTURE_SKILL}"
FRONTMATTER_DELIMITER: Final = "---"
DEMO_BODY: Final = "\n# Demo\n\n1. Run the demo.\n"
EMPTY_TREE: Final = SkillTree(files=(), dirs=(), symlinks=(), special=(), truncated=False)
_DEMO: Final = parse_text(GOOD_SKILL, dir_name="demo")

type Shape = tuple[str, str, str, int, int, str | None, dict[str, object]]


def copy_skill(parent: Path, name: str = FIXTURE_SKILL) -> Path:
    """A copy of the `checking-api-health` fixture at `parent/name`; a folder with another name
    gets that name as its `name` too, so that nothing but the change under test differs."""
    root = copy_fixture(FIXTURE_PATH, parent / name)
    if name != FIXTURE_SKILL:
        edit_frontmatter(root, {"name": name})
    return root


def edit_frontmatter(root: Path, changes: Mapping[str, str | None]) -> Path:
    """Set top-level keys of the frontmatter of `root/SKILL.md`. A value is the YAML text that
    follows `key: ` (so `'"Helps."'` is a quoted string and `"[a, b]"` a list); None removes the
    key; a key that is not there yet is added at the end of the block. Returns the file."""
    path = root / SKILL_MD
    lines = path.read_text(encoding="utf-8").split("\n")
    closing = lines.index(FRONTMATTER_DELIMITER, 1)
    block = lines[1:closing]
    for key, value in changes.items():
        block = _with_key(block, key, value)
    path.write_text("\n".join([lines[0], *block, *lines[closing:]]), encoding="utf-8")
    return path


def _with_key(block: list[str], key: str, value: str | None) -> list[str]:
    prefix = f"{key}:"
    found = next((index for index, line in enumerate(block) if line.startswith(prefix)), None)
    written = [] if value is None else [f"{key}: {value}"]
    if found is None:
        return [*block, *written]
    return [*block[:found], *written, *block[found + 1 :]]


def write_file(root: Path, rel: str, text: str) -> Path:
    """Write `text` as UTF-8 to `root/rel` (a forward-slash path) and return the file."""
    write_tree(root, {rel: text.encode()})
    return root.joinpath(*rel.split("/"))


def skill_text(frontmatter: str, body: str = DEMO_BODY) -> str:
    """A whole SKILL.md: the `frontmatter` lines between the two delimiters, then `body`."""
    return f"{FRONTMATTER_DELIMITER}\n{frontmatter}\n{FRONTMATTER_DELIMITER}\n{body}"


def facts_for(skill: ParsedSkill, tree: SkillTree = EMPTY_TREE) -> SkillFacts:
    """The facts a rule is given for `skill` and its listing `tree` (no folder, so no stage 3)."""
    return SkillFacts(skill, tree, stage_report(skill, tree), skill.dir_name, ReadBudget())


def facts_of(text: str, *, dir_name: str = "demo", tree: SkillTree = EMPTY_TREE) -> SkillFacts:
    """The facts for the skill that `text` (a whole SKILL.md) describes."""
    return facts_for(parse_text(text, dir_name=dir_name), tree)


def facts_with_frontmatter(values: Mapping[str, object], *, dir_name: str = "demo") -> SkillFacts:
    """The facts for a skill whose frontmatter is `values` as given (no YAML is read), so that a
    value no short file could hold (a thousand handlers) can be tried."""
    skill = dataclasses.replace(_DEMO, frontmatter=values, dir_name=dir_name)
    return facts_for(skill)


def _without_internal_errors(result: SkillResult) -> SkillResult:
    """`result`, after a check that no rule failed to run: a rule of the registry that raises (or
    returns what is not findings) is a bug of the rule, whatever the file holds."""
    assert result.internal_errors == (), result.internal_errors
    return result


def lint_folder(
    root: Path,
    *select: str,
    tier: Tier = "domain",
    targets: tuple[Target, ...] = DEFAULT_TARGETS,
) -> SkillResult:
    """The result of the rules `select` names (ids, prefixes or tags of the registry) on `root`."""
    ctx = context(select=select, tier=tier, targets=targets)
    return _without_internal_errors(lint_skill(parse_skill(root), ctx, display="skill"))


def lint_text(
    text: str,
    *select: str,
    dir_name: str = "demo",
    tier: Tier = "domain",
    targets: tuple[Target, ...] = DEFAULT_TARGETS,
) -> SkillResult:
    """The result of the rules `select` names on the skill that `text` describes."""
    ctx = context(select=select, tier=tier, targets=targets)
    skill = parse_text(text, dir_name=dir_name)
    return _without_internal_errors(lint_skill(skill, ctx, display="skill"))


def lint_description(
    value: str,
    *select: str,
    extra: str = "",
    tier: Tier = "domain",
    targets: tuple[Target, ...] = DEFAULT_TARGETS,
) -> SkillResult:
    """The rules `select` (the DESC rules by default) on a skill whose description is `value`;
    `extra` adds frontmatter lines."""
    block = f"name: demo\ndescription: {json.dumps(value)}" + (f"\n{extra}" if extra else "")
    return lint_text(skill_text(block), *(select or ("SK-DESC",)), tier=tier, targets=targets)


def shape(item: Finding) -> Shape:
    """Everything a test pins of a finding: rule, severity, message, line, column, hint, data."""
    return (
        item.rule_id,
        item.severity,
        item.message,
        item.line,
        item.col,
        item.hint,
        dict(item.data),
    )


def verdicts(result: SkillResult) -> list[tuple[str, str, object]]:
    """(rule id, severity, data.reason) of every finding of the result, in report order."""
    return [(item.rule_id, item.severity, item.data.get("reason")) for item in result.findings]


def ran_statuses(result: SkillResult) -> dict[str, str]:
    """Rule id -> status of the rules the run selected (the rules it did not select are n/a)."""
    return {item.spec.id: item.status for item in result.outcomes if item.status != "n/a"}
