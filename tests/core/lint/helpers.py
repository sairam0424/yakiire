"""Synthetic rules, a stepping clock and small builders for the engine tests.

The engine tests run on a registry of invented rules (ids `SK-TST-nnn`), not on the 46 real ones,
so the numbers they assert come from the rule model alone and stay true as real rules are added.
`context` selects the `SK-TST` family when it is given rules, so a real rule that exists later is
deselected (`n/a`) and never changes a count.
"""

from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Final

from tests.support.trees import write_tree
from yakiire.core.clock import Clock, FixedClock
from yakiire.core.events import EventSink
from yakiire.core.lint.models import (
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
from yakiire.core.skillfmt.parser import parse_text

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
