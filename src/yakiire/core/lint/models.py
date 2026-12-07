"""The values of the lint engine: findings, rule specs, rules, results, the report and the context.

They are frozen, slotted dataclasses; the ones that hold a mapping compare by identity (`eq=False`:
the generated hash of a mapping field would fail) and freeze what they are given, so a caller that
keeps its own dict cannot change a value afterwards. Each knows its own JSON shape, which is the
report shape of S01 4.2 with its key order; the fields that only the engine and the command line
read (the suppression span, the notes, the long-line count) are never serialised.

A rule is a `RuleSpec` (what `lint rules` prints) plus a check: a function of the facts of one
skill, or of one plugin root, and the context of the run. Importing this module loads no YAML or
Markdown library.
"""

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Final, Literal

from yakiire.core.clock import Clock, SystemClock
from yakiire.core.events import EventSink
from yakiire.core.redact import redact_text
from yakiire.core.skillfmt.constants import (
    DISCOVERY_ENTRY_CAP,
    RULESET_VERSION,
    SEVERITIES,
    TARGETS,
    TIERS,
    Severity,
    Target,
    Tier,
)
from yakiire.core.skillfmt.errors import UsageError
from yakiire.core.skillfmt.models import ParsedSkill, StageReport, deep_freeze
from yakiire.core.skillfmt.tree import ReadBudget, SkillTree

REPORT_SCHEMA: Final = "yakiire.lint-report/1"
DEFAULT_TARGETS: Final[tuple[Target, ...]] = ("claude-code", "agent-skills")
DEFAULT_SOURCE: Final = "yakiire"

type Scope = Literal["skill", "plugin", "both"]
type ResultScope = Literal["skill", "plugin"]
type Needs = Literal["none", "text", "fm", "body"]
type Status = Literal["pass", "fail", "n/a", "skipped"]
type Gate = Literal["pass", "fail"]
type Coverage = Literal["complete", "partial"]

SCOPES: Final[tuple[Scope, ...]] = ("skill", "plugin", "both")
NEEDS: Final[tuple[Needs, ...]] = ("none", "text", "fm", "body")
_RULE_ID_RE: Final = re.compile(r"SK-[A-Z]+-[0-9]{3}")


class RuleSkipped(Exception):
    """Raised by a check that cannot give a verdict on this input: the rule shows as `skipped`
    in the result, with no internal error (the input is odd, the rule is not broken)."""


class NotApplicable(Exception):
    """Raised by a check that does not apply to this input: the rule shows as `n/a`."""


# --- plain JSON values -------------------------------------------------------------------------


def thaw(value: object) -> object:
    """A plain JSON value for `value`: mappings as dicts, tuples and sets as lists (sets sorted)."""
    if isinstance(value, Mapping):
        return {key: thaw(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [thaw(item) for item in value]
    if isinstance(value, set | frozenset):
        return [thaw(item) for item in _ordered(value)]
    return value


def _ordered(items: set[object] | frozenset[object]) -> Sequence[object]:
    """The items in a stable order: texts as texts, numbers as numbers, anything else by `repr`."""
    texts = [item for item in items if isinstance(item, str)]
    if len(texts) == len(items):
        return sorted(texts)
    numbers = [item for item in items if isinstance(item, int | float)]
    if len(numbers) == len(items):
        return sorted(numbers)
    return sorted(items, key=repr)


def _require_position(line: int, col: int) -> None:
    if line < 1 or col < 1:
        raise ValueError(f"line and col are 1-based, got {line}:{col}")


# --- findings ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, eq=False)
class Finding:
    """One problem a rule found, at `file:line:col` (1-based).

    `file` is relative to the skill folder as a rule writes it; the engine turns it into the shown
    path. `span` is the inclusive line range of the step the finding belongs to, used only to
    find the comment that suppresses it. `blocking` and `suppressed` are set by the engine.
    """

    rule_id: str
    severity: Severity
    message: str
    file: str
    line: int
    col: int
    hint: str | None = None
    data: Mapping[str, object] = field(default_factory=dict)
    blocking: bool = False
    suppressed: bool = False
    source: str = DEFAULT_SOURCE
    span: tuple[int, int] | None = None

    def __post_init__(self) -> None:
        _require_position(self.line, self.col)
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}, got {self.severity!r}")
        if self.span is not None and not 1 <= self.span[0] <= self.span[1]:
            raise ValueError(f"span must be a forward range of lines, got {self.span}")
        object.__setattr__(self, "data", deep_freeze(self.data))

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "blocking": self.blocking,
            "suppressed": self.suppressed,
            "source": self.source,
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "message": self.message,
            "hint": self.hint,
            "data": thaw(self.data),
        }


# --- rules -------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, eq=False)
class RuleSpec:
    """What is said about a rule: its id, default severity, the tier a warn starts to block at,
    its tags, scope and the prose `lint explain` prints. The two examples are one line each."""

    id: str
    title: str
    severity: Severity
    blocking_at: Tier | None
    tags: tuple[str, ...]
    severity_by_target: Mapping[Target, Severity]
    scope: Scope
    rationale: str
    fix: str
    citations: tuple[str, ...]
    example_fail: str
    example_pass: str

    def __post_init__(self) -> None:
        if _RULE_ID_RE.fullmatch(self.id) is None:
            raise ValueError(f"a rule id looks like SK-FAMILY-001, got {self.id!r}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"{self.id}: severity must be one of {SEVERITIES}")
        if self.blocking_at is not None and self.blocking_at not in TIERS:
            raise ValueError(f"{self.id}: blocking_at must be None or one of {TIERS}")
        if self.scope not in SCOPES:
            raise ValueError(f"{self.id}: scope must be one of {SCOPES}")
        for target, severity in self.severity_by_target.items():
            if target not in TARGETS or severity not in SEVERITIES:
                raise ValueError(f"{self.id}: severity_by_target has {target!r}: {severity!r}")
        frozen_by_target = MappingProxyType(dict(self.severity_by_target))
        object.__setattr__(self, "severity_by_target", frozen_by_target)

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "blocking_at": self.blocking_at,
            "tags": list(self.tags),
            "severity_by_target": dict(self.severity_by_target),
            "scope": self.scope,
            "rationale": self.rationale,
            "fix": self.fix,
            "citations": list(self.citations),
        }


@dataclass(frozen=True, slots=True, eq=False)
class SkillFacts:
    """What a skill rule is given: the parsed file, the folder listing, the three stages, the
    path the report shows and the read budget the stage readers spent (a rule that reads more
    files charges the same budget)."""

    parsed: ParsedSkill
    tree: SkillTree
    stages: StageReport
    display: str
    budget: ReadBudget


@dataclass(frozen=True, slots=True, eq=False)
class PluginFacts:
    """What a plugin rule is given: the root, its shown path and the manifest
    (`.claude-plugin/plugin.json`), or None with `manifest_error` saying why it is not usable:
    missing, too_large, unreadable, unsafe, not_json or not_object."""

    root: Path
    display: str
    manifest: Mapping[str, object] | None
    manifest_error: str | None


type SkillCheck = Callable[[SkillFacts, LintContext], Iterable[Finding]]
type PluginCheck = Callable[[PluginFacts, LintContext], Iterable[Finding]]


@dataclass(frozen=True, slots=True)
class Rule:
    """A rule of scope `skill` or `both`. `needs` keeps the check away from a skill that lacks its
    input: `text` (a file that decoded), `fm` (a frontmatter that loaded) or `body` (a body that
    was located); the rule then shows as `skipped`. A rule of scope `both` also has a
    `plugin_check`, run once per plugin root."""

    spec: RuleSpec
    check: SkillCheck
    needs: Needs = "none"
    plugin_check: PluginCheck | None = None

    def __post_init__(self) -> None:
        if self.spec.scope == "plugin":
            raise ValueError(f"{self.spec.id}: a skill rule needs scope skill or both")
        if self.needs not in NEEDS:
            raise ValueError(f"{self.spec.id}: needs must be one of {NEEDS}, got {self.needs!r}")
        if (self.spec.scope == "both") != (self.plugin_check is not None):
            raise ValueError(f"{self.spec.id}: exactly the rules of scope both have a plugin_check")


@dataclass(frozen=True, slots=True)
class PluginRule:
    """A rule of scope `plugin`."""

    spec: RuleSpec
    check: PluginCheck

    def __post_init__(self) -> None:
        if self.spec.scope != "plugin":
            raise ValueError(f"{self.spec.id}: a plugin rule needs scope plugin")


type AnyRule = Rule | PluginRule


# --- results -----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, eq=False)
class RuleOutcome:
    """One rule's verdict on one skill: `pass` or `fail` when it ran, `n/a` when it was
    deselected or does not apply, `skipped` when it could not give a verdict."""

    spec: RuleSpec
    status: Status
    findings: tuple[Finding, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.spec.id,
            "status": self.status,
            "finding_count": sum(not item.suppressed for item in self.findings),
        }


@dataclass(frozen=True, slots=True)
class Summary:
    """The counts of one result. The counts of findings leave out the suppressed ones, which are
    counted apart; `nonblocking_pass_ratio` is 1.0 when there is nothing to count (D-S01-24)."""

    errors: int
    warnings: int
    infos: int
    blocking: int
    suppressed: int
    gate: Gate
    rules_applicable: int
    rules_passed: int
    nonblocking_applicable: int
    nonblocking_passed: int
    nonblocking_pass_ratio: float

    def to_dict(self) -> dict[str, object]:
        return {
            "errors": self.errors,
            "warnings": self.warnings,
            "infos": self.infos,
            "blocking": self.blocking,
            "suppressed": self.suppressed,
            "gate": self.gate,
            "rules_applicable": self.rules_applicable,
            "rules_passed": self.rules_passed,
            "nonblocking_applicable": self.nonblocking_applicable,
            "nonblocking_passed": self.nonblocking_passed,
            "nonblocking_pass_ratio": self.nonblocking_pass_ratio,
        }


@dataclass(frozen=True, slots=True)
class InternalError:
    """A rule that raised: its id, the file it was running on and `Type: message` (cut and shown
    safely). The run goes on without it and the coverage is partial."""

    rule_id: str
    file: str
    exception: str

    def to_dict(self) -> dict[str, object]:
        return {"rule_id": self.rule_id, "file": self.file, "exception": self.exception}


@dataclass(frozen=True, slots=True, eq=False)
class SkillResult:
    """The verdict on one skill folder or one plugin root.

    `outcomes` has one row per rule of the scope in id order; `findings` is every finding of the
    result sorted by file, line, column and rule. `internal_errors`, `notes`, `partial`,
    `long_lines` and `ignored_comments` are for the engine and the command line, not the JSON.
    """

    path: str
    scope: ResultScope
    name: str | None
    skill_sha256: str | None
    aliases: tuple[str, ...]
    stages: StageReport | None
    outcomes: tuple[RuleOutcome, ...]
    findings: tuple[Finding, ...]
    summary: Summary
    internal_errors: tuple[InternalError, ...] = ()
    notes: tuple[str, ...] = ()
    partial: bool = False
    long_lines: int = 0
    ignored_comments: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "scope": self.scope,
            "name": self.name,
            "skill_sha256": self.skill_sha256,
            "aliases": list(self.aliases),
            "stages": None if self.stages is None else self.stages.to_dict(),
            "checks": [item.to_dict() for item in self.outcomes if item.status != "pass"],
            "findings": [item.to_dict() for item in self.findings],
            "summary": self.summary.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class Totals:
    skills: int
    gate_failed: int
    errors: int
    warnings: int
    infos: int

    def to_dict(self) -> dict[str, object]:
        return {
            "skills": self.skills,
            "gate_failed": self.gate_failed,
            "errors": self.errors,
            "warnings": self.warnings,
            "infos": self.infos,
        }


@dataclass(frozen=True, slots=True, eq=False)
class LintReport:
    """A whole run. `coverage` is `partial` when a limit was hit or a rule failed to run; `notes`
    are the lines the command line prints to stderr and are not part of the JSON."""

    tier: Tier
    targets: tuple[Target, ...]
    generated_at: str
    coverage: Coverage
    skills: tuple[SkillResult, ...]
    internal_errors: tuple[InternalError, ...]
    claude_version: str | None = None
    notes: tuple[str, ...] = ()

    @property
    def totals(self) -> Totals:
        return Totals(
            skills=len(self.skills),
            gate_failed=sum(item.summary.gate == "fail" for item in self.skills),
            errors=sum(item.summary.errors for item in self.skills),
            warnings=sum(item.summary.warnings for item in self.skills),
            infos=sum(item.summary.infos for item in self.skills),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": REPORT_SCHEMA,
            "ruleset_version": RULESET_VERSION,
            "generated_at": self.generated_at,
            "tier": self.tier,
            "targets": list(self.targets),
            "coverage": self.coverage,
            "claude_version": self.claude_version,
            "skills": [item.to_dict() for item in self.skills],
            "totals": self.totals.to_dict(),
            "internal_errors": [item.to_dict() for item in self.internal_errors],
        }


# --- the context -------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, eq=False)
class LintContext:
    """What a run is told: the tier of the gate, the targets, which rules to run, and the
    collaborators (the clock, the event sinks, the redactor). `cwd` is where shown paths start;
    `extra_rules` are rules of this run only, on top of the registry."""

    tier: Tier = "domain"
    targets: tuple[Target, ...] = DEFAULT_TARGETS
    select: tuple[str, ...] = ()
    ignore: tuple[str, ...] = ()
    claude_validate: bool = False
    claude_bin: str | None = None
    clock: Clock = field(default_factory=SystemClock)
    extra_rules: tuple[AnyRule, ...] = ()
    sinks: tuple[EventSink, ...] = ()
    cwd: Path = field(default_factory=Path.cwd)
    entry_cap: int = DISCOVERY_ENTRY_CAP
    redactor: Callable[[str], str] = redact_text

    def __post_init__(self) -> None:
        if self.tier not in TIERS:
            raise UsageError(f"unknown tier {self.tier!r}; use one of {', '.join(TIERS)}")
        if not self.targets or any(target not in TARGETS for target in self.targets):
            raise UsageError(f"targets must be one or more of {', '.join(TARGETS)}")
        if self.entry_cap < 0:
            raise UsageError(f"entry_cap must not be negative, got {self.entry_cap}")
