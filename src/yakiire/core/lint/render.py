"""The text of the lint commands (S01 4.1): the report, the rules table, one rule and the stages.

Each function returns a `RenderedText`: the lines for standard output and the notes for standard
error, each note already starting with `note: `. Nothing is printed here.

A finding is `<path>:<line>:<col>: <severity> <rule_id> <message>`, then ` [suppressed]` when a
comment silenced it, or ` [blocking at <tier>]` when it is a warn that blocks (the tier of the
run), and a second line `  hint: ...` when it has a hint. The last line counts the whole run:
`N skill(s), E error(s), W warning(s), I info(s); blocking B; gate PASS|FAIL (tier T)`, with
`, P plugin(s)` after the skills when a plugin root was checked. `max_findings` cuts the findings
that are printed and nothing else; the note that says so goes with the other notes.

Every path, message, hint, name, rule id and note that the author of a skill can influence goes
through `printable`, so no control code, override or newline reaches the terminal; the notes of
the run and the internal errors are escaped once more here, because the names inside them were
not all escaped where they were made. The prose of the catalog (title, rationale, examples, fix,
citations) is ours and is printed as written: a test holds that it needs no escape, and escaping it
would double the backslash of a Windows path in an example. Standard library plus the models.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from yakiire.core.lint.models import Finding, InternalError, LintReport, RuleSpec
from yakiire.core.lint.report import StageEntry
from yakiire.core.skillfmt.constants import (
    MAX_BODY_TOKENS,
    MAX_SKILL_LINES_EXCLUSIVE,
    STAGE1_TARGET_TOKENS,
    Tier,
)
from yakiire.core.skillfmt.models import Stage1Report, Stage2Report
from yakiire.core.terminal import printable

NOTE_PREFIX: Final = "note: "
HINT_PREFIX: Final = "  hint: "
SUPPRESSED_MARK: Final = " [suppressed]"
NO_VALUE: Final = "-"
COLUMN_GAP: Final = "  "
TABLE_HEADER: Final = ("ID", "SEVERITY", "BLOCKS-AT", "TAGS", "TITLE")
_PADDED_COLUMNS: Final = 4  # every column but the title, which is last and never padded


@dataclass(frozen=True, slots=True)
class RenderedText:
    """What a command prints: `lines` for standard output (no newline at their ends) and `notes`
    for standard error."""

    lines: tuple[str, ...]
    notes: tuple[str, ...] = ()

    @property
    def stdout(self) -> str:
        return "\n".join(self.lines)


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _joined(items: Sequence[str], separator: str) -> str:
    return separator.join(items) or NO_VALUE


# --- the report --------------------------------------------------------------------------------


def render_report(report: LintReport, *, max_findings: int) -> RenderedText:
    """The findings (at most `max_findings` of them, in report order) and the summary line, with
    the notes of the run, its internal errors and, when findings were left out, the cut note."""
    if max_findings < 0:
        raise ValueError(f"max_findings must not be negative, got {max_findings}")
    findings = [item for result in report.skills for item in result.findings]
    lines = [text for item in findings[:max_findings] for text in _finding_lines(item, report.tier)]
    lines.append(_summary_line(report))
    notes = list(render_notes(report))
    if len(findings) > max_findings:
        notes.append(
            f"{NOTE_PREFIX}showing the first {max_findings} of {len(findings)} findings "
            f"(--max-findings {max_findings}); the summary counts all of them"
        )
    return RenderedText(tuple(lines), tuple(notes))


def render_notes(report: LintReport) -> tuple[str, ...]:
    """The notes of the run, then one note per internal error: what goes to standard error
    whatever the format of the report."""
    return (
        *(NOTE_PREFIX + printable(text) for text in report.notes),
        *(_internal_note(error) for error in report.internal_errors),
    )


def _finding_lines(item: Finding, tier: Tier) -> tuple[str, ...]:
    head = (
        f"{printable(item.file)}:{item.line}:{item.col}: {item.severity} "
        f"{printable(item.rule_id)} {printable(item.message)}{_mark(item, tier)}"
    )
    if item.hint is None:
        return (head,)
    return (head, HINT_PREFIX + printable(item.hint))


def _mark(item: Finding, tier: Tier) -> str:
    if item.suppressed:
        return SUPPRESSED_MARK
    if item.blocking and item.severity == "warn":
        return f" [blocking at {tier}]"
    return ""


def _internal_note(error: InternalError) -> str:
    return (
        f"{NOTE_PREFIX}rule {printable(error.rule_id)} failed on {printable(error.file)}: "
        f"{printable(error.exception)}"
    )


def _summary_line(report: LintReport) -> str:
    totals = report.totals
    plugins = sum(item.scope == "plugin" for item in report.skills)
    counts = [_count(totals.skills - plugins, "skill")]
    if plugins:
        counts.append(_count(plugins, "plugin"))
    counts += [
        _count(totals.errors, "error"),
        _count(totals.warnings, "warning"),
        _count(totals.infos, "info"),
    ]
    blocking = sum(item.summary.blocking for item in report.skills)
    gate = "FAIL" if totals.gate_failed else "PASS"
    return f"{', '.join(counts)}; blocking {blocking}; gate {gate} (tier {report.tier})"


# --- the rules ---------------------------------------------------------------------------------


def render_rules(specs: Sequence[RuleSpec]) -> RenderedText:
    """The header and one row per rule, in the order given."""
    rows = [
        (
            item.id,
            item.severity,
            item.blocking_at or NO_VALUE,
            _joined(item.tags, ","),
            item.title,
        )
        for item in specs
    ]
    table = [TABLE_HEADER, *rows]
    widths = [max(len(row[column]) for row in table) for column in range(_PADDED_COLUMNS)]
    return RenderedText(tuple(_table_line(row, widths) for row in table))


def _table_line(row: tuple[str, ...], widths: Sequence[int]) -> str:
    cells = [cell.ljust(width) for cell, width in zip(row, widths, strict=False)]
    return COLUMN_GAP.join([*cells, row[_PADDED_COLUMNS]]).rstrip()


def render_explain(item: RuleSpec) -> RenderedText:
    """What `lint explain` prints for one rule."""
    lines = [
        f"{item.id}  {item.title}",
        f"severity: {item.severity}",
        f"blocks at: {item.blocking_at or NO_VALUE}",
        f"tags: {_joined(item.tags, ', ')}",
        f"scope: {item.scope}",
    ]
    if item.severity_by_target:
        by_target = ", ".join(
            f"{target} {level}" for target, level in item.severity_by_target.items()
        )
        lines.append(f"severity by target: {by_target}")
    lines += [
        f"rationale: {item.rationale}",
        f"fail example: {item.example_fail}",
        f"pass example: {item.example_pass}",
        f"fix: {item.fix}",
        f"citations: {_joined(item.citations, ', ')}",
    ]
    return RenderedText(tuple(lines))


# --- the stages --------------------------------------------------------------------------------


def render_stages(items: Sequence[StageEntry]) -> RenderedText:
    """One line per skill: its name, then the three stages of its loading."""
    return RenderedText(tuple(_stage_line(item) for item in items))


def _stage_line(item: StageEntry) -> str:
    stages = item.stages
    parts = [
        printable(item.name),
        _stage1(stages.stage1),
        _stage2(stages.stage2),
        f"stage3 {_count(len(stages.stage3.files), 'file')}",
    ]
    return COLUMN_GAP.join(parts)


def _stage1(stage: Stage1Report | None) -> str:
    if stage is None:
        return "stage1 n/a"
    disabled = "; model invocation disabled" if stage.effective_tokens < stage.tokens else ""
    return (
        f"stage1 {stage.effective_tokens} tok "
        f"({stage.listing_text_bytes} B; target {STAGE1_TARGET_TOKENS}{disabled})"
    )


def _stage2(stage: Stage2Report | None) -> str:
    if stage is None:
        return "stage2 n/a"
    return (
        f"stage2 {stage.file_lines} lines / {stage.body_tokens} body tok "
        f"(limit < {MAX_SKILL_LINES_EXCLUSIVE} lines, {MAX_BODY_TOKENS} tok)"
    )
