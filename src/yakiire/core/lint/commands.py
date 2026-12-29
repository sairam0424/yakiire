"""What each `lint` command does, apart from its Typer declaration (`cli_lint.py`).

`run_check` is the whole of `lint check`: the settings (the flags win over `yakiire-lint.toml`),
the run, the optional `claude plugin validate` facts, the exit code, the report on standard output
or in the `--output` file, and the optional record of the run. It prints the report and the notes
itself and returns the exit code; a usage error is raised (a `YakiireError` the caller turns into
`error: ...` on standard error). `run_rules`, `run_explain` and `run_stages` are the same for the
other three commands.

Standard output holds the report or the table and nothing else; every note goes to standard
error, each starting with `note: `. This module is imported only when a command runs, so that
`import yakiire.cli` never loads the engine. It reads untrusted files only through the engine,
the parser and `safeio`, and writes only through `safeio` (`--output`) and the store (`--record`).
"""

import contextlib
import dataclasses
import os
import sqlite3
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import typer

from yakiire.cli_common import OutputFormat
from yakiire.core.clock import format_utc_seconds
from yakiire.core.config import db_path
from yakiire.core.db import open_db
from yakiire.core.lint.config import CONFIG_FILE_NAME, LintConfig, load_config
from yakiire.core.lint.engine import NOTHING_FOUND, lint_paths
from yakiire.core.lint.gate import FailOn, exit_code
from yakiire.core.lint.models import DEFAULT_TARGETS, LintContext, LintReport, SkillResult
from yakiire.core.lint.registry import IGNORE_TIER, list_rules
from yakiire.core.lint.render import (
    NOTE_PREFIX,
    render_explain,
    render_notes,
    render_report,
    render_rules,
    render_stages,
)
from yakiire.core.lint.report import StageEntry, report_to_json, rules_to_json, stages_to_json
from yakiire.core.lint.rules.fields import shown
from yakiire.core.lint.store import RecordError, record_report
from yakiire.core.redact_quoted import redact_quoted
from yakiire.core.safeio import write_private_file
from yakiire.core.skillfmt.constants import DISCOVERY_ENTRY_CAP, Target, Tier
from yakiire.core.skillfmt.discovery import discover_skills
from yakiire.core.skillfmt.errors import UsageError
from yakiire.core.skillfmt.models import SkillRef
from yakiire.core.skillfmt.parser import parse_skill
from yakiire.core.skillfmt.stages import stage_report
from yakiire.core.terminal import printable

DEFAULT_TIER: Final[Tier] = "domain"
EXT_RULE_ID: Final = "SK-EXT-001"
SCAN_RULE_PREFIX: Final = "SCAN-"

_NO_PLUGIN_NOTE: Final = (
    "--claude-validate checks plugin roots only, and no plugin root was found under the given "
    "paths; claude was not run"
)
_SKIPPED_NOTE: Final = "claude plugin validate gave no usable answer, so SK-EXT-001 was skipped"


@dataclass(frozen=True, slots=True)
class CheckOptions:
    """The command line of `lint check`, with the choices already made into the values the engine
    takes. `tier` is None and `targets` empty when the flag was not given."""

    paths: tuple[Path, ...]
    tier: Tier | None
    targets: tuple[Target, ...]
    select: tuple[str, ...]
    ignore: tuple[str, ...]
    fmt: OutputFormat
    output: Path | None
    fail_on: FailOn
    claude_validate: bool
    record: bool
    home: Path | None
    config: Path | None
    max_findings: int


@dataclass(frozen=True, slots=True)
class Settings:
    """What the run is told after the flags and the config file are put together; `notes` say
    what was left out."""

    tier: Tier
    targets: tuple[Target, ...]
    ignore: tuple[str, ...]
    notes: tuple[str, ...]


def say(notes: Iterable[str]) -> None:
    """Print each note on standard error."""
    for note in notes:
        typer.echo(note, err=True)


def os_reason(error: OSError) -> str:
    """Why the system refused, as it words it (`No such file or directory`), or the name of the
    error when it gave no words; shown safely (control characters as visible escapes)."""
    return printable(error.strerror or type(error).__name__)


def require_paths(paths: Sequence[Path]) -> None:
    """A path that starts with a hyphen could pass for an option: it is refused before anything
    else is done."""
    for path in paths:
        if os.fspath(path).startswith("-"):
            raise UsageError(f"a path must not start with a hyphen: {printable(os.fspath(path))}")


# --- lint check --------------------------------------------------------------------------------


def run_check(options: CheckOptions) -> int:
    """Run `lint check` and return its exit code (see `gate.exit_code`)."""
    require_paths(options.paths)
    if options.home is not None and not options.record:
        raise UsageError("--home is used only with --record")
    settings = settings_of(options, load_config(options.paths[0], options.config))
    say(settings.notes)
    ctx = LintContext(
        tier=settings.tier,
        targets=settings.targets,
        select=options.select,
        ignore=settings.ignore,
        claude_validate=options.claude_validate,
    )
    report, claude_notes = with_claude_facts(
        lint_paths(options.paths, ctx), options.claude_validate
    )
    code = exit_code(report, options.fail_on)
    say(claude_notes)
    say(publish(report, options))
    if options.record:
        say((record(report, ctx, code, options.home),))
    return code


def settings_of(options: CheckOptions, config: LintConfig | None) -> Settings:
    """The tier, the targets and the ignore list of the run: a flag that was given wins over the
    file, and the file's ignore list is dropped (with a note) at any tier but domain."""
    tier = options.tier or (config.tier if config else None) or DEFAULT_TIER
    wanted = options.targets or (config.targets if config else None) or DEFAULT_TARGETS
    ignore, notes = _ignore_of(options, config, tier)
    return Settings(tier, tuple(dict.fromkeys(wanted)), ignore, notes)


def _ignore_of(
    options: CheckOptions, config: LintConfig | None, tier: Tier
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if options.ignore:
        return tuple(dict.fromkeys(options.ignore)), ()
    if config is None or not config.ignore:
        return (), ()
    if tier == IGNORE_TIER:
        return config.ignore, ()
    source = CONFIG_FILE_NAME if config.source is None else os.fspath(config.source)
    return (), (
        f"{NOTE_PREFIX}{printable(source)}: ignore is honoured only at tier {IGNORE_TIER}, "
        f"so it is dropped at tier {tier}",
    )


def with_claude_facts(report: LintReport, enabled: bool) -> tuple[LintReport, tuple[str, ...]]:
    """The report with `claude_version` filled in, and the notes about `claude plugin validate`:
    that no plugin root was found, that it gave no answer for one, that its version could not be
    asked. Without the flag the report is returned as it is."""
    if not enabled:
        return report, ()
    plugins = [item for item in report.skills if item.scope == "plugin"]
    if not plugins:
        return report, (NOTE_PREFIX + _NO_PLUGIN_NOTE,)
    skipped = tuple(
        f"{NOTE_PREFIX}{printable(item.path)}: {_SKIPPED_NOTE}"
        for item in plugins
        if _skipped(item)
    )
    version, notes = _claude_version()
    return dataclasses.replace(report, claude_version=version), (*skipped, *notes)


def _skipped(result: SkillResult) -> bool:
    return any(row.spec.id == EXT_RULE_ID and row.status == "skipped" for row in result.outcomes)


def _claude_version() -> tuple[str | None, tuple[str, ...]]:
    from yakiire.core.lint.claude_validate import claude_version

    try:
        return claude_version(), ()
    except OSError as error:
        return None, (f"{NOTE_PREFIX}claude --version could not be asked: {os_reason(error)}",)


def publish(report: LintReport, options: CheckOptions) -> tuple[str, ...]:
    """Print the report (or write it to `--output`) and return the notes for standard error."""
    if options.fmt is OutputFormat.JSON:
        document, notes = report_to_json(report), render_notes(report)
    else:
        rendered = render_report(report, max_findings=options.max_findings)
        document, notes = rendered.stdout, rendered.notes
    if options.output is None:
        typer.echo(document)
        return notes
    write_report(options.output, document + "\n")
    return (*notes, f"{NOTE_PREFIX}report written to {printable(os.fspath(options.output))}")


def write_report(path: Path, text: str) -> None:
    """Write `text` to `path` atomically, readable by its owner only; a destination that is a
    link or a folder is refused (UnsafeFile) and any other failure is a usage error."""
    try:
        write_private_file(path, text.encode("utf-8"))
    except OSError as error:
        raise UsageError(
            f"cannot write {printable(os.fspath(path))}: {os_reason(error)}"
        ) from error


def record(report: LintReport, ctx: LintContext, code: int, home: Path | None) -> str:
    """Write the run into the store and return the note that names it."""
    target = database_path(home)
    try:
        conn = open_db(target)
    except (sqlite3.Error, OSError) as error:
        raise RecordError(
            f"cannot open the database {printable(os.fspath(target))}: {printable(str(error))}"
        ) from error
    with contextlib.closing(conn):
        run_id = record_report(
            conn,
            report,
            ctx,
            exit_code=code,
            started_at=report.generated_at,
            finished_at=format_utc_seconds(ctx.clock.now_ms()),
        )
    return f"{NOTE_PREFIX}recorded run {run_id}"


def database_path(home: Path | None) -> Path:
    """The store: under `--home` (absolute, `~` expanded), else under `$YAKIIRE_HOME`, else under
    `~/.yakiire`."""
    if home is None:
        return db_path()
    try:
        chosen = home.expanduser()
    except RuntimeError as error:
        raise UsageError(f"--home cannot be expanded: {printable(os.fspath(home))}") from error
    if not chosen.is_absolute():
        raise UsageError(f"--home must be an absolute path, got '{printable(os.fspath(home))}'")
    return db_path(chosen)


# --- lint rules and lint explain ---------------------------------------------------------------


def run_rules(tag: str | None, fmt: OutputFormat) -> int:
    """Print the rules, all of them or the ones that carry `tag`."""
    specs = list_rules()
    if tag is not None:
        known = sorted({name for item in specs for name in item.tags})
        if tag not in known:
            raise UsageError(
                f"unknown tag '{printable(shown(tag))}'; the tags are {', '.join(known)}"
            )
        specs = tuple(item for item in specs if tag in item.tags)
    typer.echo(rules_to_json(specs) if fmt is OutputFormat.JSON else render_rules(specs).stdout)
    return 0


def run_explain(rule_id: str) -> int:
    """Print one rule, or raise a usage error that says it is unknown."""
    for item in list_rules():
        if item.id == rule_id:
            typer.echo(render_explain(item).stdout)
            return 0
    quoted = printable(shown(rule_id))
    message = f"unknown rule '{quoted}'"
    if rule_id.upper().startswith(SCAN_RULE_PREFIX):
        message += f"; it looks like a scan rule: run yakiire scan explain {quoted}"
    raise UsageError(message)


# --- lint stages -------------------------------------------------------------------------------


def run_stages(paths: Sequence[Path], fmt: OutputFormat) -> int:
    """Print the three stages of every skill under `paths`; no rule is run."""
    require_paths(paths)
    refs, notes = skills_under(paths)
    if not refs:
        where = ", ".join(printable(os.fspath(path)) for path in paths)
        raise UsageError(f"no SKILL.md found under {where}; {NOTHING_FOUND}")
    entries = [stage_entry(ref) for ref in refs]
    typer.echo(
        stages_to_json(entries) if fmt is OutputFormat.JSON else render_stages(entries).stdout
    )
    say(NOTE_PREFIX + printable(note) for note in notes)
    return 0


def skills_under(paths: Sequence[Path]) -> tuple[tuple[SkillRef, ...], tuple[str, ...]]:
    """The skill folders under `paths`, one for each real folder (the first spelling by text), in
    that order, and the notes discovery made."""
    found = [discover_skills(path, entry_cap=DISCOVERY_ENTRY_CAP) for path in paths]
    first: dict[Path, SkillRef] = {}
    for ref in sorted((ref for item in found for ref in item.skills), key=lambda ref: ref.display):
        first.setdefault(ref.real, ref)
    return tuple(first.values()), tuple(dict.fromkeys(n for item in found for n in item.notes))


def stage_entry(ref: SkillRef) -> StageEntry:
    """The path, name and stages of one skill; the name is the one the lint report shows,
    redacted as it is there."""
    parsed = parse_skill(ref.path)
    name = None if parsed.frontmatter is None else parsed.frontmatter.get("name")
    label = name if isinstance(name, str) and name.strip() else parsed.dir_name
    return StageEntry(ref.display, redact_quoted(label), stage_report(parsed))
