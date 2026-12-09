"""The `yakiire lint` command group: `check`, `rules`, `explain` and `stages` (S01 4.1).

This module only declares the commands: the options, their choices and their help. What a command
does is in `commands.py`, imported inside the command body, so that `import yakiire.cli` loads
neither the engine nor the YAML and Markdown libraries. A `YakiireError` raised inside a command
is turned into `error: <message>` on standard error and the exit code of the error (the test
runner bypasses `main()`, so it is done here, as `cli_common` asks). A PATH is read as text, so
that an empty one is seen and refused before anything else is done (`Path("")` is `.`: an unset
shell variable would lint the working folder).

Exit codes of `check`: 0 the gate passes and the coverage is complete, 1 a gate fails (per
`--fail-on`), 2 a usage error, 3 the coverage is partial or a rule failed to run; 1 wins over 3.
"""

from collections.abc import Callable, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, NoReturn

import typer

from yakiire.cli_common import FormatOption, JsonOption, resolve_format
from yakiire.core.errors import YakiireError
from yakiire.core.exitcodes import ExitCode

DEFAULT_MAX_FINDINGS: Final = 200

lint_app = typer.Typer(help="Check a skill against the format rules.", no_args_is_help=True)


class TierChoice(StrEnum):
    DOMAIN = "domain"
    CORE = "core"
    ALWAYS_ON = "always-on"


class TargetChoice(StrEnum):
    CLAUDE_CODE = "claude-code"
    AGENT_SKILLS = "agent-skills"
    CLAUDE_AI = "claude-ai"
    CODEX = "codex"
    GEMINI = "gemini"
    CURSOR = "cursor"
    OPENCODE = "opencode"


class FailOnChoice(StrEnum):
    BLOCKING = "blocking"
    ERROR = "error"
    WARN = "warn"


_PATH_HELP: Final = "A skill folder, a folder named skills, a plugin root or a repository."
_EMPTY_PATH: Final = "error: empty path: name a folder to {verb} (use . for the working folder)"

PathsArgument = Annotated[list[str], typer.Argument(metavar="PATH...", help=_PATH_HELP)]
TierOption = Annotated[
    TierChoice | None, typer.Option("--tier", help="The gate to apply (default: domain).")
]
TargetOption = Annotated[
    list[TargetChoice] | None,
    typer.Option(
        "--target",
        help="A client the skills must work with; repeat it (default: claude-code and "
        "agent-skills).",
    ),
]
SelectOption = Annotated[
    list[str] | None,
    typer.Option(
        "--select",
        help="Run only this rule id, this prefix ending at a hyphen (SK-FM) or this tag (@spec); "
        "repeat it.",
    ),
]
IgnoreOption = Annotated[
    list[str] | None,
    typer.Option(
        "--ignore",
        help="Leave this rule out; repeat it. Only a warn or info rule, and only at tier domain.",
    ),
]
OutputOption = Annotated[
    Path | None,
    typer.Option(
        "--output",
        help="Write the report to this file (private, replaced atomically) instead of printing it.",
    ),
]
FailOnOption = Annotated[
    FailOnChoice,
    typer.Option(
        "--fail-on",
        help="What makes the exit code 1: a failed gate (blocking), any error finding (error), "
        "or any warn or error finding (warn).",
    ),
]
ClaudeOption = Annotated[
    bool,
    typer.Option(
        "--claude-validate/--no-claude-validate",
        help="Also run claude plugin validate on each plugin root (needs claude on the path; "
        "off by default).",
    ),
]
RecordOption = Annotated[
    bool,
    typer.Option(
        "--record/--no-record",
        help="Record the run in the database under the state folder (off by default).",
    ),
]
HomeOption = Annotated[
    Path | None,
    typer.Option(
        "--home",
        help="With --record: the state folder, an absolute path (default: $YAKIIRE_HOME, else "
        "~/.yakiire).",
    ),
]
ConfigOption = Annotated[
    Path | None,
    typer.Option(
        "--config",
        help="Read the settings from this file instead of the nearest yakiire-lint.toml.",
    ),
]
MaxFindingsOption = Annotated[
    int,
    typer.Option(
        "--max-findings",
        min=0,
        help="Print at most this many findings in the text report; the summary counts all of "
        "them and the JSON report lists all of them.",
    ),
]
TagOption = Annotated[
    str | None,
    typer.Option(
        "--tag",
        help="Only the rules with this tag: @spec, @uber, @uber-derived, @platform or @ours.",
    ),
]
RuleIdArgument = Annotated[
    str, typer.Argument(metavar="RULE_ID", help="A rule id, like SK-WF-003.")
]


def _finish(action: Callable[[], int]) -> NoReturn:
    try:
        code = action()
    except YakiireError as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(error.exit_code) from error
    raise typer.Exit(code)


def _folders(paths: Sequence[str], verb: str) -> tuple[Path, ...]:
    """The folders a command is told to work on. An empty argument is refused, whatever else is
    given: `Path("")` is `.`, so a shell variable that was never set would make the command read
    the working folder and pass."""
    if "" in paths:
        typer.echo(_EMPTY_PATH.format(verb=verb), err=True)
        raise typer.Exit(int(ExitCode.USAGE))
    return tuple(Path(each) for each in paths)


@lint_app.command("check")
def check(
    paths: PathsArgument,
    tier: TierOption = None,
    target: TargetOption = None,
    select: SelectOption = None,
    ignore: IgnoreOption = None,
    fmt: FormatOption = None,
    as_json: JsonOption = False,
    output: OutputOption = None,
    fail_on: FailOnOption = FailOnChoice.BLOCKING,
    claude_validate: ClaudeOption = False,
    record: RecordOption = False,
    home: HomeOption = None,
    config: ConfigOption = None,
    max_findings: MaxFindingsOption = DEFAULT_MAX_FINDINGS,
) -> None:
    """Check skills against the 46 format rules and say whether they pass the gate.

    Reads the files under each PATH and never runs or imports any of them; uses no network.
    Writes only what --output and --record name. The text report goes to standard output and
    every note to standard error. Exit codes: 0 the gate passes and the coverage is complete,
    1 a gate fails, 2 a usage error, 3 the coverage is partial or a rule failed to run.
    """
    folders = _folders(paths, "check")
    from yakiire.core.lint.commands import CheckOptions, run_check

    options = CheckOptions(
        paths=folders,
        tier=None if tier is None else tier.value,
        targets=tuple(item.value for item in target or ()),
        select=tuple(select or ()),
        ignore=tuple(ignore or ()),
        fmt=resolve_format(fmt, as_json),
        output=output,
        fail_on=fail_on.value,
        claude_validate=claude_validate,
        record=record,
        home=home,
        config=config,
        max_findings=max_findings,
    )
    _finish(lambda: run_check(options))


@lint_app.command("rules")
def rules(tag: TagOption = None, fmt: FormatOption = None, as_json: JsonOption = False) -> None:
    """List the rules with their severity, the tier they block at and their tags."""
    from yakiire.core.lint.commands import run_rules

    chosen = resolve_format(fmt, as_json)
    _finish(lambda: run_rules(tag, chosen))


@lint_app.command("explain")
def explain(rule_id: RuleIdArgument) -> None:
    """Say why a rule exists, what fails and passes it, and how to fix it."""
    from yakiire.core.lint.commands import run_explain

    _finish(lambda: run_explain(rule_id))


@lint_app.command("stages")
def stages(paths: PathsArgument, fmt: FormatOption = None, as_json: JsonOption = False) -> None:
    """Show how much each skill loads at its three stages; no rule is run.

    Stage 1 is the name and description listed in every session, stage 2 the body that loads when
    the skill runs, stage 3 the files read on demand. Reads the files under each PATH and never
    runs any of them.
    """
    folders = _folders(paths, "measure")
    from yakiire.core.lint.commands import run_stages

    chosen = resolve_format(fmt, as_json)
    _finish(lambda: run_stages(folders, chosen))
