"""The `scan` commands that live in this package.

`yakiire scan hash` stays in cli.py. `register_scan_commands` attaches the commands of this
package to the same group after it, in this order: `skill`, `plugin`, `text`, `rules`, `explain`.
All of them are static: they never run or import what they read and call no model. `scan skill`
and `scan plugin` alone take the six options that reach beyond reading (`--output`, `--record`,
`--home`, `--baseline`, `--tier` and `--skillspector`); the work behind them is done by the
extension that the root command puts in `ctx.obj` (see `yakiire.security.extension`), so this
module writes nothing and imports nothing of it at module level, and a command given none of the
six never enters it. Heavy modules (the scanner, the report, the regexes) are imported inside the
command that needs them, so `import yakiire.cli` stays as cheap as it was.

Standard output holds the results and standard error every note and error. A path that cannot be
scanned prints `error: ...`, the other paths are still scanned, and the exit code is 2; the codes
are those of `exit_policy` (2 > 1 > 3 > 0). A typed error inside a command is caught here and
raised again as `typer.Exit(code)`: under `CliRunner` only an `Exit` carries the code, and
`main()` is not on the path. Anything else a scan raises is a bug of the scanner: it is reported
as `error: internal error (TypeName)`, with no traceback and none of its text, and the code is 2.
"""

import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

import typer

from yakiire.cli_common import FormatOption, JsonOption, OutputFormat, resolve_format
from yakiire.core.errors import YakiireError
from yakiire.core.exitcodes import ExitCode
from yakiire.core.terminal import printable
from yakiire.security.catalog import CATALOG, rule_by_id
from yakiire.security.exit_policy import FailOn, PathOutcome, path_exit_code, text_exit_code
from yakiire.security.models import PluginScanResult, ScanResult, Surface
from yakiire.security.names import NAME_MAX, shorten

if TYPE_CHECKING:
    from yakiire.security.extension import Kind, Prepared, ScanExtension, ScanExtras

LINT_RULE_PREFIX = "SK-"
DEFAULT_MAX_CHARS: Final = 1_048_576
PARTIAL_NOTE: Final = "reason: partial_coverage"
EMPTY_PATH_NOTE: Final = "error: empty path: name a folder to scan (use . for the working folder)"

STATIC_NOTE: Final = (
    "This is a static scan: it only reads, never runs or imports what it reads, uses no network "
    "and calls no model. A result with no findings means no static finding, not that the thing "
    "is safe."
)
EXIT_NOTE: Final = (
    "Exit status: 0 when no result reaches --fail-on and every file was read; 1 when some "
    "result reaches it; 3 when none does but some scan was incomplete; 2 for a usage error, a "
    "path that cannot be scanned or an internal error (2 wins over 1, and 1 over 3)."
)
FOLDER_NOTE: Final = (
    "That holds unless you pass an option that does more: --skillspector starts the optional "
    "scanner SkillSpector, which may send hashes to OSV, and --output and --record write."
)
FOLDER_EXIT_NOTE: Final = (
    "The status is also 3 when a baseline is stale or has no verified approval, or when a "
    "requested SkillSpector run failed; it is also 2 when an option is refused: --home or "
    "--baseline without what it needs, --skillspector while it is off in the home config, an "
    "unsafe home, a baseline that cannot be read, or an --output that cannot be written."
)
SKILL_HELP: Final = (
    "Scan skill folders for hidden text, injected instructions, remote execution and "
    f"credential reads.\n\n{STATIC_NOTE} {FOLDER_NOTE}\n\nOne report for each distinct folder, "
    f"in the order given: text, or with --json one line of JSON each.\n\n{EXIT_NOTE} "
    f"{FOLDER_EXIT_NOTE}"
)
PLUGIN_HELP: Final = (
    "Scan plugin folders: the whole tree as a plugin, and each skills/NAME folder as a skill."
    f"\n\n{STATIC_NOTE} {FOLDER_NOTE}\n\nThe recommendation is the worst of the tree and its "
    "skills, and the scan is complete only when all of them are. One report for each distinct "
    f"folder, in the order given: text, or with --json one line of JSON each.\n\n{EXIT_NOTE} "
    f"{FOLDER_EXIT_NOTE}"
)
TEXT_HELP: Final = (
    "Scan a text with the eight text rules: standard input, or FILE when one is given."
    f"\n\n{STATIC_NOTE}\n\nAt most 4 x --max-chars + 4 bytes are read. A text over --max-chars "
    "characters, or one that is not UTF-8, is not scanned at all (never a prefix) and the scan is "
    "incomplete.\n\nExit status: 0 for a clean and complete text, 1 for any finding, 3 for an "
    "incomplete scan with no finding, 2 for a usage error or a file that cannot be read."
)

RuleArgument = Annotated[
    str, typer.Argument(help="A rule id such as SCAN-EXEC-001, in any letter case.")
]
PathsArgument = Annotated[
    list[str], typer.Argument(metavar="PATH", help="Folders to scan, each distinct one once.")
]
FailOnOption = Annotated[
    FailOn,
    typer.Option(
        "--fail-on",
        help="The lowest recommendation that makes the exit status 1: caution, or do-not-install.",
    ),
]


class TierChoice(StrEnum):
    """The trust tiers `--tier` accepts: the values of `baseline.TIERS`, in the same order."""

    ALWAYS_ON = "always-on"
    CORE = "core"
    DOMAIN = "domain"
    EXTERNAL = "external"


OutputOption = Annotated[
    str | None,
    typer.Option("--output", help="Write the report to this file instead of standard output."),
]
RecordOption = Annotated[bool, typer.Option("--record", help="Store this run in the yakiire home.")]
HomeOption = Annotated[
    str | None,
    typer.Option(
        "--home",
        help="The yakiire home folder that --record, --baseline and --skillspector use.",
    ),
]
BaselineOption = Annotated[
    str | None,
    typer.Option(
        "--baseline",
        help="A baseline file; it needs --tier and counts only with a verified approval.",
    ),
]
TierOption = Annotated[
    TierChoice | None,
    typer.Option("--tier", help="The trust tier of what is scanned: a baseline counts for some."),
]
SkillspectorOption = Annotated[
    bool,
    typer.Option("--skillspector", help="Also run SkillSpector, if the home config turns it on."),
]


class TextSurface(StrEnum):
    """Where a text is taken to come from: prose for the model, or code that is run."""

    INSTRUCTION = "instruction"
    CODE = "code"


SURFACES: Final[dict[TextSurface, Surface]] = {
    TextSurface.INSTRUCTION: "instruction",
    TextSurface.CODE: "code",
}
SurfaceOption = Annotated[
    TextSurface,
    typer.Option("--surface", help="Where the text comes from: instruction (prose) or code."),
]
MaxCharsOption = Annotated[
    int,
    typer.Option(
        "--max-chars",
        min=0,
        help="The most characters to scan; a longer text is not scanned at all.",
    ),
]
FileArgument = Annotated[
    str | None,
    typer.Argument(metavar="FILE", help="A text file; with none, standard input is read."),
]


def register_scan_commands(scan_app: typer.Typer) -> None:
    """Attach this package's commands to the `scan` group."""
    scan_app.command("skill", help=SKILL_HELP)(skill_command)
    scan_app.command("plugin", help=PLUGIN_HELP)(plugin_command)
    scan_app.command("text", help=TEXT_HELP)(text_command)
    scan_app.command("rules")(scan_rules)
    scan_app.command("explain")(scan_explain)


# --- scan skill and scan plugin -------------------------------------------------------------------

type Scanned = tuple[str, PathOutcome, tuple[ScanResult, ...]]
type PathScan = Callable[[str, bool, "_Session | None"], Scanned]

HOME_NEEDS_NOTE: Final = "error: --home needs --record, --baseline or --skillspector"
BASELINE_NEEDS_TIER_NOTE: Final = "error: baseline_needs_tier: --baseline needs --tier"


@dataclass(frozen=True, slots=True)
class _Session:
    """What a scan that asked for the extension carries from `prepare` to `finish`."""

    extension: "ScanExtension"
    extras: "ScanExtras"
    prepared: "Prepared"
    kind: "Kind"


def skill_command(
    ctx: typer.Context,
    paths: PathsArgument,
    fmt: FormatOption = None,
    as_json: JsonOption = False,
    fail_on: FailOnOption = FailOn.DO_NOT_INSTALL,
    output: OutputOption = None,
    record: RecordOption = False,
    home: HomeOption = None,
    baseline: BaselineOption = None,
    tier: TierOption = None,
    skillspector: SkillspectorOption = False,
) -> None:
    extras = _extras(output, record, home, baseline, tier, skillspector)
    _scan_paths(
        paths,
        resolve_format(fmt, as_json),
        fail_on,
        _scan_skill_path,
        kind="skill",
        extras=extras,
        obj=ctx.obj,
    )


def plugin_command(
    ctx: typer.Context,
    paths: PathsArgument,
    fmt: FormatOption = None,
    as_json: JsonOption = False,
    fail_on: FailOnOption = FailOn.DO_NOT_INSTALL,
    output: OutputOption = None,
    record: RecordOption = False,
    home: HomeOption = None,
    baseline: BaselineOption = None,
    tier: TierOption = None,
    skillspector: SkillspectorOption = False,
) -> None:
    extras = _extras(output, record, home, baseline, tier, skillspector)
    _scan_paths(
        paths,
        resolve_format(fmt, as_json),
        fail_on,
        _scan_plugin_path,
        kind="plugin",
        extras=extras,
        obj=ctx.obj,
    )


def _extras(
    output: str | None,
    record: bool,
    home: str | None,
    baseline: str | None,
    tier: TierChoice | None,
    skillspector: bool,
) -> "ScanExtras | None":
    """The options the extension serves, or None when none was given (it is then never entered)."""
    if (
        output is None
        and not record
        and home is None
        and baseline is None
        and tier is None
        and not skillspector
    ):
        return None
    from yakiire.security.extension import ScanExtras

    return ScanExtras(
        output=None if output is None else Path(output),
        record=record,
        baseline=None if baseline is None else Path(baseline),
        tier=None if tier is None else tier.value,
        skillspector=skillspector,
        home=None if home is None else Path(home),
    )


def _usage_checks(extras: "ScanExtras | None") -> None:
    """Refuse a combination of options that cannot mean anything, before any scan and before the
    extension is looked up: `--home` with nothing that reads or writes there, and `--baseline`
    without the tier it is read for."""
    if extras is None:
        return
    reads_home = extras.record or extras.baseline is not None or extras.skillspector
    if extras.home is not None and not reads_home:
        message = HOME_NEEDS_NOTE
    elif extras.baseline is not None and extras.tier is None:
        message = BASELINE_NEEDS_TIER_NOTE
    else:
        return
    typer.echo(message, err=True)
    raise typer.Exit(int(ExitCode.USAGE))


def _open_session(kind: "Kind", extras: "ScanExtras", obj: object) -> _Session:
    """Find the extension in `obj`, let it prepare, and say its notes on standard error."""
    from yakiire.security.extension import extension_from
    from yakiire.security.models import RULESET_VERSION

    try:
        extension = extension_from(obj)
        prepared = extension.prepare(extras, ruleset_version=RULESET_VERSION)
    except Exception as error:  # reported by `_error_line`, never swallowed
        typer.echo(_error_line(error), err=True)
        raise typer.Exit(int(ExitCode.USAGE)) from error
    for note in prepared.notes:
        typer.echo(note, err=True)
    return _Session(extension, extras, prepared, kind)


def _close_session(
    session: _Session,
    results: Sequence[ScanResult],
    folders: Sequence[Path],
    rendered: str,
    code: ExitCode,
) -> ExitCode:
    """Let the extension finish (write, record, lift the code) and say its notes."""
    try:
        finished = session.extension.finish(
            session.extras,
            session.prepared,
            results,
            folders=folders,
            rendered=rendered,
            exit_code=int(code),
            target_kind=session.kind,
        )
    except Exception as error:  # reported by `_error_line`, never swallowed
        typer.echo(_error_line(error), err=True)
        return ExitCode.USAGE
    for note in finished.notes:
        typer.echo(note, err=True)
    return ExitCode(finished.exit_code)


def _scan_skill_path(path: str, as_json: bool, session: _Session | None = None) -> Scanned:
    from yakiire.security.report import render_text, report_json
    from yakiire.security.scanner import scan_skill

    result = scan_skill(path) if session is None else _scan_skill_in(path, session)
    shown = report_json(result) if as_json else render_text(result)
    outcome = PathOutcome(result.risk.recommendation, result.completeness.is_complete)
    return shown, outcome, (result,)


def _scan_skill_in(path: str, session: _Session) -> ScanResult:
    """Scan with the tier and baseline the extension prepared, then add the outside verdict."""
    from yakiire.security.external import with_external
    from yakiire.security.models import ScanOptions
    from yakiire.security.scanner import scan_skill

    prepared = session.prepared
    result = scan_skill(path, ScanOptions(tier=prepared.tier, baseline=prepared.baseline))
    if prepared.external is None:
        return result
    return with_external(result, prepared.external(Path(path)))


def _scan_plugin_path(path: str, as_json: bool, session: _Session | None = None) -> Scanned:
    from yakiire.security.report import plugin_json, render_plugin_text
    from yakiire.security.scanner import scan_plugin

    result = scan_plugin(path) if session is None else _scan_plugin_in(path, session)
    shown = plugin_json(result) if as_json else render_plugin_text(result)
    outcome = PathOutcome(result.recommendation, result.is_complete)
    return shown, outcome, (result.plugin, *result.skills)


def _scan_plugin_in(path: str, session: _Session) -> PluginScanResult:
    """Scan the plugin with the prepared tier and baseline; the outside scanner runs once, on
    the plugin root, and its verdict goes to the whole-tree result only."""
    from yakiire.security.external import with_external_plugin
    from yakiire.security.models import ScanOptions
    from yakiire.security.scanner import scan_plugin

    prepared = session.prepared
    result = scan_plugin(path, ScanOptions(tier=prepared.tier, baseline=prepared.baseline))
    if prepared.external is None:
        return result
    return with_external_plugin(result, prepared.external(Path(path)))


def _scan_paths(
    paths: Sequence[str],
    chosen: OutputFormat,
    fail_on: FailOn,
    scan_one: PathScan,
    *,
    kind: "Kind" = "skill",
    extras: "ScanExtras | None" = None,
    obj: object = None,
) -> None:
    """Scan each distinct path, print each result as it is done, then end with the exit code.

    With none of the extension's options (`extras` None or nothing requested) the extension is
    never entered and `obj` is never read. With some, the extension prepares first, and finishes
    after the last path; with `--output` the reports are held back and handed to it instead of
    being printed.
    """
    as_json = chosen is OutputFormat.JSON
    outcomes: list[PathOutcome] = []
    kept: list[ScanResult] = []
    folders: list[Path] = []
    had_error = "" in paths
    if had_error:
        typer.echo(EMPTY_PATH_NOTE, err=True)
    _usage_checks(extras)
    session = None
    if extras is not None and extras.requested():
        session = _open_session(kind, extras, obj)
    held: list[str] | None = [] if session is not None and session.extras.output else None
    for path in _distinct([each for each in paths if each]):
        try:
            shown, outcome, results = scan_one(path, as_json, session)
        except Exception as error:  # reported by `_error_line`, never swallowed
            typer.echo(_error_line(error), err=True)
            had_error = True
            continue
        if outcomes and not as_json:
            _put("", held)
        _put(shown, held)
        outcomes.append(outcome)
        kept.extend(results)
        folders.append(Path(os.path.realpath(path)))
    code = path_exit_code(outcomes, fail_on=fail_on, had_error=had_error)
    partial = code is ExitCode.PARTIAL
    if session is not None:
        code = _close_session(session, kept, folders, "".join(held or ()), code)
    _finish(code, partial_reason=partial)


def _put(text: str, held: list[str] | None) -> None:
    """Print `text` as a line, or keep it as one when the report goes to a file."""
    if held is None:
        typer.echo(text)
    else:
        held.append(f"{text}\n")


def _distinct(paths: Sequence[str]) -> list[str]:
    """`paths` without the ones that name a folder already named: each real path once, the first
    spelling kept."""
    seen: set[str] = set()
    kept: list[str] = []
    for path in paths:
        key = os.path.realpath(path)
        if key not in seen:
            seen.add(key)
            kept.append(path)
    return kept


def _error_line(error: Exception) -> str:
    """What a failed scan says on stderr: the message of a typed error (already safe to print),
    and of anything else only its type, since a bug of the scanner must not show a traceback or
    text it took from the input."""
    if isinstance(error, YakiireError):
        return f"error: {error}"
    return f"error: internal error ({type(error).__name__})"


def _finish(code: ExitCode, *, partial_reason: bool | None = None) -> None:
    """End the command: say why for a partial scan, and exit unless all is well.

    `partial_reason` says whether the paths were partly read; by default it is whether `code` is
    the partial code. A code lifted by the extension alone (a stale baseline) is partial without
    a partly read path, and then the reason line is not printed.
    """
    reason = code is ExitCode.PARTIAL if partial_reason is None else partial_reason
    if reason:
        typer.echo(PARTIAL_NOTE, err=True)
    if code is not ExitCode.OK:
        raise typer.Exit(int(code))


# --- scan text ------------------------------------------------------------------------------------


def text_command(
    file: FileArgument = None,
    surface: SurfaceOption = TextSurface.INSTRUCTION,
    max_chars: MaxCharsOption = DEFAULT_MAX_CHARS,
    fmt: FormatOption = None,
    as_json: JsonOption = False,
) -> None:
    chosen = resolve_format(fmt, as_json)
    try:
        shown, code = _scan_text_input(file, max_chars, SURFACES[surface], chosen)
    except Exception as error:  # reported by `_error_line`, never swallowed
        typer.echo(_error_line(error), err=True)
        raise typer.Exit(int(ExitCode.USAGE)) from error
    typer.echo(shown)
    _finish(code)


def _scan_text_input(
    file: str | None, max_chars: int, surface: Surface, chosen: OutputFormat
) -> tuple[str, ExitCode]:
    """Read the text (standard input, or `file`), scan it, and say what to print and how to exit."""
    from yakiire.security.report import render_text_scan, text_json
    from yakiire.security.textinput import STDIN_LABEL, scan_text_bytes

    data = _read_text_input(file, max_chars)
    label = STDIN_LABEL if file is None else file
    result = scan_text_bytes(data, max_chars=max_chars, surface=surface, label=label)
    shown = text_json(result) if chosen is OutputFormat.JSON else render_text_scan(result)
    return shown, text_exit_code(result)


def _read_text_input(file: str | None, max_chars: int) -> bytes:
    from yakiire.security.errors import ScanInputError
    from yakiire.security.textinput import read_file, read_limit, read_up_to

    if file is not None:
        return read_file(file, max_chars)
    try:
        return read_up_to(typer.get_binary_stream("stdin"), read_limit(max_chars))
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise ScanInputError(f"standard input cannot be read ({reason})") from error


# --- scan rules and scan explain ------------------------------------------------------------------


def scan_rules(fmt: FormatOption = None, as_json: JsonOption = False) -> None:
    """List the static scan rules, with severity, confidence and where each one looks.

    This prints the built-in catalogue of ruleset 1.0.0. It reads no folder and writes nothing;
    the scan itself is static, offline and never runs the code it reads.
    """
    chosen = resolve_format(fmt, as_json)
    from yakiire.security.rules_view import rules_json, rules_text

    typer.echo(rules_json(CATALOG) if chosen is OutputFormat.JSON else rules_text(CATALOG))


def scan_explain(rule: RuleArgument, fmt: FormatOption = None, as_json: JsonOption = False) -> None:
    """Explain one scan rule: what it detects and how, its regexes, its examples.

    A static, read-only description from the built-in catalogue: it reads no folder and writes
    nothing. An id that is not a scan rule exits with 2.
    """
    chosen = resolve_format(fmt, as_json)
    spec = rule_by_id(_catalogue_id(rule))
    if spec is None:
        typer.echo(_unknown_rule_message(rule), err=True)
        raise typer.Exit(int(ExitCode.USAGE))
    from yakiire.security.rules_view import explain_json, explain_text

    typer.echo(explain_json(spec) if chosen is OutputFormat.JSON else explain_text(spec))


def _catalogue_id(rule: str) -> str:
    """The id as the catalogue spells it: ASCII letters fold, nothing else does.

    `str.upper` would also fold look-alikes (a long s becomes S), so a name that is not ASCII is
    left alone and simply fails the lookup.
    """
    candidate = rule.strip()
    return candidate.upper() if candidate.isascii() else candidate


def _unknown_rule_message(rule: str) -> str:
    shown = printable(shorten(rule, NAME_MAX))
    message = f"error: unknown rule '{shown}'"
    if _catalogue_id(rule).startswith(LINT_RULE_PREFIX):
        return f"{message}: that is a lint rule, see 'yakiire lint explain {shown}'"
    return f"{message}: run 'yakiire scan rules' for the list"
