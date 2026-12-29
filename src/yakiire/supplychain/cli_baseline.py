"""`scan baseline add`: turn a scan report into a baseline file and approve it (wave 2, S12-C, U10).

DECLARED AND NOT REGISTERED: `build_baseline_app` makes the Typer app with one command, `add`;
mounting it as `scan baseline` is a later step of the plan. `typer` is imported inside the factory
only, and so is every engine module (contract section 10), so importing this module loads neither
`typer`, `sqlite3` nor `ruamel`.

THE ORDER IS FIXED and every step happens before the next one starts (contract sections 5 and 6):

1. every option is validated: the tier (only `domain` and `external` can honour a baseline), the
   reason (3 to 200 plain characters), the actor (`--as`, else `$YAKIIRE_ACTOR`, else `local`).
   The reason and the actor are redacted here, because both are written into the file, which is
   meant to be committed: its bytes, their hash and the challenge are of the redacted text;
2. the yakiire home is made safe for a write (`write_home`) BEFORE the report or anything else is
   read;
3. the report is read through the safe reader (4 MiB) and must be a `yakiire.security.scan-report/1`
   of one skill. Its findings that are not suppressed and not critical become the entries (the
   scanner never lets a baseline suppress a critical finding, so none is written), the text is
   serialised in a fixed order, and `security.baseline.parse_baseline` must accept it: the file the
   command writes is one `scan --baseline` can read;
4. `terminal_gate.require_approval` shows the screen and reads ONE line against a per-call
   challenge. A refusal here has written nothing and opened no store;
5. only then the ledger is opened, the file is written (`atomicfile.write_shared_file`, mode 0666
   minus the umask) and, LAST, `baseline_event.record_baseline_approval` records the event with the
   sha256 of the exact bytes written. The order is fail safe: a file without a verified event
   approves nothing (`cli_scan_ext` honours a file only when the chain-verified ledger names its
   hash, tier and ruleset), so a ledger failure leaves the file in place and exits 2 with
   `ledger_write_failed`, and the same command can be run again.

The channel of the approval rides as the prefix `[tty_challenge] ` of the free-text reason of the
event: the event shape of `baseline_event` is frozen and has no channel field.

Neither the home nor the project is asked for a setting (R-INERT, contract section 11): nothing a
project writes can turn the approval off.

PROPOSALS, labelled and reversible (for the W12 note): `--tier` is required, because the file is
only honoured at the tier it was approved for and the spec of the command line omits it; a report
that yields no entry is refused instead of approving an empty baseline; a report of a plugin is
refused; a failure to write the baseline file is reported with the reason `lock_write_failed`
(the closed reason table has no reason of its own for it).

Standard library, `lock_errors`, `lock_read` and `render` at the top level.
"""

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

from yakiire.supplychain.errors import StoreError
from yakiire.supplychain.lock_errors import BadUsage, LedgerWriteFailed, LockWriteFailed
from yakiire.supplychain.lock_read import CommandResult
from yakiire.supplychain.render import compact_json, plain_text, safe

if TYPE_CHECKING:
    import typer

    from yakiire.supplychain.baseline_event import LedgerHandle
    from yakiire.supplychain.lock_context import LockDeps

__all__ = [
    "ACTION_BASELINE",
    "DEFAULT_BASELINE_NAME",
    "MAX_REPORT_BYTES",
    "build_baseline_app",
    "group_help",
    "register",
    "run_add",
]

ACTION_BASELINE: Final = "baseline"
DEFAULT_BASELINE_NAME: Final = "scan-baseline.json"
MAX_REPORT_BYTES: Final = 4 << 20
REASON_MIN_CHARS: Final = 3
PAIRS_SHOWN: Final = 5
_SEVERITY_RANK: Final = {"high": 0, "medium": 1, "low": 2, "info": 3}
_UNKNOWN_SEVERITY: Final = "unknown"
HASH_CHARS_SHOWN: Final = 12
_CRITICAL: Final = "critical"
_GIT_ENTRY: Final = ".git"
_FROM_REPORT: Final = "--from-report"
_BASELINE_FILE: Final = "baseline file"


@dataclass(frozen=True, slots=True)
class _Draft:
    """The baseline that would be written: its bytes, their sha256 and what the screen shows."""

    ruleset_version: str
    pairs: tuple[tuple[str, str], ...]
    data: bytes
    sha256: str
    ranked: tuple[tuple[str, str, str], ...] = ()
    severities: tuple[tuple[str, int], ...] = ()


# --- the options --------------------------------------------------------------------------------


def _valid_tier(value: str | None) -> str:
    """`domain` or `external`; any other tier cannot honour a baseline, so it is `BadUsage`."""
    from yakiire.supplychain.baseline_event import APPROVABLE_TIERS

    if value is None:
        raise BadUsage("--tier", "is required")
    if value not in APPROVABLE_TIERS:
        raise BadUsage("--tier", "must be domain or external: no other tier honours a baseline")
    return value


def _valid_reason(value: str | None) -> str:
    """`value` when it is 3 to 200 plain characters that are not all blank, redacted."""
    from yakiire.security.baseline import REASON_MAX
    from yakiire.security.redact import redact_text

    if value is None:
        raise BadUsage("--reason", "is required")
    text = plain_text("--reason", value)
    if len(text) < REASON_MIN_CHARS or not text.strip():
        raise BadUsage("--reason", "must be 3 to 200 characters of text")
    return redact_text(text, REASON_MAX)  # redacted, then cut: the marker can be the longer one


def _actor(as_name: str | None, deps: "LockDeps") -> str:
    """`--as`, else `$YAKIIRE_ACTOR`, else `local`; plain text, the resolved value included,
    redacted."""
    from yakiire.security.baseline import APPROVER_MAX
    from yakiire.security.redact import redact_text
    from yakiire.supplychain.ledger import resolve_actor

    given = None if as_name is None else plain_text("--as", as_name)
    return redact_text(plain_text("actor", resolve_actor(given, deps.environ)), APPROVER_MAX)


def _required_report(value: Path | None) -> Path:
    if value is None:
        raise BadUsage(_FROM_REPORT, "is required")
    return value


# --- the report and the baseline text -----------------------------------------------------------


def _load_report(path: Path) -> object:
    from yakiire.core.safeio import read_untrusted_text

    try:
        text = read_untrusted_text(path, max_bytes=MAX_REPORT_BYTES)
    except OSError:
        raise BadUsage(_FROM_REPORT, "cannot be read") from None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        raise BadUsage(_FROM_REPORT, "is not valid JSON") from None


def _report_parts(report: object) -> tuple[str, list[object]]:
    """The ruleset version and the issues of a scan report of one skill."""
    from yakiire.security.models import REPORT_SCHEMA

    if not isinstance(report, dict):
        raise BadUsage(_FROM_REPORT, "is not a scan report")
    if "issues" not in report and ("findings" in report or "plugin" in report):
        raise BadUsage(_FROM_REPORT, "is the report of a plugin; only a skill report is supported")
    if report.get("schema") != REPORT_SCHEMA:
        raise BadUsage(_FROM_REPORT, f"is not a {REPORT_SCHEMA} report")
    scanner = report.get("scanner")
    ruleset = scanner.get("ruleset_version") if isinstance(scanner, dict) else None
    issues = report.get("issues")
    if not isinstance(ruleset, str) or not isinstance(issues, list):
        raise BadUsage(_FROM_REPORT, "lacks the ruleset version or the list of issues")
    return ruleset, issues


def _text_of(issue: dict[str, object], name: str, position: int) -> str:
    value = issue.get(name)
    if not isinstance(value, str):
        raise BadUsage(_FROM_REPORT, f"issues[{position}] has no {name} as text")
    return value


def _severity_rank(severity: str) -> int:
    """The place of `severity` on the screen: the most severe first, an unknown word last."""
    return _SEVERITY_RANK.get(severity, len(_SEVERITY_RANK))


def _entries(
    issues: list[object], *, actor: str, reason: str
) -> tuple[list[dict[str, str]], dict[str, str]]:
    """One entry per fingerprint of the findings that are not suppressed and not critical.

    The entries are sorted by file, rule and fingerprint, so the same report always gives the same
    bytes. Raises `BadUsage` for an issue that is not an object or lacks a text field.
    """
    found: dict[str, dict[str, str]] = {}
    severity_of: dict[str, str] = {}
    for position, issue in enumerate(issues):
        if not isinstance(issue, dict):
            raise BadUsage(_FROM_REPORT, f"issues[{position}] is not an object")
        suppressed = issue.get("suppressed")
        if not isinstance(suppressed, bool):
            raise BadUsage(_FROM_REPORT, f"issues[{position}] has no suppressed flag")
        if suppressed or issue.get("severity") == _CRITICAL:
            continue
        fingerprint = _text_of(issue, "fingerprint", position)
        severity = issue.get("severity")
        severity_of.setdefault(
            fingerprint, severity if isinstance(severity, str) else _UNKNOWN_SEVERITY
        )
        found.setdefault(
            fingerprint,
            {
                "fingerprint": fingerprint,
                "rule_id": _text_of(issue, "rule_id", position),
                "file": _text_of(issue, "file", position),
                "reason": reason,
                "approved_by": actor,
            },
        )
    ordered = sorted(
        found.values(), key=lambda each: (each["file"], each["rule_id"], each["fingerprint"])
    )
    return ordered, severity_of


def _draft(report_path: Path, *, actor: str, reason: str) -> _Draft:
    """The baseline of the report, proved to parse with the parser `scan --baseline` uses."""
    from yakiire.security.baseline import BASELINE_SCHEMA, parse_baseline

    ruleset, issues = _report_parts(_load_report(report_path))
    entries, severity_of = _entries(issues, actor=actor, reason=reason)
    if not entries:
        raise BadUsage(_FROM_REPORT, "holds no finding that a baseline could accept")
    text = (
        json.dumps(
            {"schema": BASELINE_SCHEMA, "ruleset_version": ruleset, "entries": entries}, indent=2
        )
        + "\n"
    )
    parse_baseline(text)
    data = text.encode("utf-8")
    ranked = sorted(
        ((severity_of[each["fingerprint"]], each["rule_id"], each["file"]) for each in entries),
        key=lambda row: (_severity_rank(row[0]), row[2], row[1]),
    )
    tally: dict[str, int] = {}
    for severity, _rule, _file in ranked:
        tally[severity] = tally.get(severity, 0) + 1
    return _Draft(
        ruleset,
        tuple((each["rule_id"], each["file"]) for each in entries),
        data,
        hashlib.sha256(data).hexdigest(),
        tuple(ranked),
        tuple(sorted(tally.items(), key=lambda row: (_severity_rank(row[0]), row[0]))),
    )


# --- where the file goes ------------------------------------------------------------------------


def _repository_root(start: Path) -> Path:
    """The first folder from `start` upwards that holds a `.git` entry, else `start`.

    A plain path test: no process is started and nothing is read.
    """
    current = start
    while True:
        if os.path.lexists(current / _GIT_ENTRY):
            return current
        if current.parent == current:
            return start
        current = current.parent


def _target(deps: "LockDeps", file_opt: Path | None) -> tuple[Path, Path | None]:
    """The path of the file and, for the default path, the root whose `.yakiire` folder is made."""
    from yakiire.supplychain.lock_context import PROJECT_FOLDER

    if file_opt is not None:
        return deps.cwd / file_opt, None
    root = _repository_root(deps.cwd)
    return root / PROJECT_FOLDER / DEFAULT_BASELINE_NAME, root


# --- what is shown ------------------------------------------------------------------------------


def _screen(tier: str, draft: _Draft, target: Path) -> tuple[str, ...]:
    """The lines a person reads before the prompt; every text that is not ours is made printable."""
    shown = draft.ranked[:PAIRS_SHOWN]
    header = f"entries: {len(draft.pairs)}"
    if len(draft.pairs) > len(shown):
        header += f", showing the {len(shown)} most severe"
    tally = ", ".join(f"{safe(severity)} {count}" for severity, count in draft.severities)
    return (
        f"approve scan baseline for tier: {safe(tier)}",
        f"ruleset: {safe(draft.ruleset_version)}",
        header,
        f"severities: {tally}",
        *(
            f"  - {safe(rule_id)} {safe(severity)} {safe(file)}"
            for severity, rule_id, file in shown
        ),
        f"file: {safe(os.fspath(target))}",
        f"hash: {draft.sha256[:HASH_CHARS_SHOWN]}",
    )


def _success(draft: _Draft, tier: str, target: Path, *, as_json: bool) -> CommandResult:
    from yakiire.supplychain.baseline_event import subject_key_for

    if as_json:
        return CommandResult(
            out=compact_json(
                {
                    "ok": True,
                    "action": ACTION_BASELINE,
                    "key": subject_key_for(draft.sha256),
                    "folder_hash": draft.sha256,
                    "tier": tier,
                }
            )
        )
    lines = (
        f"baseline written: {safe(os.fspath(target))}",
        f"tier: {safe(tier)}",
        f"entries: {len(draft.pairs)}",
        f"hash: {draft.sha256[:HASH_CHARS_SHOWN]}",
    )
    return CommandResult(out="\n".join(lines) + "\n")


# --- the file and the ledger --------------------------------------------------------------------


def _writable_ledger(home: Path, deps: "LockDeps") -> "LedgerHandle":
    from yakiire.supplychain.lock_context import open_ledger

    try:
        handle = open_ledger(home, deps, write=True)
    except StoreError as error:
        raise LedgerWriteFailed("ledger", str(error)) from error
    if handle is None:
        raise LedgerWriteFailed("ledger", "the ledger could not be opened for writing")
    return handle


def _write_file(path: Path, data: bytes) -> None:
    from yakiire.core.safeio import UnsafeFile
    from yakiire.supplychain.atomicfile import write_shared_file

    try:
        write_shared_file(path, data)
    except (OSError, UnsafeFile) as error:
        raise LockWriteFailed(
            _BASELINE_FILE, f"cannot be written ({type(error).__name__})"
        ) from error


def _record_event(
    handle: "LedgerHandle",
    *,
    draft: _Draft,
    tier: str,
    actor: str,
    reason: str,
    channel: str,
) -> None:
    from yakiire.supplychain.baseline_event import record_baseline_approval

    try:
        record_baseline_approval(
            handle.ledger,
            baseline_sha256=draft.sha256,
            tier=tier,
            ruleset_version=draft.ruleset_version,
            entries=len(draft.pairs),
            actor=actor,
            reason=f"[{channel}] {reason}",
        )
    except StoreError as error:
        raise LedgerWriteFailed("baseline event", str(error)) from error


# --- scan baseline add --------------------------------------------------------------------------


def run_add(
    deps: "LockDeps",
    *,
    from_report: Path | None,
    tier: str | None,
    reason: str | None,
    as_name: str | None,
    file: Path | None,
    home_opt: Path | None,
    as_json: bool,
) -> CommandResult:
    """Write the baseline of a scan report and record its approval, after the terminal rule."""
    from yakiire.supplychain.lock_context import ensure_project_folder, resolve_home, write_home
    from yakiire.supplychain.terminal_gate import require_approval

    chosen_tier = _valid_tier(tier)
    chosen_reason = _valid_reason(reason)
    actor = _actor(as_name, deps)
    report_path = _required_report(from_report)
    home = write_home(resolve_home(home_opt, deps), deps)
    draft = _draft(deps.cwd / report_path, actor=actor, reason=chosen_reason)
    target, root = _target(deps, file)
    channel = require_approval(
        deps.terminal,
        screen_lines=_screen(chosen_tier, draft, target),
        subject_hash=draft.sha256,
    )
    handle = _writable_ledger(home, deps)
    try:
        if root is not None:
            ensure_project_folder(root)
        _write_file(target, draft.data)
        _record_event(
            handle,
            draft=draft,
            tier=chosen_tier,
            actor=actor,
            reason=chosen_reason,
            channel=channel,
        )
    finally:
        handle.close()
    return _success(draft, chosen_tier, target, as_json=as_json)


# --- the command --------------------------------------------------------------------------------


def group_help() -> str:
    """The help of the `baseline` group: the shared paragraphs of `lock_help`, one per paragraph."""
    from yakiire.supplychain import lock_help

    return "\n\n".join(
        (
            lock_help.BASELINE_GROUP_HELP,
            lock_help.TERMINAL_RULE_NOTE,
            lock_help.INERT_KEY_NOTE,
            lock_help.HOME_NOTE,
            lock_help.WRITE_ORDER_NOTE,
            lock_help.BASELINE_EXIT_PARAGRAPH,
        )
    )


def register(app: "typer.Typer", deps: "LockDeps | None") -> None:
    """Add `add` to the `baseline` app."""
    import typer

    from yakiire.supplychain import lock_help, lock_read
    from yakiire.supplychain.cli_lock import emit, resolve_deps

    @app.command("add", help=lock_help.BASELINE_ADD_HELP, short_help=lock_help.BASELINE_ADD_SUMMARY)
    def add_command(
        from_report: Annotated[
            Path | None, typer.Option("--from-report", help=lock_help.OPT_FROM_REPORT)
        ] = None,
        tier: Annotated[
            str | None, typer.Option("--tier", help=lock_help.OPT_BASELINE_TIER)
        ] = None,
        reason: Annotated[
            str | None, typer.Option("--reason", help=lock_help.OPT_BASELINE_REASON)
        ] = None,
        as_name: Annotated[str | None, typer.Option("--as", help=lock_help.OPT_AS_ACTOR)] = None,
        file: Annotated[
            Path | None, typer.Option("--file", help=lock_help.OPT_BASELINE_FILE)
        ] = None,
        home: Annotated[Path | None, typer.Option("--home", help=lock_help.OPT_HOME)] = None,
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(
            lock_read.run(
                lambda: run_add(
                    resolve_deps(deps),
                    from_report=from_report,
                    tier=tier,
                    reason=reason,
                    as_name=as_name,
                    file=file,
                    home_opt=home,
                    as_json=as_json,
                ),
                as_json=as_json,
            )
        )


def build_baseline_app(deps: "LockDeps | None" = None) -> "typer.Typer":
    """The `baseline` app with its one command, `add`. `deps=None` means the real parts."""
    import typer

    from yakiire.supplychain import lock_help

    app = typer.Typer(
        name=lock_help.BASELINE_APP_NAME,
        no_args_is_help=True,
        add_completion=False,
        context_settings={"help_option_names": ["-h", "--help"]},
    )

    @app.callback(help=group_help())
    def baseline_group() -> None:
        """The group callback keeps `add` a named command instead of the whole app."""

    register(app, deps)
    return app
