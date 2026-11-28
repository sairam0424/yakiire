"""`yakiire telemetry ...`: set up consent, print the hook configuration, read usage back.

Two deliberate limits of this slice, both written down in the output so nobody is surprised:

* `enable` only flips the consent flag; it does NOT edit any agent settings file. Installing the
  hooks is `hooks print` plus a human decision (D-S05-18: opt-in per machine).
* `top` and `unused` read Claude Code's session files by default; `--source spool` reads
  the hook collector's spool directly (the hook-only measure). The database rollup comes later.
"""

import contextlib
import errno
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import typer

from yakiire.core.clock import format_utc_ms
from yakiire.core.config import home_dir
from yakiire.telemetry import derive, fileio, hook, inventory, privacy, spool, transcripts

app = typer.Typer(
    help=(
        "Read your skill usage back (top, unused). init, enable, disable, hooks and status set up "
        "the experimental hook collector."
    ),
    no_args_is_help=True,
    add_completion=False,
)

HomeOption = Annotated[
    Path | None,
    typer.Option("--home", help="State directory (default: $YAKIIRE_HOME or ~/.yakiire)."),
]
SpoolHomeOption = Annotated[
    Path | None,
    typer.Option(
        "--home",
        help="State directory of the hook spool; only with --source spool "
        "(default: $YAKIIRE_HOME or ~/.yakiire).",
    ),
]
SUPPORTED_AGENTS = ("claude-code",)
DEFAULT_ENDPOINT = "http://127.0.0.1:4318"
HOOK_TIMEOUT_SECONDS = 5
DAY_MS = 86_400_000
USAGE_SOURCES = ("spool", "transcripts")
MAX_ERROR_LINE_BYTES = 4096  # an error line is about 60 bytes; anything longer is not one
MAX_ERROR_FILE_BYTES = 16 * hook.ERROR_LOG_CAP  # the hook stops at ERROR_LOG_CAP; far past is odd
INVALID_NAME_PREFIX = "invalid:"  # what `privacy.safe_name` stores for a name that fails validation

#: (event, matcher) pairs from S05 4.2; None means the group has no matcher.
HOOK_GROUPS: tuple[tuple[str, str | None], ...] = (
    ("SessionStart", None),
    ("SessionEnd", None),
    ("UserPromptExpansion", None),
    ("PreToolUse", "Skill"),
    ("PostToolUse", "Skill"),
    ("PostToolUseFailure", "Skill"),
    ("PreSkillShellCommand", "Bash|PowerShell"),
    ("SubagentStart", None),
    ("SubagentStop", None),
)


def _root(home: Path | None) -> Path:
    return home if home is not None else home_dir()


def _identity_path(root: Path) -> Path:
    return root / "telemetry" / "identity.json"


def _load_identity(root: Path) -> dict[str, Any]:
    path = _identity_path(root)
    try:
        # Open first and check what was opened (as the hook does): a pipe swapped in after a
        # separate "is it a file?" check would otherwise hold this command forever.
        loaded = json.loads(fileio.read_small_regular_file(path, hook.MAX_IDENTITY_BYTES))
    except FileNotFoundError:
        typer.echo(f"Not initialised: run `yakiire telemetry init` (looked in {root}).", err=True)
        raise typer.Exit(2) from None
    except (OSError, ValueError, RecursionError):
        loaded = None
    if not isinstance(loaded, dict):
        typer.echo(
            f"{path} cannot be read as an identity file. Move it away and run "
            "`yakiire telemetry init` (a new random user reference is created).",
            err=True,
        )
        raise typer.Exit(2)
    return loaded


@contextmanager
def _explain_os_errors(action: str) -> Iterator[None]:
    """An ordinary OS error (no permission, disk full, read-only) is a message, not a traceback."""
    try:
        yield
    except OSError as error:
        where = f" ({error.filename})" if error.filename else ""
        typer.echo(f"cannot {action}: {error.strerror or error}{where}", err=True)
        raise typer.Exit(1) from None


def _save_identity(root: Path, identity: dict[str, Any]) -> None:
    """Write the identity through a fresh, exclusive, non-following temporary file, then rename.

    A fixed temporary name would follow a symlink planted there and overwrite its target.
    """
    path = _identity_path(root)
    body = json.dumps(identity, indent=2) + "\n"
    if len(body.encode("utf-8")) > hook.MAX_IDENTITY_BYTES:
        # The hook refuses to read an identity file over its cap, so saving one would switch
        # collection off while saying it is on.
        raise OSError(errno.EFBIG, f"the identity would be over {hook.MAX_IDENTITY_BYTES} bytes")
    temporary = path.with_name(f"{path.name}.{secrets.token_hex(6)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):  # cleanup only: the original error is what matters
            os.unlink(temporary)
        raise


def _check_agent(agent: str) -> None:
    if agent not in SUPPORTED_AGENTS:
        raise typer.BadParameter(f"only {', '.join(SUPPORTED_AGENTS)} is supported, got {agent!r}")


@app.command()
def init(home: HomeOption = None) -> None:
    """Create the private state directories and an opaque, random user reference.

    Part of the experimental hook collector.
    """
    root = _root(home)
    with _explain_os_errors("create the state directory"):
        for directory in (root, root / "telemetry", root / "telemetry" / "spool", root / "state"):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if _identity_path(root).exists():
        typer.echo(f"Already initialised: {_identity_path(root)} (left unchanged).")
        return
    identity = {
        "schema": 1,
        "user_ref": "ur-" + secrets.token_hex(16),
        "team": None,
        "endpoint": DEFAULT_ENDPOINT,
        "enabled": False,
    }
    with _explain_os_errors("save the identity file"):
        _save_identity(root, identity)
    typer.echo(f"Initialised {root}. Collection is OFF until you run `yakiire telemetry enable`.")


@app.command()
def enable(
    agent: Annotated[str, typer.Option(help="Agent to collect from.")] = "claude-code",
    team: Annotated[str | None, typer.Option(help="Optional team slug.")] = None,
    home: HomeOption = None,
) -> None:
    """Turn collection on for this machine. Does not edit any agent settings.

    Part of the experimental hook collector.
    """
    _check_agent(agent)
    root = _root(home)
    identity = _load_identity(root)
    if team is not None and privacy.clean_token(team, 64) is None:
        raise typer.BadParameter("team must be a short slug (letters, digits, . _ : / - [ ])")
    identity["enabled"] = True
    identity["team"] = team if team is not None else identity.get("team")
    with _explain_os_errors("save the identity file"):
        _save_identity(root, identity)
    typer.echo("Collection is ON for this machine.")
    verdict = _emitting(identity, _root(home) / "telemetry" / "spool")
    if not verdict.startswith("YES"):
        typer.echo(f"note: a hook run from here would not write yet: {verdict}", err=True)
    typer.echo("No agent settings were changed. Print the hooks and install them yourself:")
    where = f" --home {root}" if home is not None else ""
    typer.echo(f"  yakiire telemetry hooks print --agent {agent} --format settings{where}")


@app.command()
def disable(home: HomeOption = None) -> None:
    """Turn collection off; the emitter then writes nothing.

    Part of the experimental hook collector.
    """
    root = _root(home)
    identity = _load_identity(root)
    identity["enabled"] = False
    with _explain_os_errors("save the identity file"):
        _save_identity(root, identity)
    typer.echo("Collection is OFF for this machine.")


def default_hook_path() -> str | None:
    """The `yakiire-hook` that belongs to the running Python, else the first one on PATH, else None.

    `sys.executable` is deliberately NOT resolved: inside a venv it is a symlink into the
    interpreter's own install directory, where no console script exists.
    """
    beside = os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "yakiire-hook")
    if os.path.isfile(beside) and os.access(beside, os.X_OK):
        return beside
    found = shutil.which("yakiire-hook")
    return os.path.abspath(found) if found else None


def _resolve_exe(exe: str | None) -> str:
    path = exe if exe is not None else default_hook_path()
    if path is None:
        raise typer.BadParameter(
            "no `yakiire-hook` beside this Python or on PATH: "
            "pass --exe /absolute/path/to/yakiire-hook"
        )
    if not os.path.isabs(path):
        raise typer.BadParameter(
            "--exe must be an absolute path: GUI-launched agents may lack PATH"
        )
    return path


def check_hook(path: str) -> str | None:
    """None when `path` is a hook that starts, stays silent and exits 0; otherwise why it is not.

    It runs the hook once with empty input and `DO_NOT_TRACK=1`, so checking never writes an event.
    """
    if not os.path.exists(path):
        return f"{path} does not exist"
    if not os.path.isfile(path):
        return f"{path} is not a file"
    if not os.access(path, os.X_OK):
        return f"{path} is not executable (chmod +x)"
    try:
        done = subprocess.run(
            [path, "--agent", "claude-code"],
            input=b"",
            capture_output=True,
            timeout=HOOK_TIMEOUT_SECONDS,
            env={**os.environ, "DO_NOT_TRACK": "1"},
            check=False,
        )
    except subprocess.TimeoutExpired:
        return f"{path} did not finish within {HOOK_TIMEOUT_SECONDS} seconds"
    except OSError as error:
        return f"{path} cannot be started ({error.strerror or error})"
    if done.returncode != 0:
        return f"{path} ended with exit status {done.returncode}"
    if done.stdout:
        return f"{path} wrote to stdout; a hook must stay silent"
    return None


def build_hook_groups(
    exe: str, agent: str, all_tools: bool, home: Path | None = None
) -> dict[str, list[dict[str, Any]]]:
    """The `hooks` object for Claude Code (S05 4.2): one command handler per group."""
    handler = {
        "type": "command",
        "command": exe,
        "args": ["--agent", agent, *(["--home", str(home)] if home is not None else [])],
        "timeout": HOOK_TIMEOUT_SECONDS,
    }
    groups: dict[str, list[dict[str, Any]]] = {}
    for event, matcher in HOOK_GROUPS:
        entry: dict[str, Any] = {"hooks": [handler]}
        if matcher is not None:
            entry = {"matcher": matcher, **entry}
        groups.setdefault(event, []).append(entry)
    if all_tools:
        groups["PreToolUse"].append({"matcher": ".*", "hooks": [handler]})
    return groups


@app.command("hooks")
def hooks_command(
    action: Annotated[str, typer.Argument(help="`print` the configuration or `verify` the hook.")],
    agent: Annotated[str, typer.Option(help="Agent to print for.")] = "claude-code",
    format: Annotated[
        str, typer.Option(help="`plugin` or `settings`: same object today.")
    ] = "settings",
    exe: Annotated[str | None, typer.Option(help="Absolute path of yakiire-hook.")] = None,
    all_tools: Annotated[
        bool, typer.Option("--all-tools", help="Also hook every tool call.")
    ] = False,
    home: HomeOption = None,
) -> None:
    """`print`: the hook configuration as JSON (nothing is written). `verify`: run the hook once.

    Part of the experimental hook collector: the hook runs inside the agent on every event.

    With --home the printed hook reads and writes that state directory (an absolute path); without
    it the hook uses $YAKIIRE_HOME of the agent's environment, else ~/.yakiire.
    """
    if action not in ("print", "verify"):
        raise typer.BadParameter("the actions are `print` and `verify`")
    _check_agent(agent)
    if format not in ("plugin", "settings"):
        raise typer.BadParameter("format must be `plugin` or `settings`")
    path = _resolve_exe(exe)
    if action == "print":
        if home is not None and not home.is_absolute():
            raise typer.BadParameter(
                "--home must be an absolute path: the hook runs from the agent's directory"
            )
        groups = build_hook_groups(path, agent, all_tools, home)
        typer.echo(json.dumps({"hooks": groups}, indent=2))
        return
    problem = check_hook(path)
    if problem is not None:
        typer.echo(f"FAIL  {problem}", err=True)
        raise typer.Exit(1)
    typer.echo(f"ok  {path} starts, stays silent and exits 0 (run with DO_NOT_TRACK=1)")


def _emitting(identity: dict[str, Any], spool_dir: Path) -> str:
    """`YES`, or `NO (why)`: what the emitter will really do on the next hook event."""
    if identity.get("enabled") is not True:
        return "NO (consent is off: run `yakiire telemetry enable`)"
    reason = privacy.opt_out_reason(os.environ)
    if reason is not None:
        return f"NO ({reason} is set in this environment: a hook run from here writes nothing)"
    for folder in (spool_dir.parent, spool_dir):  # `telemetry`, then `spool`
        if folder.is_symlink():
            return f"NO ({folder.name} is a symlink: the hook refuses to write through one)"
    for folder in (spool_dir.parent.parent, spool_dir.parent, spool_dir):  # state, telemetry, spool
        if folder.is_dir() and not os.access(folder, os.R_OK | os.X_OK):
            # The hook opens each folder to reach the file inside it, which needs the read bit
            return f"NO ({folder} has no read permission: the hook cannot open it)"
    if not (spool_dir.is_dir() and os.access(spool_dir, os.W_OK | os.X_OK)):
        return f"NO (the spool directory {spool_dir} is missing or not writable)"
    today = spool_dir / spool.day_file_name(int(time.time() * 1000))
    try:
        todays = os.lstat(today)
    except OSError:
        return "YES"  # no file yet: the hook creates it
    if not stat.S_ISREG(todays.st_mode) or todays.st_nlink > 1:
        return (
            f"NO (today's spool file {today.name} is not a plain file with a single name: "
            "the hook refuses it)"
        )
    return "YES"


def _error_kind(raw: bytes) -> str:
    try:
        row = json.loads(raw)
    except ValueError:
        return "other"
    kind = row.get("err") if isinstance(row, dict) else None
    return kind if kind in hook.ERROR_KINDS else "other"


def _error_summary(path: Path) -> str:
    try:
        handle = fileio.open_regular_file(path, MAX_ERROR_FILE_BYTES)
    except FileNotFoundError:
        return "0"
    except OSError:
        return "unreadable (not a plain file, far too large, or no permission)"
    with handle:
        kinds = Counter(
            "other" if raw is None else _error_kind(raw)
            for raw in fileio.capped_lines(handle, MAX_ERROR_LINE_BYTES)
            if raw is None or raw.strip()
        )
    detail = ", ".join(f"{kind}: {kinds[kind]}" for kind in sorted(kinds))
    return f"{sum(kinds.values())} ({detail})" if kinds else "0"


def _spool_summary(files: list[Path]) -> tuple[int, int, int]:
    """(plain files, their bytes, others): a link, pipe or directory adds no bytes."""
    plain = total = 0
    for path in files:
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode):
            plain += 1
            total += info.st_size
    return plain, total, len(files) - plain


@app.command()
def status(home: HomeOption = None) -> None:
    """Show consent, whether the emitter will write, what is spooled, and what is collected."""
    root = _root(home)
    identity = _load_identity(root)
    spool_dir = root / "telemetry" / "spool"
    files = sorted(spool_dir.glob("*.jsonl")) if spool_dir.is_dir() else []
    dropped = root / "telemetry" / "dropped.count"
    typer.echo(f"state directory   {root}")
    typer.echo(f"collection        {'ON' if identity.get('enabled') is True else 'OFF'}")
    typer.echo(f"emitting          {_emitting(identity, spool_dir)}")
    hook_home = Path(hook._home())
    if hook_home.resolve() != root.resolve():
        typer.echo(
            f"hook state        the hook looks in {hook_home} unless it was installed "
            f"with --home {root}"
        )
    typer.echo(f"team              {privacy.clean_token(identity.get('team'), 64) or '-'}")
    plain, spool_bytes, odd = _spool_summary(files)
    odd_note = f", {odd} not a plain file" if odd else ""
    typer.echo(f"spool             {plain} file(s), {spool_bytes} bytes{odd_note}")
    typer.echo(f"dropped (cap)     {dropped.stat().st_size if dropped.exists() else 0}")
    typer.echo(f"emitter errors    {_error_summary(root / 'telemetry' / 'emitter-errors.jsonl')}")
    typer.echo("fields collected  " + ", ".join(privacy.ENVELOPE_FIELDS))
    typer.echo("never collected   " + ", ".join(sorted(privacy.DENYLIST)))


@dataclass(frozen=True, slots=True)
class _Loaded:
    """Usage rows from one source, plus what to tell the reader about how they were read."""

    rows: tuple[dict[str, object], ...]
    unit: str
    unreadable_lines: int
    json_extra: dict[str, object]
    notes: tuple[str, ...]


def _collection_started(
    first_event_ms: int | None, since_ms: int, earlier_data_possible: bool
) -> tuple[str, ...]:
    """A note when the spool begins well inside the window: earlier days were never collected.

    Not said when earlier data may exist that was not read: a file that ends before the window,
    a file that could not be read, or a read that stopped at a limit.
    """
    if earlier_data_possible or first_event_ms is None or first_event_ms <= since_ms + DAY_MS:
        return ()
    return (
        f"collection started {format_utc_ms(first_event_ms)[:10]}: earlier days in the window "
        "were not collected",
    )


def _load_spool(root: Path, since_ms: int) -> _Loaded:
    spool_dir = root / "telemetry" / "spool"
    if not spool_dir.is_dir():
        typer.echo(f"No spool at {spool_dir}: run `yakiire telemetry init`.", err=True)
        raise typer.Exit(2)
    spooled = derive.read_spool(spool_dir, since_ms=since_ms)
    earlier_data = bool(spooled.skipped_old_files or spooled.unreadable_files or spooled.capped)
    notes = list(_collection_started(spooled.first_event_ms, since_ms, earlier_data))
    if spooled.unreadable_files:
        notes.append(
            f"{spooled.unreadable_files} spool file(s) could not be read (a named pipe, a link, a "
            "directory, a file far larger than the hook writes, or one that cannot be opened)"
        )
    if spooled.capped:
        notes.append(
            "reading stopped at a limit (200,000 events, 2,000,000 lines or 256 MiB, newest "
            "first): older events were left out; use a shorter --days"
        )
    return _Loaded(
        tuple(_with_safe_skill(row) for row in spooled.rows),
        "spool",
        spooled.unreadable_lines,
        {"unreadable_files": spooled.unreadable_files, "spool_capped": spooled.capped},
        tuple(notes),
    )


def _with_safe_skill(row: dict[str, object]) -> dict[str, object]:
    """A copy of `row` whose skill name is a valid name or `invalid:<hash>`.

    The hook only ever writes valid names, but the spool is a file anyone with access to the state
    directory can edit, and the name is printed in a table.
    """
    skill = row.get("skill")
    if not isinstance(skill, str):
        return row
    safe = privacy.safe_name(skill)
    return row if safe == skill else {**row, "skill": safe}


def _load_transcripts(projects_dir: Path | None, since_ms: int) -> _Loaded:
    try:
        directory = projects_dir if projects_dir is not None else transcripts.default_projects_dir()
    except RuntimeError:  # `~user` that does not exist, or no home directory to expand
        typer.echo(
            "Cannot work out the transcripts directory: CLAUDE_CONFIG_DIR (or the home directory) "
            "cannot be expanded. Set it to an absolute path or pass --projects-dir.",
            err=True,
        )
        raise typer.Exit(2) from None
    if not directory.is_dir():
        typer.echo(
            f"No transcripts directory at {directory}: pass --projects-dir "
            "(Claude Code keeps its session files in ~/.claude/projects).",
            err=True,
        )
        raise typer.Exit(2)
    typer.echo(f"scanning {directory} (a long history can take a minute) ...", err=True)
    result = transcripts.read_transcripts(directory, since_ms=since_ms)
    notes = [f"read {result.files_read} transcript file(s); nothing was stored or changed"]
    if result.unreadable_files:
        notes.append(f"{result.unreadable_files} transcript file(s) could not be opened")
    if result.unreadable_directories:
        notes.append(f"{result.unreadable_directories} directory(ies) could not be listed")
    return _Loaded(
        result.rows,
        "transcript",
        result.unreadable_lines,
        {
            "transcript_files_read": result.files_read,
            "unreadable_files": result.unreadable_files,
            "unreadable_directories": result.unreadable_directories,
        },
        tuple(notes),
    )


def _check_source_options(source: str, home: Path | None, projects_dir: Path | None) -> None:
    """Refuse an option that does not go with the chosen source (before anything is read)."""
    if source not in USAGE_SOURCES:
        raise typer.BadParameter(f"source must be one of: {', '.join(USAGE_SOURCES)}")
    if projects_dir is not None and source != "transcripts":
        raise typer.BadParameter("--projects-dir only applies to --source transcripts")
    if home is not None and source != "spool":
        raise typer.BadParameter("--home only applies to --source spool")


def _load_usage(
    source: str, home: Path | None, projects_dir: Path | None, since_ms: int
) -> _Loaded:
    _check_source_options(source, home, projects_dir)
    if source == "spool":
        return _load_spool(_root(home), since_ms)
    return _load_transcripts(projects_dir, since_ms)


@app.command()
def top(
    by: Annotated[str, typer.Option(help="Only `usage` is available in this build.")] = "usage",
    days: Annotated[int, typer.Option(min=1, help="Look back this many days.")] = 28,
    limit: Annotated[int, typer.Option(min=1, help="Rows to show.")] = 20,
    source: Annotated[
        str,
        typer.Option(
            help="`transcripts` (read Claude Code's own session files; works with no setup and "
            "stores nothing) or `spool` (events recorded by the opt-in hook collector)."
        ),
    ] = "transcripts",
    projects_dir: Annotated[
        Path | None,
        typer.Option("--projects-dir", help="Transcripts directory (default: ~/.claude/projects)."),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
    home: SpoolHomeOption = None,
) -> None:
    """Skills ranked by use, from Claude Code's own session files (or the hook spool).

    \b
    usage     typed + model-chosen calls that completed (failed loads too)
    agent     model-chosen calls that completed
    user      typed commands
    attempts  model-chosen calls that never completed (not in usage)
    users     distinct people (from transcripts: 1 if typed or completed, 0 if attempt-only)
    """
    if by != "usage":
        raise typer.BadParameter("only --by usage exists in this build")
    since = int(time.time() * 1000) - days * DAY_MS
    loaded = _load_usage(source, home, projects_dir, since)
    ranked = derive.usage_by_skill(loaded.rows, since_ms=since)
    invalid_names = sum(1 for item in ranked if item.skill.startswith(INVALID_NAME_PREFIX))
    left_out = derive.eval_excluded(loaded.rows, since_ms=since)
    report = ranked[:limit]
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "source": source,
                    "window_days": days,
                    "unreadable_lines": loaded.unreadable_lines,
                    "invalid_name_skills": invalid_names,
                    "eval_excluded": left_out,
                    **loaded.json_extra,
                    "skills_total": len(ranked),
                    "skills": [_as_dict(item) for item in report],
                },
                indent=2,
            )
        )
        return
    typer.echo(f"{'skill':<32} {'usage':>6} {'agent':>6} {'user':>5} {'attempts':>9} {'users':>6}")
    for item in report:
        typer.echo(
            f"{item.skill:<32} {item.usage:>6} {item.agent:>6} {item.user:>5} "
            f"{item.attempts:>9} {item.users:>6}"
        )
    if not report:
        typer.echo("(no skill invocations in the window)")
        if source == "spool":
            typer.echo(
                "hint: this read the hook spool. No hooks installed? Claude Code's own session "
                "files need none: run `yakiire telemetry top` without --source spool",
                err=True,
            )
    if len(report) < len(ranked):
        typer.echo(f"(showing {len(report)} of {len(ranked)}: --limit N shows more)", err=True)
    for note in loaded.notes:
        typer.echo(f"note: {note}", err=True)
    _eval_note(left_out)
    if loaded.unreadable_lines:
        typer.echo(
            f"note: {loaded.unreadable_lines} {loaded.unit} line(s) could not be read", err=True
        )
    if invalid_names:
        typer.echo(
            f"note: {invalid_names} skill name(s) were not valid names "
            f"(shown as {INVALID_NAME_PREFIX}<hash>)",
            err=True,
        )


def _eval_note(count: int) -> None:
    if count:
        typer.echo(
            f"note: {count} eval-tagged event(s) were left out of the numbers (YAKIIRE_EVAL=1 in "
            "the environment of the hook marks eval traffic)",
            err=True,
        )


def _config_dir(config_dir: Path | None) -> Path:
    try:
        config = config_dir if config_dir is not None else inventory.default_config_dir()
    except RuntimeError:  # `~user` that does not exist, or no home directory to expand
        typer.echo(
            "Cannot work out the Claude config directory: CLAUDE_CONFIG_DIR (or the home "
            "directory) cannot be expanded. Set it to an absolute path or pass --config-dir.",
            err=True,
        )
        raise typer.Exit(2) from None
    if not config.is_dir():
        typer.echo(
            f"No Claude config directory at {config}: pass --config-dir "
            "(Claude Code keeps it in ~/.claude).",
            err=True,
        )
        raise typer.Exit(2)
    return config


def _origin_order(skill: inventory.Skill) -> tuple[int, str, str]:
    rank = 0 if skill.origin == inventory.YOURS else 1 if skill.origin == inventory.PROJECT else 2
    return rank, skill.origin, skill.name


@app.command()
def unused(
    days: Annotated[int, typer.Option(min=1, help="Look back this many days.")] = 28,
    limit: Annotated[int, typer.Option(min=1, help="Skills to list.")] = 25,
    show_all: Annotated[bool, typer.Option("--all", help="List every unused skill.")] = False,
    source: Annotated[
        str,
        typer.Option(help="Where usage comes from: `transcripts` (no setup) or `spool` (hooks)."),
    ] = "transcripts",
    config_dir: Annotated[
        Path | None,
        typer.Option("--config-dir", help="Claude config directory (default: ~/.claude)."),
    ] = None,
    projects_dir: Annotated[
        Path | None,
        typer.Option("--projects-dir", help="Transcripts directory (default: <config>/projects)."),
    ] = None,
    skills_dirs: Annotated[
        list[Path] | None,
        typer.Option("--skills-dir", help="Also count the skill folders in this directory."),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
    home: SpoolHomeOption = None,
) -> None:
    """Skills that are available but were not used in the window: candidates to switch off.

    \b
    available  on disk, not switched off, not in a disabled plugin
    used       seen by name in the window (attempts count as seen)
    never used available, and neither typed nor called by the model
    """
    _check_source_options(source, home, projects_dir)
    config = _config_dir(config_dir)
    since = int(time.time() * 1000) - days * DAY_MS
    if source == "transcripts" and projects_dir is None:
        projects_dir = config / "projects"
    loaded = _load_usage(source, home, projects_dir, since)
    found = inventory.read_inventory(config, skills_dirs or [])
    ranked = derive.usage_by_skill(loaded.rows, since_ms=since)
    seen = {item.skill for item in ranked if item.usage or item.attempts}
    names = {skill.name for skill in found.available}
    never = sorted((s for s in found.available if s.name not in seen), key=_origin_order)
    outside = sorted(seen - names)
    left_out = derive.eval_excluded(loaded.rows, since_ms=since)
    shown = never if show_all else never[:limit]
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "source": source,
                    "window_days": days,
                    "available": len(found.available),
                    "used": len(names & seen),
                    "never_used": len(never),
                    "switched_off": found.switched_off,
                    "disabled_plugin_skills": found.disabled_plugin_skills,
                    "unreadable": found.unreadable,
                    "settings_readable": found.settings_readable,
                    "skills_dirs_without_skills": list(found.empty_project_dirs),
                    "not_in_available": outside,
                    "eval_excluded": left_out,
                    "unreadable_lines": loaded.unreadable_lines,
                    **loaded.json_extra,
                    "unused": [{"skill": s.name, "origin": s.origin} for s in shown],
                },
                indent=2,
            )
        )
        return
    typer.echo(
        f"available     {len(found.available)}   ({found.switched_off} switched off and "
        f"{found.disabled_plugin_skills} from disabled plugins are not counted)"
    )
    typer.echo(f"used          {len(names & seen)}   in the last {days} days")
    typer.echo(f"never used    {len(never)}")
    typer.echo("")
    typer.echo(f"{'skill':<40} from")
    for skill in shown:
        typer.echo(f"{skill.name:<40} {skill.origin}")
    if len(shown) < len(never):
        typer.echo(f"(showing {len(shown)} of {len(never)}: --all lists every one)")
    _unused_notes(loaded, found, outside, left_out)


def _unused_notes(
    loaded: _Loaded, found: inventory.Inventory, outside: list[str], left_out: int
) -> None:
    for note in loaded.notes:
        typer.echo(f"note: {note}", err=True)
    _eval_note(left_out)
    if loaded.unreadable_lines:
        typer.echo(
            f"note: {loaded.unreadable_lines} {loaded.unit} line(s) could not be read", err=True
        )
    if not found.settings_readable:
        typer.echo(
            "note: settings.json could not be read: nothing is treated as switched off, so "
            "every skill on disk counts as available",
            err=True,
        )
    if found.unreadable:
        typer.echo(
            f"note: {found.unreadable} skill folder(s) or plugin(s) could not be read", err=True
        )
    for empty in found.empty_project_dirs:
        typer.echo(
            f"note: --skills-dir {empty}: no skill folders found (missing, not a directory, "
            "or no <name>/SKILL.md inside)",
            err=True,
        )
    if outside:
        listed = ", ".join(outside[:12]) + (" ..." if len(outside) > 12 else "")
        typer.echo(
            f"note: {len(outside)} skill name(s) were used but are not among the available skills "
            f"(built-in skills, plugin commands, or switched off): {listed}",
            err=True,
        )


def _as_dict(item: derive.SkillUsage) -> dict[str, object]:
    return {
        "skill": item.skill,
        "usage": item.usage,
        "agent": item.agent,
        "user": item.user,
        "attempts": item.attempts,
        "users": item.users,
    }
