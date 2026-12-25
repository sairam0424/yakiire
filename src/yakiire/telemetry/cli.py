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
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any

import typer

from yakiire.core.config import HOME_ENV, home_dir
from yakiire.core.terminal import printable
from yakiire.telemetry import (
    derive,
    fileio,
    hook,
    inventory,
    inventory_report,
    privacy,
    spool,
    top_filter,
    usage_read,
)
from yakiire.telemetry.options import HomeOption, SpoolHomeOption
from yakiire.telemetry.usage_read import DAY_MS, Loaded, eval_note

_with_safe_skill = usage_read.with_safe_skill  # the tests reach it by this name

app = typer.Typer(
    help=(
        "The experimental hook collector: init, enable, disable, hooks and status. top and "
        "unused, which are read-only and write nothing, also work under this name."
    ),
    no_args_is_help=True,
    add_completion=False,
)

SUPPORTED_AGENTS = ("claude-code",)
DEFAULT_ENDPOINT = "http://127.0.0.1:4318"
HOOK_TIMEOUT_SECONDS = 5
# the only names of our own environment that `hooks verify` hands to the hook it starts
HOOK_ENV_NAMES: tuple[str, ...] = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", HOME_ENV)
MAX_ERROR_LINE_BYTES = 4096  # an error line is about 60 bytes; anything longer is not one
MAX_ERROR_FILE_BYTES = 16 * hook.ERROR_LOG_CAP  # the hook stops at ERROR_LOG_CAP; far past is odd
DEFAULT_TOP_LIMIT = 20
NO_ORIGIN = "-"  # the `from` of a name that is not among the skills found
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
        init = f"yakiire telemetry init{usage_read.home_flag(root)}"
        typer.echo(f"Not initialised: run `{init}` (looked in {printable(str(root))}).", err=True)
        raise typer.Exit(2) from None
    except (OSError, ValueError, RecursionError):
        loaded = None
    if not isinstance(loaded, dict):
        typer.echo(
            f"{printable(str(path))} cannot be read as an identity file. Move it away and run "
            f"`yakiire telemetry init{usage_read.home_flag(root)}` (a new random user reference "
            "is created).",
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
        where = f" ({printable(str(error.filename))})" if error.filename else ""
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
        shown = printable(str(_identity_path(root)))
        typer.echo(f"Already initialised: {shown} (left unchanged).")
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
    typer.echo(
        f"Initialised {printable(str(root))}. Collection is OFF until you run "
        "`yakiire telemetry enable`."
    )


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
    where = f" --home {usage_read.paste_safe(root)}" if home is not None else ""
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


def _absolute_entries(path_text: str) -> str:
    """The absolute entries of a PATH text, in their order: an empty or relative one is dropped,
    because it names the working folder or a folder below it."""
    return os.pathsep.join(item for item in path_text.split(os.pathsep) if os.path.isabs(item))


def default_hook_path() -> str | None:
    """The `yakiire-hook` that belongs to the running Python, else the first one on an absolute
    folder of PATH, else None. The working folder is never searched.

    `sys.executable` is deliberately NOT resolved: inside a venv it is a symlink into the
    interpreter's own install directory, where no console script exists.
    """
    beside = os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "yakiire-hook")
    if os.path.isfile(beside) and os.access(beside, os.X_OK):
        return beside
    # each folder is given with the name: for a bare name Windows searches the working folder
    # first, even when a search path is passed. With no PATH the system default is read the same
    # way, its `.` entry dropped
    for folder in _absolute_entries(os.environ.get("PATH", os.defpath)).split(os.pathsep):
        if folder:
            found = shutil.which(os.path.join(folder, "yakiire-hook"))
            if found:
                return os.path.abspath(found)
    return None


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


def _hook_environment(source: Mapping[str, str]) -> dict[str, str]:
    """A new environment for the hook `verify` starts: the HOOK_ENV_NAMES that `source` sets, PATH
    as its absolute entries only, and `DO_NOT_TRACK=1`."""
    kept = {name: source[name] for name in HOOK_ENV_NAMES if name in source and name != "PATH"}
    search = _absolute_entries(source.get("PATH", ""))
    # an empty PATH would name the working folder, so it is left out
    path = {"PATH": search} if search else {}
    return {**kept, **path, "DO_NOT_TRACK": "1"}


def check_hook(path: str) -> str | None:
    """None when `path` is a hook that starts, stays silent and exits 0; otherwise why it is not.

    It runs the hook once with empty input and `DO_NOT_TRACK=1`, so checking never writes an event.
    The hook does not get our environment: it gets the HOOK_ENV_NAMES that are set, with PATH cut to
    its absolute entries (left out when it has none), so a token or key that we hold in any other
    variable does not reach it.

    Two LOW limits of the S12 read are accepted: there is no process-group kill, and the captured
    output has no size cap. The program is the user's own hook, and the timeout kills it.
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
            env=_hook_environment(os.environ),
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
        typer.echo(f"FAIL  {printable(problem)}", err=True)
        raise typer.Exit(1)
    typer.echo(f"ok  {printable(path)} starts, stays silent and exits 0 (run with DO_NOT_TRACK=1)")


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
        if fileio.is_directory(folder) and not os.access(folder, os.R_OK | os.X_OK):
            # The hook opens each folder to reach the file inside it, which needs the read bit
            return f"NO ({printable(str(folder))} has no read permission: the hook cannot open it)"
    if not (fileio.is_directory(spool_dir) and os.access(spool_dir, os.W_OK | os.X_OK)):
        return f"NO (the spool directory {printable(str(spool_dir))} is missing or not writable)"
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
    files = sorted(spool_dir.glob("*.jsonl")) if fileio.is_directory(spool_dir) else []
    dropped = root / "telemetry" / "dropped.count"
    typer.echo(f"state directory   {printable(str(root))}")
    typer.echo(f"collection        {'ON' if identity.get('enabled') is True else 'OFF'}")
    typer.echo(f"emitting          {_emitting(identity, spool_dir)}")
    hook_home = Path(hook._home())
    if hook_home.resolve() != root.resolve():
        typer.echo(
            f"hook state        the hook looks in {printable(str(hook_home))} unless it was "
            f"installed with --home {printable(str(root))}"
        )
    typer.echo(f"team              {privacy.clean_token(identity.get('team'), 64) or '-'}")
    plain, spool_bytes, odd = _spool_summary(files)
    odd_note = f", {odd} not a plain file" if odd else ""
    typer.echo(f"spool             {plain} file(s), {spool_bytes} bytes{odd_note}")
    typer.echo(f"dropped (cap)     {dropped.stat().st_size if dropped.exists() else 0}")
    typer.echo(f"emitter errors    {_error_summary(root / 'telemetry' / 'emitter-errors.jsonl')}")
    typer.echo("fields collected  " + ", ".join(privacy.ENVELOPE_FIELDS))
    typer.echo("never collected   " + ", ".join(sorted(privacy.DENYLIST)))


@app.command()
def top(
    by: Annotated[
        str,
        typer.Option(
            help="Rank by `usage` (default), `agent` (completed model-chosen calls) or `user` "
            "(typed commands). Ties go to the larger usage, then the name."
        ),
    ] = "usage",
    days: Annotated[int, typer.Option(min=1, help="Look back this many days.")] = 28,
    limit: Annotated[
        int | None,
        typer.Option(min=1, show_default="20, or every row with --all", help="Rows to show."),
    ] = None,
    show_all: Annotated[
        bool,
        typer.Option(
            "--all",
            help="Also list available skills with no use in the window (not typed, completed or "
            "attempted in the last --days days), with zero counts, and add a `from` column "
            "(`origin` in --json). Shows every row unless --limit is given. Reads skill folders, "
            "plugins and settings.json, as `unused` does; project skills only with --skills-dir.",
        ),
    ] = False,
    only: Annotated[str | None, typer.Option(help=top_filter.HELP)] = None,
    source: Annotated[
        str,
        typer.Option(
            help="`transcripts` (read Claude Code's own session files; works with no setup and "
            "stores nothing) or `spool` (events recorded by the opt-in hook collector)."
        ),
    ] = "transcripts",
    config_dir: Annotated[
        Path | None,
        typer.Option(
            "--config-dir",
            help="Claude config directory (default: $CLAUDE_CONFIG_DIR or ~/.claude). With "
            "--source transcripts its projects folder is read; with --all its skills, plugins "
            "and settings.json are read too.",
        ),
    ] = None,
    projects_dir: Annotated[
        Path | None,
        typer.Option("--projects-dir", help="Transcripts directory (default: <config>/projects)."),
    ] = None,
    skills_dirs: Annotated[
        list[Path] | None,
        typer.Option(
            "--skills-dir",
            help="With --all: also count the skill folders in this directory (shown as `project`).",
        ),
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
    users     distinct people (from transcripts: 1 if typed or completed,
              0 if attempt-only)
    from      with --all: yours, project or the plugin name; - for a name not
              among the skills found: a built-in or plugin command, a plugin
              skill typed by its bare name, a switched-off or removed skill, a
              skill of a disabled plugin, or a project skill without
              --skills-dir
    """
    _check_top_options(by, source, config_dir, show_all, skills_dirs, home, projects_dir)
    top_filter.check(only, show_all)
    config = _config_dir(config_dir) if show_all or config_dir is not None else None
    since = int(time.time() * 1000) - days * DAY_MS
    loaded = usage_read.load_usage(source, home, projects_dir, since, config)
    found = inventory.read_inventory(config, skills_dirs or []) if show_all and config else None
    origins = None if found is None else {skill.name: skill.origin for skill in found.available}
    ranked = derive.usage_by_skill(loaded.rows, since_ms=since)
    rows = derive.sort_usage(
        ranked if origins is None else derive.with_zero_rows(ranked, origins), by
    )
    rows, unlisted = top_filter.keep(rows, only, origins)
    report = rows[: limit if limit is not None else (None if show_all else DEFAULT_TOP_LIMIT)]
    invalid_names = sum(1 for item in ranked if item.skill.startswith(INVALID_NAME_PREFIX))
    left_out = derive.eval_excluded(loaded.rows, since_ms=since)
    if as_json:
        head = {"source": source, "window_days": days}
        if by != "usage" or found is not None:
            head["by"] = by
        extra = (
            {}
            if found is None
            else {"available": len(found.available), **inventory_report.json_fields(found)}
        )
        payload = {
            **head,
            **top_filter.json_head(only, unlisted),
            "unreadable_lines": loaded.unreadable_lines,
            "invalid_name_skills": invalid_names,
            "eval_excluded": left_out,
            **loaded.json_extra,
            **extra,
            "skills_total": len(rows),
            "truncated": len(report) < len(rows),
            "skills": [_as_dict(item, origins) for item in report],
        }
        typer.echo(json.dumps(payload, indent=2))
        return
    typer.echo(_top_header(origins is not None))
    for item in report:
        typer.echo(_top_line(item, origins))
    if not ranked:
        typer.echo("(no skill invocations in the window)")
        if source == "spool":
            typer.echo(
                "hint: this read the hook spool. No hooks installed? Claude Code's own session "
                "files need none: run `yakiire top` without --source spool",
                err=True,
            )
    if origins is not None and any(not (item.usage or item.attempts) for item in report):
        typer.echo(
            f"(rows with all zeros: not used under that name in the last {_days(days)}; "
            "not proof a skill is never used)"
        )
    top_filter.echo_footer(only, bool(report), unlisted, _days(days))
    if len(report) < len(rows):
        typer.echo(f"(showing {len(report)} of {len(rows)}: --limit N shows more)", err=True)
    for note in loaded.notes:
        typer.echo(f"note: {note}", err=True)
    eval_note(left_out)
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
    if found is not None and origins is not None and config is not None:
        zero_rows = sum(1 for item in rows if not (item.usage or item.attempts))
        if zero_rows:
            typer.echo(
                f"note: {zero_rows} of {len(rows)} row(s) have all zeros: not used under that "
                f"name in the last {_days(days)}, which is not the same as never used",
                err=True,
            )
        inventory_report.notes(found, config)
        inventory_report.problem_notes(
            found, sorted(item.skill for item in ranked if item.skill not in origins)
        )


def _check_top_options(
    by: str,
    source: str,
    config_dir: Path | None,
    show_all: bool,
    skills_dirs: list[Path] | None,
    home: Path | None,
    projects_dir: Path | None,
) -> None:
    """Refuse a mistaken option before anything is read, so it is not reported as a missing
    config directory."""
    if by not in derive.SORT_FIELDS:
        raise typer.BadParameter(f"--by must be one of: {', '.join(derive.SORT_FIELDS)}")
    if skills_dirs and not show_all:
        raise typer.BadParameter("--skills-dir only applies with --all")
    if show_all:
        usage_read.check_source_options(source, home, projects_dir)
    elif config_dir is not None and source != "transcripts":
        raise typer.BadParameter("--config-dir only applies to --source transcripts, or with --all")


def _top_header(show_origin: bool) -> str:
    header = f"{'skill':<32} {'usage':>6} {'agent':>6} {'user':>5} {'attempts':>9} {'users':>6}"
    return f"{header} from" if show_origin else header


def _top_line(item: derive.SkillUsage, origins: dict[str, str] | None) -> str:
    line = (
        f"{item.skill:<32} {item.usage:>6} {item.agent:>6} {item.user:>5} "
        f"{item.attempts:>9} {item.users:>6}"
    )
    return line if origins is None else f"{line} {origins.get(item.skill, NO_ORIGIN)}"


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
    if not fileio.is_directory(config):
        if config_dir is not None:
            reason = "the path you gave with --config-dir is not a directory."
        elif os.environ.get("CLAUDE_CONFIG_DIR"):
            reason = "$CLAUDE_CONFIG_DIR points there: unset it or pass --config-dir."
        else:
            reason = "pass --config-dir (Claude Code keeps it in ~/.claude)."
        typer.echo(f"No Claude config directory at {printable(str(config))}: {reason}", err=True)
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
        typer.Option(
            "--config-dir",
            help="Claude config directory (default: $CLAUDE_CONFIG_DIR or ~/.claude).",
        ),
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
    never used available, and neither typed nor called by the model in the window
    """
    usage_read.check_source_options(source, home, projects_dir)
    config = _config_dir(config_dir)
    since = int(time.time() * 1000) - days * DAY_MS
    loaded = usage_read.load_usage(source, home, projects_dir, since, config)
    found = inventory.read_inventory(config, skills_dirs or [])
    ranked = derive.usage_by_skill(loaded.rows, since_ms=since)
    seen = {item.skill for item in ranked if item.usage or item.attempts}
    names = {skill.name for skill in found.available}
    never = sorted((s for s in found.available if s.name not in seen), key=_origin_order)
    outside = sorted(seen - names)
    attempt_only = sorted(
        item.skill for item in ranked if item.skill in names and not item.usage and item.attempts
    )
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
                    **inventory_report.json_fields(found),
                    "not_in_available": outside,
                    "attempt_only": attempt_only,
                    "eval_excluded": left_out,
                    "unreadable_lines": loaded.unreadable_lines,
                    **loaded.json_extra,
                    "truncated": len(shown) < len(never),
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
    typer.echo(f"used          {len(names & seen)}   in the last {_days(days)}")
    typer.echo(f"never used    {len(never)}   (not seen in the last {_days(days)})")
    typer.echo("")
    typer.echo(f"{'skill':<40} from")
    for skill in shown:
        typer.echo(f"{skill.name:<40} {skill.origin}")
    if len(shown) < len(never):
        typer.echo(f"(showing {len(shown)} of {len(never)}: --all lists every one)")
    _unused_notes(loaded, found, outside, left_out, config, attempt_only)


def _days(count: int) -> str:
    return f"{count} day" if count == 1 else f"{count} days"


def _unused_notes(
    loaded: Loaded,
    found: inventory.Inventory,
    outside: list[str],
    left_out: int,
    config: Path,
    attempt_only: list[str],
) -> None:
    for note in loaded.notes:
        typer.echo(f"note: {note}", err=True)
    inventory_report.notes(found, config)
    if attempt_only:
        typer.echo(
            f"note: {len(attempt_only)} skill(s) counted as used were only attempted (the model "
            f"called them but no result came back): {inventory_report.listed(attempt_only)}",
            err=True,
        )
    eval_note(left_out)
    if loaded.unreadable_lines:
        typer.echo(
            f"note: {loaded.unreadable_lines} {loaded.unit} line(s) could not be read", err=True
        )
    inventory_report.problem_notes(found, outside)


def _as_dict(item: derive.SkillUsage, origins: dict[str, str] | None = None) -> dict[str, object]:
    row: dict[str, object] = {
        "skill": item.skill,
        "usage": item.usage,
        "agent": item.agent,
        "user": item.user,
        "attempts": item.attempts,
        "users": item.users,
    }
    if origins is not None:
        row["origin"] = origins.get(item.skill)  # None: the name is not among the skills found
    return row
