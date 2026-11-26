"""`yakiire telemetry ...`: set up consent, print the hook configuration, read usage back.

Two deliberate limits of this slice, both written down in the output so nobody is surprised:

* `enable` only flips the consent flag; it does NOT edit any agent settings file. Installing the
  hooks is `hooks print` plus a human decision (D-S05-18: opt-in per machine).
* `top` reads the spool directly (the hook-only measure); the database rollup comes later.
"""

import json
import os
import secrets
import shutil
import sys
import time
from pathlib import Path
from typing import Annotated, Any

import typer

from yakiire.core.config import home_dir
from yakiire.telemetry import derive, privacy

app = typer.Typer(
    help="Usage telemetry: collect safe hook events and read them back.",
    no_args_is_help=True,
    add_completion=False,
)

HomeOption = Annotated[
    Path | None,
    typer.Option("--home", help="State directory (default: $YAKIIRE_HOME or ~/.yakiire)."),
]
SUPPORTED_AGENTS = ("claude-code",)
DEFAULT_ENDPOINT = "http://127.0.0.1:4318"
HOOK_TIMEOUT_SECONDS = 5
DAY_MS = 86_400_000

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
    if not path.is_file():
        typer.echo(f"Not initialised: run `yakiire telemetry init` (looked in {root}).", err=True)
        raise typer.Exit(2)
    loaded = json.loads(path.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, dict) else {}


def _save_identity(root: Path, identity: dict[str, Any]) -> None:
    path = _identity_path(root)
    temporary = path.with_suffix(".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(identity, indent=2) + "\n")
    os.replace(temporary, path)


def _check_agent(agent: str) -> None:
    if agent not in SUPPORTED_AGENTS:
        raise typer.BadParameter(f"only {', '.join(SUPPORTED_AGENTS)} is supported, got {agent!r}")


@app.command()
def init(home: HomeOption = None) -> None:
    """Create the private state directories and an opaque, random user reference."""
    root = _root(home)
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
    _save_identity(root, identity)
    typer.echo(f"Initialised {root}. Collection is OFF until you run `yakiire telemetry enable`.")


@app.command()
def enable(
    agent: Annotated[str, typer.Option(help="Agent to collect from.")] = "claude-code",
    team: Annotated[str | None, typer.Option(help="Optional team slug.")] = None,
    home: HomeOption = None,
) -> None:
    """Turn collection on for this machine. Does not edit any agent settings."""
    _check_agent(agent)
    root = _root(home)
    identity = _load_identity(root)
    if team is not None and privacy.clean_token(team, 64) is None:
        raise typer.BadParameter("team must be a short slug (letters, digits, . _ : / - [ ])")
    identity["enabled"] = True
    identity["team"] = team if team is not None else identity.get("team")
    _save_identity(root, identity)
    typer.echo("Collection is ON for this machine.")
    typer.echo("No agent settings were changed. Print the hooks and install them yourself:")
    typer.echo(f"  yakiire telemetry hooks print --agent {agent} --format settings")


@app.command()
def disable(home: HomeOption = None) -> None:
    """Turn collection off; the emitter then writes nothing."""
    root = _root(home)
    identity = _load_identity(root)
    identity["enabled"] = False
    _save_identity(root, identity)
    typer.echo("Collection is OFF for this machine.")


def _default_exe() -> str:
    found = shutil.which("yakiire-hook")
    return found if found else str(Path(sys.executable).resolve().parent / "yakiire-hook")


def build_hook_groups(exe: str, agent: str, all_tools: bool) -> dict[str, list[dict[str, Any]]]:
    """The `hooks` object for Claude Code (S05 4.2): one command handler per group."""
    handler = {
        "type": "command",
        "command": exe,
        "args": ["--agent", agent],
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
def hooks_print(
    action: Annotated[str, typer.Argument(help="Only `print` exists.")],
    agent: Annotated[str, typer.Option(help="Agent to print for.")] = "claude-code",
    format: Annotated[
        str, typer.Option(help="`plugin` or `settings`: same object today.")
    ] = "settings",
    exe: Annotated[str | None, typer.Option(help="Absolute path of yakiire-hook.")] = None,
    all_tools: Annotated[
        bool, typer.Option("--all-tools", help="Also hook every tool call.")
    ] = False,
) -> None:
    """Print the hook configuration as JSON. Nothing is written anywhere."""
    if action != "print":
        raise typer.BadParameter("the only action is `print`")
    _check_agent(agent)
    if format not in ("plugin", "settings"):
        raise typer.BadParameter("format must be `plugin` or `settings`")
    path = exe if exe is not None else _default_exe()
    if not os.path.isabs(path):
        raise typer.BadParameter(
            "--exe must be an absolute path: GUI-launched agents may lack PATH"
        )
    typer.echo(json.dumps({"hooks": build_hook_groups(path, agent, all_tools)}, indent=2))


@app.command()
def status(home: HomeOption = None) -> None:
    """Show consent, what is spooled, and exactly which fields are collected."""
    root = _root(home)
    identity = _load_identity(root)
    spool_dir = root / "telemetry" / "spool"
    files = sorted(spool_dir.glob("*.jsonl")) if spool_dir.is_dir() else []
    dropped = root / "telemetry" / "dropped.count"
    errors = root / "telemetry" / "emitter-errors.jsonl"
    typer.echo(f"state directory   {root}")
    typer.echo(f"collection        {'ON' if identity.get('enabled') is True else 'OFF'}")
    typer.echo(f"team              {identity.get('team') or '-'}")
    typer.echo(
        f"spool             {len(files)} file(s), {sum(f.stat().st_size for f in files)} bytes"
    )
    typer.echo(f"dropped (cap)     {dropped.stat().st_size if dropped.exists() else 0}")
    typer.echo(f"emitter errors    {sum(1 for _ in errors.open('rb')) if errors.exists() else 0}")
    typer.echo("fields collected  " + ", ".join(privacy.ENVELOPE_FIELDS))
    typer.echo("never collected   " + ", ".join(sorted(privacy.DENYLIST)))


@app.command()
def top(
    by: Annotated[str, typer.Option(help="Only `usage` is available in this build.")] = "usage",
    days: Annotated[int, typer.Option(min=1, help="Look back this many days.")] = 28,
    limit: Annotated[int, typer.Option(min=1, help="Rows to show.")] = 20,
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
    home: HomeOption = None,
) -> None:
    """Skills ranked by use, from the hook spool (typed vs model-chosen, attempts, users)."""
    if by != "usage":
        raise typer.BadParameter("only --by usage exists in this build")
    root = _root(home)
    spool_dir = root / "telemetry" / "spool"
    if not spool_dir.is_dir():
        typer.echo(f"No spool at {spool_dir}: run `yakiire telemetry init`.", err=True)
        raise typer.Exit(2)
    spooled = derive.read_spool(spool_dir)
    since = int(time.time() * 1000) - days * DAY_MS
    report = derive.usage_by_skill(spooled.rows, since_ms=since)[:limit]
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "window_days": days,
                    "unreadable_lines": spooled.unreadable_lines,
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
    if spooled.unreadable_lines:
        typer.echo(f"note: {spooled.unreadable_lines} spool line(s) could not be read", err=True)


def _as_dict(item: derive.SkillUsage) -> dict[str, object]:
    return {
        "skill": item.skill,
        "usage": item.usage,
        "agent": item.agent,
        "user": item.user,
        "attempts": item.attempts,
        "users": item.users,
    }
