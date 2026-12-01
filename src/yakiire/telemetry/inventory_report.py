"""What `unused` and `top --all` tell the reader about the skill inventory they read.

The notes go to stderr and the JSON fields are the same in both commands, so the two cannot drift
apart. Nothing here reads a file except two existence checks (`settings.json` in the config
directory and `.claude/settings.local.json` in the folder the command runs from); neither file is
opened.
"""

from pathlib import Path

import typer

from yakiire.core.terminal import printable
from yakiire.telemetry import inventory

MAX_LISTED_NAMES = 12


def listed(names: list[str]) -> str:
    """The first names, comma separated, with `...` when more were left out."""
    return ", ".join(names[:MAX_LISTED_NAMES]) + (" ..." if len(names) > MAX_LISTED_NAMES else "")


def notes(found: inventory.Inventory, config: Path) -> None:
    """Which files the list of available skills came from, and what is known not to be read."""
    shown = printable(str(config))
    settings = config / "settings.json"
    try:
        has_settings = settings.is_file()
    except OSError:  # a config directory that cannot be searched
        has_settings = True
    if not has_settings:
        source = f"no settings.json in {shown}"
    elif found.settings_readable:
        source = f"read from {shown}/settings.json"
    else:
        source = "settings.json could not be read"
    typer.echo(
        f"note: switched off: {found.switched_off} ({source}); plugins read: "
        f"{found.plugins_read} ({found.plugins_disabled} disabled)",
        err=True,
    )
    if not (found.available or found.switched_off or found.disabled_plugin_skills):
        typer.echo(
            f"note: no skills found under {shown}: check --config-dir or CLAUDE_CONFIG_DIR",
            err=True,
        )
    try:
        local = Path.cwd() / ".claude" / "settings.local.json"
        project_settings = local.is_file()
    except OSError:  # the working directory was removed
        project_settings = False
    if project_settings:
        typer.echo(
            "note: .claude/settings.local.json in this folder is not read: skills you switched "
            "off there still count as available",
            err=True,
        )


def problem_notes(found: inventory.Inventory, outside: list[str]) -> None:
    """What could not be read, and the names used that are not among the available skills."""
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
            f"note: --skills-dir {printable(empty)}: no skill folders found (missing, not a "
            "directory, or no <name>/SKILL.md inside)",
            err=True,
        )
    if outside:
        typer.echo(
            f"note: {len(outside)} skill name(s) were used but are not among the available skills "
            f"(built-in skills, plugin commands, or switched off): {listed(outside)}",
            err=True,
        )


def json_fields(found: inventory.Inventory) -> dict[str, object]:
    """The inventory facts as `--json` fields, in the order `unused --json` has always used."""
    return {
        "switched_off": found.switched_off,
        "switched_off_skills": list(found.switched_off_skills),
        "plugins_read": found.plugins_read,
        "plugins_disabled": found.plugins_disabled,
        "disabled_plugin_skills": found.disabled_plugin_skills,
        "unreadable": found.unreadable,
        "settings_readable": found.settings_readable,
        "skills_dirs_without_skills": list(found.empty_project_dirs),
    }
