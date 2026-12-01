"""Where `top` and `unused` get their rows: the hook spool or Claude Code's own session files.

Each loader returns the rows plus what the reader must be told about how they were read (notes on
stderr, counters in `--json`). Nothing here writes anything.
"""

from dataclasses import dataclass
from pathlib import Path

import typer

from yakiire.core.clock import format_utc_ms
from yakiire.core.config import home_dir
from yakiire.telemetry import derive, privacy, transcripts

DAY_MS = 86_400_000
USAGE_SOURCES = ("spool", "transcripts")


@dataclass(frozen=True, slots=True)
class Loaded:
    """Usage rows from one source, plus what to tell the reader about how they were read."""

    rows: tuple[dict[str, object], ...]
    unit: str
    unreadable_lines: int
    json_extra: dict[str, object]
    notes: tuple[str, ...]


def collection_started(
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


def load_spool(root: Path, since_ms: int) -> Loaded:
    spool_dir = root / "telemetry" / "spool"
    if not spool_dir.is_dir():
        typer.echo(f"No spool at {spool_dir}: run `yakiire telemetry init`.", err=True)
        raise typer.Exit(2)
    spooled = derive.read_spool(spool_dir, since_ms=since_ms)
    earlier_data = bool(spooled.skipped_old_files or spooled.unreadable_files or spooled.capped)
    notes = list(collection_started(spooled.first_event_ms, since_ms, earlier_data))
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
    return Loaded(
        tuple(with_safe_skill(row) for row in spooled.rows),
        "spool",
        spooled.unreadable_lines,
        {"unreadable_files": spooled.unreadable_files, "spool_capped": spooled.capped},
        tuple(notes),
    )


def with_safe_skill(row: dict[str, object]) -> dict[str, object]:
    """A copy of `row` whose skill name is a valid name or `invalid:<hash>`.

    The hook only ever writes valid names, but the spool is a file anyone with access to the state
    directory can edit, and the name is printed in a table.
    """
    skill = row.get("skill")
    if not isinstance(skill, str):
        return row
    safe = privacy.safe_name(skill)
    return row if safe == skill else {**row, "skill": safe}


def load_transcripts(projects_dir: Path | None, since_ms: int) -> Loaded:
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
    return Loaded(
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


def check_source_options(source: str, home: Path | None, projects_dir: Path | None) -> None:
    """Refuse an option that does not go with the chosen source (before anything is read)."""
    if source not in USAGE_SOURCES:
        raise typer.BadParameter(f"source must be one of: {', '.join(USAGE_SOURCES)}")
    if projects_dir is not None and source != "transcripts":
        raise typer.BadParameter("--projects-dir only applies to --source transcripts")
    if home is not None and source != "spool":
        raise typer.BadParameter("--home only applies to --source spool")


def load_usage(source: str, home: Path | None, projects_dir: Path | None, since_ms: int) -> Loaded:
    check_source_options(source, home, projects_dir)
    if source == "spool":
        return load_spool((home if home is not None else home_dir()), since_ms)
    return load_transcripts(projects_dir, since_ms)


def eval_note(count: int) -> None:
    if count:
        typer.echo(
            f"note: {count} eval-tagged event(s) were left out of the numbers (YAKIIRE_EVAL=1 in "
            "the environment of the hook marks eval traffic)",
            err=True,
        )
