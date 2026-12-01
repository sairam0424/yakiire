"""Where `top` and `unused` get their rows: the hook spool or Claude Code's own session files.

Each loader returns the rows plus what the reader must be told about how they were read (notes on
stderr, counters in `--json`). Nothing here writes anything.
"""

import os
import shlex
from dataclasses import dataclass
from pathlib import Path

import typer

from yakiire.core.clock import format_utc_ms
from yakiire.core.config import home_dir
from yakiire.core.errors import ConfigError
from yakiire.core.terminal import printable
from yakiire.telemetry import derive, fileio, privacy, transcripts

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


def paste_safe(path: Path) -> str:
    """`path` for a command the reader may paste: quoted for the shell when it is plain text, and
    shown escaped (so not pasteable, and not raw) when it holds control characters."""
    text = str(path)
    shown = printable(text)
    return shlex.quote(text) if shown == text else shown


def home_flag(root: Path) -> str:
    """` --home <root>` for a command that must name a state directory, or nothing when `root` is
    the one the commands use by default (a bad $YAKIIRE_HOME means there is no default to match)."""
    try:
        default: Path | None = home_dir()
    except (ConfigError, RuntimeError):
        default = None
    return "" if root == default else f" --home {paste_safe(root)}"


def load_spool(root: Path, since_ms: int) -> Loaded:
    spool_dir = root / "telemetry" / "spool"
    if not fileio.is_directory(spool_dir):
        shown = printable(str(spool_dir))
        init = f"yakiire telemetry init{home_flag(root)}"
        typer.echo(f"No spool at {shown}: run `{init}`.", err=True)
        raise typer.Exit(2)
    spooled = derive.read_spool(spool_dir, since_ms=since_ms)
    earlier_data = bool(spooled.skipped_old_files or spooled.unreadable_files or spooled.capped)
    notes = list(collection_started(spooled.first_event_ms, since_ms, earlier_data))
    if not (spooled.rows or spooled.unreadable_files or spooled.capped):
        notes.append(
            "the spool holds no event in this window (is collection on?), so this says nothing "
            "about use"
        )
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


LAST_MS = 253_402_300_799_999  # 9999-12-31T23:59:59.999Z, the last time a datetime can show


def date_of(ms: int) -> str:
    """The UTC date of a time in epoch milliseconds, kept between 1970 and the year 9999.

    A window can reach back before 1970 (a huge `--days`), and a file can claim a modification
    time far in the future; neither may stop a note from being printed.
    """
    return format_utc_ms(min(max(ms, 0), LAST_MS))[:10]


def _missing_history(directory: Path, given: bool) -> str:
    shown = printable(str(directory))
    config = directory.parent
    if not given and not fileio.is_directory(config):
        shown_config = printable(str(config))
        if os.environ.get("CLAUDE_CONFIG_DIR"):
            how = (
                "$CLAUDE_CONFIG_DIR points there: unset it, or pass --config-dir or --projects-dir."
            )
        else:
            how = (
                "set CLAUDE_CONFIG_DIR, or pass --config-dir or --projects-dir "
                "(Claude Code keeps it in ~/.claude)."
            )
        return f"No Claude config directory at {shown_config}: {how}"
    if given:
        return (
            f"No transcripts directory at {shown}: the path you gave with --projects-dir "
            "is not a directory."
        )
    return (
        f"No session history at {shown} yet: Claude Code creates it with your first session. "
        "Kept somewhere else? Set CLAUDE_CONFIG_DIR, or pass --config-dir or --projects-dir."
    )


def _below(path: str, directory: Path) -> str:
    """`path` relative to the sessions folder, so a note does not print the home directory."""
    try:
        return str(Path(path).relative_to(directory))
    except ValueError:
        return path


def _transcript_notes(
    result: transcripts.TranscriptRead, directory: Path, since_ms: int
) -> list[str]:
    """What the reader must be told: what was read, what was not, and how far back it can see."""
    notes = [f"read {result.files_read} transcript file(s); nothing was stored or changed"]
    if result.unreadable_files:
        notes.append(f"{result.unreadable_files} transcript file(s) could not be opened")
    if result.unreadable_directories:
        notes.append(f"{result.unreadable_directories} directory(ies) could not be listed")
    if result.problem_paths:
        total = result.unreadable_files + result.unreadable_directories
        more = total - len(result.problem_paths)
        listed = "; ".join(printable(_below(path, directory)) for path in result.problem_paths)
        notes.append(
            f"could not open or list: {listed}" + (f" and {more} more" if more > 0 else "")
        )
    skipped = [
        f"{count} {what}"
        for count, what in (
            (result.symlinks_skipped, "symlink(s)"),
            (result.special_skipped, "special file(s)"),
        )
        if count
    ]
    if skipped:
        notes.append(
            f"{' and '.join(skipped)} under the sessions folder were skipped unread (links are "
            "never followed, so a history kept behind one is not counted)"
        )
    nothing_opened = not (
        result.files_read or result.unreadable_files or result.unreadable_directories
    )
    oldest = result.oldest_session_ms
    if nothing_opened and oldest is None:
        notes.append(f"no session files under {printable(str(directory))}: nothing can be counted")
    elif nothing_opened:
        notes.append("no session file was written in this window, so this says nothing about use")
    if oldest is not None and oldest > since_ms + DAY_MS:
        notes.append(
            f"the oldest session file was last written {date_of(oldest)}, after this window starts "
            f"({date_of(since_ms)}): earlier use may not be recorded (Claude Code deletes old "
            "sessions)"
        )
    return notes


def load_transcripts(
    projects_dir: Path | None, since_ms: int, config_dir: Path | None = None
) -> Loaded:
    """Rows from the session files under `projects_dir`, else `<config_dir>/projects`, else the
    default. Only a `projects_dir` the caller was given counts as one the reader named."""
    try:
        if projects_dir is not None:
            directory = projects_dir
        elif config_dir is not None:
            directory = config_dir / "projects"
        else:
            directory = transcripts.default_projects_dir()
    except RuntimeError:  # `~user` that does not exist, or no home directory to expand
        typer.echo(
            "Cannot work out the transcripts directory: CLAUDE_CONFIG_DIR (or the home directory) "
            "cannot be expanded. Set it to an absolute path or pass --projects-dir.",
            err=True,
        )
        raise typer.Exit(2) from None
    if not fileio.is_directory(directory):
        typer.echo(_missing_history(directory, projects_dir is not None), err=True)
        raise typer.Exit(2)
    typer.echo(
        f"scanning {printable(str(directory))} (a long history can take a minute) ...", err=True
    )
    result = transcripts.read_transcripts(directory, since_ms=since_ms)
    oldest = result.oldest_session_ms
    return Loaded(
        result.rows,
        "transcript",
        result.unreadable_lines,
        {
            "transcript_files_read": result.files_read,
            "unreadable_files": result.unreadable_files,
            "unreadable_directories": result.unreadable_directories,
            "symlinks_skipped": result.symlinks_skipped,
            "special_skipped": result.special_skipped,
            "oldest_session_file": None if oldest is None else date_of(oldest),
        },
        tuple(_transcript_notes(result, directory, since_ms)),
    )


def check_source_options(source: str, home: Path | None, projects_dir: Path | None) -> None:
    """Refuse an option that does not go with the chosen source (before anything is read)."""
    if source not in USAGE_SOURCES:
        raise typer.BadParameter(f"source must be one of: {', '.join(USAGE_SOURCES)}")
    if projects_dir is not None and source != "transcripts":
        raise typer.BadParameter("--projects-dir only applies to --source transcripts")
    if home is not None and source != "spool":
        raise typer.BadParameter("--home only applies to --source spool")


def load_usage(
    source: str,
    home: Path | None,
    projects_dir: Path | None,
    since_ms: int,
    config_dir: Path | None = None,
) -> Loaded:
    check_source_options(source, home, projects_dir)
    if source == "spool":
        return load_spool((home if home is not None else home_dir()), since_ms)
    return load_transcripts(projects_dir, since_ms, config_dir)


def eval_note(count: int) -> None:
    if count:
        typer.echo(
            f"note: {count} eval-tagged event(s) were left out of the numbers (YAKIIRE_EVAL=1 in "
            "the environment of the hook marks eval traffic)",
            err=True,
        )
