"""The hook-only measure: how often each skill is used, read straight from the spool.

This is the spike's slice of S05 5.4 and 5.6. With no OpenTelemetry feed (D-S05-10) an
invocation exists in exactly two ways:

* the user typed it: one `skill.user_typed` event;
* the model chose it and it completed: a `skill.agent_chosen` event whose `tool_use_id` is also
  carried by a `skill.loaded` or `skill.load_failed` event. A choice with no completion is an
  *attempt* (the call can fire PreToolUse and never finish, e.g. when the budget runs out) and is
  reported separately, never counted as usage.

A Skill call can fire two hook groups and be spooled twice; rows that share `(event, tool_use_id)`
store once, keeping the smaller `(emitted_at, envelope_id)` (D-S05-9). Eval traffic is excluded
from every measure (D-S05-16). Lines that cannot be parsed are counted; valid JSON that is not
an event is ignored.
"""

import json
import os
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from yakiire.core.clock import parse_utc
from yakiire.telemetry import fileio, spool

_COMPLETIONS = frozenset({"skill.loaded", "skill.load_failed"})
# The hook never writes more than 4096 bytes a line; a longer one was not written by it.
MAX_SPOOL_LINE_BYTES = 64 * 1024
# The hook stops a day file at its own cap; one far past that was not written by the hook.
MAX_SPOOL_FILE_BYTES = 2 * spool.SPOOL_ACTIVE_CAP
# Limits on one whole read, newest files first. A real window holds a few hundred events to a few
# thousand; these are generous, and past them a planted spool could cost minutes or gigabytes.
MAX_SPOOL_TOTAL_BYTES = 4 * spool.SPOOL_ACTIVE_CAP
MAX_SPOOL_LINES = 2_000_000
MAX_SPOOL_ROWS = 200_000
# Every kept field is a short string (the hook writes names and ids up to 129 characters), or a
# bool for `is_eval`. Anything else in these fields is not from the hook.
MAX_FIELD_CHARS = 256
# Only these fields are read by the measures below; every other field of a line is dropped.
_KEPT_FIELDS = (
    "event",
    "skill",
    "tool_use_id",
    "user_ref",
    "session_id",
    "prompt_id",
    "envelope_id",
    "emitted_at",
    "is_eval",
)
# A day's file is last written on that day, so one whose last write is more than a day before the
# window cannot hold an event inside it. The day of margin covers clock skew and time zones.
_WINDOW_MARGIN_MS = 86_400_000


@dataclass(frozen=True, slots=True)
class SkillUsage:
    skill: str
    usage: int
    agent: int
    user: int
    attempts: int
    users: int


@dataclass(frozen=True, slots=True)
class SpoolRead:
    rows: tuple[dict[str, object], ...]
    unreadable_lines: int
    unreadable_files: int = 0  # a named pipe, a link, a directory, a huge file or an unopenable one
    skipped_old_files: int = 0  # files with data that end before the window and so were not read
    capped: bool = False  # a limit on the whole read was reached: older events were left out
    first_event_ms: int | None = None  # the earliest event time seen, in the files that were read


def read_spool(spool_dir: Path, since_ms: int | None = None) -> SpoolRead:
    """The events of the `*.jsonl` files of the directory, oldest first.

    The spool is read as untrusted, newest file first, within the limits above: when a limit is
    reached the older events are left out (`capped`). A file that is not a plain regular file, or
    is far larger than the hook ever writes, is counted and skipped, and so is a second name for a
    file already read. A line longer than `MAX_SPOOL_LINE_BYTES`, nested too deep to parse, or
    holding a field of the wrong type or size is counted as unreadable. Valid JSON that is not a
    skill event is ignored. With `since_ms`, a file last written long before the window is not read
    at all (nothing is ever pruned: a spool only grows) and events before the window are dropped.
    """
    chunks: list[list[dict[str, object]]] = []  # newest file first
    kept = lines_seen = bytes_read = 0
    unreadable_lines = unreadable_files = skipped_old = 0
    first_event_ms: int | None = None
    capped = False
    seen_files: set[tuple[int, int]] = set()
    floor = None if since_ms is None else since_ms - _WINDOW_MARGIN_MS
    for path in sorted(spool_dir.glob("*.jsonl"), reverse=True):
        if capped:
            break
        if since_ms is not None:
            verdict = _ended_before(path, since_ms)
            if verdict is not None:
                skipped_old += verdict
                continue
        try:
            handle = fileio.open_regular_file(path, MAX_SPOOL_FILE_BYTES)
        except OSError:
            unreadable_files += 1
            continue
        with handle:
            info = os.fstat(handle.fileno())
            if (info.st_dev, info.st_ino) in seen_files:
                continue  # another name for a file already read (a hard link)
            seen_files.add((info.st_dev, info.st_ino))
            if bytes_read + info.st_size > MAX_SPOOL_TOTAL_BYTES:
                capped = True
                break
            bytes_read += info.st_size
            file_rows: list[dict[str, object]] = []
            chunks.append(file_rows)
            for raw in fileio.capped_lines(handle, MAX_SPOOL_LINE_BYTES):
                lines_seen += 1
                if lines_seen > MAX_SPOOL_LINES or kept >= MAX_SPOOL_ROWS:
                    capped = True
                    break
                if raw is None:
                    unreadable_lines += 1
                    continue
                if not raw.strip():
                    continue
                try:
                    row = json.loads(raw)
                except (ValueError, RecursionError):
                    unreadable_lines += 1
                    continue
                if not isinstance(row, dict):
                    unreadable_lines += 1
                    continue
                stamp = _time_ms(row.get("emitted_at"))
                if stamp is not None and (first_event_ms is None or stamp < first_event_ms):
                    first_event_ms = stamp
                event, malformed = _validated(row)
                if malformed:
                    unreadable_lines += 1
                    continue
                if event is None or (floor is not None and (stamp is None or stamp < floor)):
                    continue
                file_rows.append(event)
                kept += 1
    rows = tuple(row for chunk in reversed(chunks) for row in chunk)
    return SpoolRead(rows, unreadable_lines, unreadable_files, skipped_old, capped, first_event_ms)


def _time_ms(value: object) -> int | None:
    if not isinstance(value, str):
        return None
    try:
        return parse_utc(value)
    except ValueError:
        return None


def _validated(row: dict[str, object]) -> tuple[dict[str, object] | None, bool]:
    """(the fields of `row` the measures read, whether the row is malformed).

    Malformed: a kept field of the wrong type or size. Not malformed but None: valid JSON that
    is not a skill event (nothing to count), which is ignored.
    """
    kept: dict[str, object] = {}
    for key in _KEPT_FIELDS:
        if key not in row:
            continue
        value = row[key]
        if key == "is_eval":
            fits = isinstance(value, bool)
        else:
            fits = isinstance(value, str) and len(value) <= MAX_FIELD_CHARS
        if not fits:
            return None, True
        kept[key] = value
    return (kept if "skill" in kept else None), False


def _ended_before(path: Path, since_ms: int) -> int | None:
    """None to read the file; 1 or 0 to skip it (1 when it held data, so the spool is older).

    Only a regular file can be skipped as old: anything else (a pipe, a link, a directory) goes
    on to be counted as unreadable, whatever its timestamp says.
    """
    try:
        info = os.lstat(path)
    except OSError:
        return None  # let the open report it
    if not stat.S_ISREG(info.st_mode):
        return None
    last_written_ms = info.st_mtime_ns // 1_000_000
    if last_written_ms >= since_ms - _WINDOW_MARGIN_MS:
        return None
    return 1 if info.st_size > 0 else 0


def _order_key(row: dict[str, object]) -> tuple[str, str]:
    return str(row.get("emitted_at", "")), str(row.get("envelope_id", ""))


def _dedupe_key(row: dict[str, object]) -> tuple[str, ...]:
    """What makes two rows the same occurrence.

    A tool call is `(event, tool_use_id)` (D-S05-9). A typed command has no tool call, so the same
    command seen by two hook scopes would otherwise count twice: it is identified by who typed it,
    in which session and prompt, and which skill [OWN:typed-dedupe]. A row with none of these ids
    is never merged with another, because without an id a repeat cannot be told from a second
    command; the envelope id (unique per emission) stands in.
    """
    event = str(row.get("event"))
    tool_use_id = row.get("tool_use_id")
    if isinstance(tool_use_id, str):
        return (event, tool_use_id)
    if event == "skill.user_typed":
        parts = (row.get("user_ref"), row.get("session_id"), row.get("prompt_id"), row.get("skill"))
        if all(isinstance(part, str) and part for part in parts):
            return (event, *map(str, parts))
    return ("", str(row.get("envelope_id")))


def dedupe(rows: Iterable[dict[str, object]]) -> list[dict[str, object]]:
    """One row per occurrence (see `_dedupe_key`); the earliest `(emitted_at, envelope_id)` wins."""
    kept: dict[tuple[str, ...], dict[str, object]] = {}
    for row in rows:
        key = _dedupe_key(row)
        if key not in kept or _order_key(row) < _order_key(kept[key]):
            kept[key] = row
    return sorted(kept.values(), key=_order_key)


def _in_window(row: dict[str, object], since_ms: int | None) -> bool:
    if since_ms is None:
        return True
    try:
        return parse_utc(str(row.get("emitted_at"))) >= since_ms
    except ValueError:
        return False


def eval_excluded(rows: Iterable[dict[str, object]], since_ms: int | None = None) -> int:
    """How many events (after the dedupe, inside the window) are tagged eval and so left out of
    every measure. Reported so that leaving them out is never silent."""
    return sum(
        1
        for row in dedupe(rows)
        if row.get("is_eval") is True
        and isinstance(row.get("skill"), str)
        and _in_window(row, since_ms)
    )


def usage_by_skill(
    rows: Iterable[dict[str, object]], since_ms: int | None = None
) -> list[SkillUsage]:
    """Usage per skill, most used first (ties by name)."""
    usable = [
        row
        for row in dedupe(rows)
        if row.get("is_eval") is not True
        and isinstance(row.get("skill"), str)
        and _in_window(row, since_ms)
    ]
    typed: dict[str, list[str]] = {}
    chosen: dict[str, dict[str, object]] = {}
    completed: dict[str, dict[str, object]] = {}
    for row in usable:
        event, skill = row.get("event"), str(row["skill"])
        if event == "skill.user_typed":
            typed.setdefault(skill, []).append(str(row.get("user_ref")))
        elif isinstance(row.get("tool_use_id"), str):
            target = (
                chosen
                if event == "skill.agent_chosen"
                else completed
                if event in _COMPLETIONS
                else None
            )
            if target is not None:
                target.setdefault(str(row["tool_use_id"]), row)
    users: dict[str, set[str]] = {}
    agent_count: dict[str, int] = {}
    attempts: dict[str, int] = {}
    for row in completed.values():
        skill = str(row["skill"])
        agent_count[skill] = agent_count.get(skill, 0) + 1
        users.setdefault(skill, set()).add(str(row.get("user_ref")))
    for tool_use_id, row in chosen.items():
        if tool_use_id not in completed:
            skill = str(row["skill"])
            attempts[skill] = attempts.get(skill, 0) + 1
    for skill, refs in typed.items():
        users.setdefault(skill, set()).update(refs)
    names = set(typed) | set(agent_count) | set(attempts)
    report = [
        SkillUsage(
            skill=name,
            usage=len(typed.get(name, [])) + agent_count.get(name, 0),
            agent=agent_count.get(name, 0),
            user=len(typed.get(name, [])),
            attempts=attempts.get(name, 0),
            users=len(users.get(name, set())),
        )
        for name in names
    ]
    return sorted(report, key=lambda item: (-item.usage, item.skill))


# The columns `top --by` can rank on. `attempts` is not one: a list led by calls that never
# returned would read as use, and `users` is one person's count from the session files.
SORT_FIELDS: tuple[str, ...] = ("usage", "agent", "user")


def with_zero_rows(items: Iterable[SkillUsage], names: Iterable[str]) -> list[SkillUsage]:
    """`items` plus an all-zero row for each name in `names` that has no row (a new list).

    A zero row means not typed, completed or attempted in the window, by exact name: it does not
    say the skill was never used.
    """
    kept = list(items)
    present = {item.skill for item in kept}
    return [*kept, *(SkillUsage(name, 0, 0, 0, 0, 0) for name in sorted(set(names) - present))]


def sort_usage(items: Iterable[SkillUsage], by: str = "usage") -> list[SkillUsage]:
    """`items` ranked by one column, largest first; a new list.

    Rows with no usage and no attempt come last, by name, and an attempt-only row sits before
    them. Ties go to the larger usage, then the name, so the order is always the same. With
    `by="usage"` and no zero rows this is exactly the order `usage_by_skill` returns.
    """
    if by not in SORT_FIELDS:
        raise ValueError(f"sort key must be one of: {', '.join(SORT_FIELDS)}")
    return sorted(
        items,
        key=lambda item: (
            not (item.usage or item.attempts),
            -getattr(item, by),
            -item.usage,
            item.skill,
        ),
    )
