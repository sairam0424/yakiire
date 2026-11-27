"""Skill usage read out of Claude Code's own transcripts: a day-one view with no hooks installed.

Claude Code appends one JSON object per line to `~/.claude/projects/**/*.jsonl`. Three row shapes
carry what the hook-only measure needs (measured on real files, 2026-11-27):

* an assistant row with a `tool_use` block named `Skill` (`input.skill` is the name) is a
  model-chosen call, `skill.agent_chosen`;
* the user row that answers it holds a `tool_result` with the same id: `skill.loaded`, or
  `skill.load_failed` when `is_error` is true. A call with no answer is an attempt, as for hooks;
* a user row whose text holds `<command-name>/x</command-name>` is a typed command. It is a skill
  (or prompt command) only when an injected `isMeta` row follows within 3 rows (it is nearly
  always the next row): that is the expansion, the same event as the hook
  `UserPromptExpansion`. A built-in local command (`/model`, `/mcp`) is followed by
  `<local-command-stdout>` instead and is not counted.

The transcript format is not a public contract. This reader therefore counts what it cannot use
(`unreadable_lines`, `unreadable_files`) instead of guessing, and an empty result with files read is
the sign that the format has changed.

Privacy: rows are built field by field from the same allowlist as the hook envelope. No message
text, tool input, tool result, argument or working directory is copied; the working directory is
read once to tag eval traffic and dropped. Skill names are model-controlled and are validated.
Files are read, never written; symlinks are not followed.
"""

import json
import os
import re
import stat
import sys
from collections.abc import Iterator, Mapping
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass
from itertools import repeat
from pathlib import Path
from typing import BinaryIO

from yakiire.core.clock import parse_utc
from yakiire.telemetry import hook, privacy

MAX_LINE_BYTES = 8 * 1024 * 1024
LOOKAHEAD_ROWS = 3  # measured: 200 of 204 expansions are the next row, 2 more two rows on
LOCAL_USER_REF = "local"
AGENT = "claude-code"
SCHEMA = 1
PARALLEL_MIN_FILES = 256  # below this a process pool costs more than it saves
MAX_WORKERS = 8

_CHUNK_BYTES = 1 << 20
_SKILL_MARKER = b'"Skill"'
_COMMAND_MARKER = b"command-name"
_RESULT_MARKER = b'"tool_result"'
_COMMAND = re.compile(r"<command-name>\s*/?([A-Za-z0-9:_.-]{1,80})\s*</command-name>")
_COMMAND_HEAD_CHARS = 400
_LOCAL_OUTPUT = ("<local-command-stdout>", "<local-command-stderr>")

Row = dict[str, object]
_Outcome = tuple[list[Row], int] | None


@dataclass(frozen=True, slots=True)
class TranscriptRead:
    rows: tuple[Row, ...]
    files_read: int
    unreadable_lines: int
    unreadable_files: int


@dataclass(frozen=True, slots=True)
class _Where:
    """Who a row belongs to and when: the two things every counted row must have."""

    session_id: str
    emitted_at: str
    at_ms: int


@dataclass(frozen=True, slots=True)
class _Pending:
    """A model-chosen call waiting for its answer, with what its answer row must repeat."""

    skill: str
    session_id: str
    agent_id: str | None
    is_eval: bool


@dataclass(frozen=True, slots=True)
class _TypedCommand:
    """A typed command waiting to learn whether it expanded, with rows left to look at."""

    row: Row
    left: int


def default_projects_dir(environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    configured = env.get("CLAUDE_CONFIG_DIR")
    base = Path(configured).expanduser() if configured else Path.home() / ".claude"
    return base / "projects"


def read_transcripts(
    projects_dir: Path, since_ms: int | None = None, *, workers: int | None = None
) -> TranscriptRead:
    """Every skill call and typed expansion in the `.jsonl` files under `projects_dir`.

    `since_ms` keeps rows at or after that time and skips files not touched since (a file cannot
    hold a row newer than its modification time). A missing directory reads as empty. Large
    histories are read by several processes; `workers=1` forces one, and any trouble starting or
    running the pool falls back to one process with the same result.
    """
    paths = _candidate_files(projects_dir, since_ms)
    outcomes = _scan_all(paths, since_ms, workers)
    rows: list[Row] = []
    files_read = unreadable_lines = unreadable_files = 0
    for outcome in outcomes:
        if outcome is None:
            unreadable_files += 1
            continue
        found, unreadable = outcome
        files_read += 1
        rows.extend(found)
        unreadable_lines += unreadable
    return TranscriptRead(tuple(rows), files_read, unreadable_lines, unreadable_files)


def _worker_count(files: int, workers: int | None) -> int:
    if workers is not None:
        return max(1, workers)
    if files < PARALLEL_MIN_FILES:
        return 1
    return min(MAX_WORKERS, max(1, (os.cpu_count() or 2) - 2))


def _main_can_be_reimported() -> bool:
    """False for `python -` and the like: a spawned worker re-imports `__main__` by file name and
    would fail on `<stdin>`, printing a traceback per worker before the fallback ran."""
    main_file = getattr(sys.modules.get("__main__"), "__file__", None)
    return main_file is None or os.path.exists(main_file)


def _scan_all(paths: list[str], since_ms: int | None, workers: int | None) -> list["_Outcome"]:
    count = min(_worker_count(len(paths), workers), max(1, len(paths)))
    if count > 1 and _main_can_be_reimported():
        try:
            with ProcessPoolExecutor(max_workers=count) as pool:
                chunk = max(1, len(paths) // (count * 8))
                return list(pool.map(_scan_outcome, paths, repeat(since_ms), chunksize=chunk))
        except (OSError, BrokenProcessPool, NotImplementedError):
            pass  # no usable process pool here (restricted sandbox, a killed worker): go serial
    return [_scan_outcome(path, since_ms) for path in paths]


def _scan_outcome(path: str, since_ms: int | None) -> "_Outcome":
    """One file's result, or None when it cannot be opened or read (counted, never fatal)."""
    try:
        return _scan_file(path, since_ms)
    except OSError:
        return None


def _candidate_files(root: Path, since_ms: int | None) -> list[str]:
    found: list[str] = []
    for directory, subdirs, names in os.walk(root, followlinks=False):
        subdirs.sort()
        for name in sorted(names):
            path = os.path.join(directory, name)
            if not name.endswith(".jsonl") or os.path.islink(path):
                continue
            try:
                info = os.stat(path)
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode) and (
                since_ms is None or info.st_mtime * 1000 >= since_ms
            ):
                found.append(path)
    return found


def _scan_file(path: str, since_ms: int | None) -> tuple[list[Row], int]:
    with open(path, "rb") as handle:
        if not _has_markers(handle):
            return [], 0
        handle.seek(0)
        scanner = _Scanner(since_ms)
        for raw in _lines(handle):
            scanner.feed(raw)
    return scanner.rows, scanner.unreadable


def _has_markers(handle: BinaryIO) -> bool:
    """True if the file mentions `"Skill"` or `command-name` anywhere: a cheap C-speed pre-check.

    Read in chunks, not mapped: a mapped file that is truncated while it is scanned ends the
    process, and these are live files written by another program.
    """
    markers = (_SKILL_MARKER, _COMMAND_MARKER)
    overlap = max(len(marker) for marker in markers) - 1
    tail = b""
    while chunk := handle.read(_CHUNK_BYTES):
        window = tail + chunk
        if any(marker in window for marker in markers):
            return True
        tail = window[-overlap:]
    return False


def _lines(handle: BinaryIO) -> Iterator[bytes | None]:
    """Each line, one at a time; None stands for a line over MAX_LINE_BYTES, which is skipped."""
    while raw := handle.readline(MAX_LINE_BYTES + 1):
        if len(raw) > MAX_LINE_BYTES and not raw.endswith(b"\n"):
            while (rest := handle.readline(MAX_LINE_BYTES)) and not rest.endswith(b"\n"):
                pass  # drain the rest of the oversized line without keeping it
            yield None
        else:
            yield raw


def _parse(raw: bytes) -> Row | None:
    try:
        row = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return row if isinstance(row, dict) else None


def _blocks(row: Row) -> list[object]:
    message = row.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    return content if isinstance(content, list) else []


def _text(row: Row) -> str:
    """The row's text for marker checks only (a plain string, or the text of its blocks)."""
    message = row.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(
            str(block.get("text"))
            for block in content
            if isinstance(block, dict) and "text" in block
        )
    return ""


def _typed_name(row: Row) -> str | None:
    if row.get("type") != "user":
        return None
    message = row.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str):
        return None
    match = _COMMAND.search(content[:_COMMAND_HEAD_CHARS])
    return privacy.safe_name(match.group(1)) if match else None


def _envelope(
    event: str,
    where: _Where,
    *,
    envelope_id: str,
    skill: str,
    is_eval: bool,
    prompt_id: str | None = None,
    agent_id: str | None = None,
    tool_use_id: str | None = None,
    expansion_type: str | None = None,
) -> Row:
    """A hook-shaped row built field by field from the allowlist."""
    row: Row = {
        "schema": SCHEMA,
        "envelope_id": envelope_id,
        "emitted_at": where.emitted_at,
        "agent": AGENT,
        "event": event,
        "session_id": where.session_id,
    }
    for key, value in (
        ("prompt_id", prompt_id),
        ("agent_id", agent_id),
        ("tool_use_id", tool_use_id),
    ):
        if value is not None:
            row[key] = value
    row["skill"] = skill
    if expansion_type is not None:
        row["expansion_type"] = expansion_type
    row["user_ref"] = LOCAL_USER_REF
    row["is_eval"] = is_eval
    return row


class _Scanner:
    """The per-file state of one pass: answers still awaited, the command being judged, the rows."""

    __slots__ = ("pending", "rows", "since_ms", "typed", "unreadable")

    def __init__(self, since_ms: int | None) -> None:
        self.since_ms = since_ms
        self.rows: list[Row] = []
        self.pending: dict[str, _Pending] = {}
        self.typed: _TypedCommand | None = None
        self.unreadable = 0

    def feed(self, raw: bytes | None) -> None:
        if raw is None:
            self.unreadable += 1
            return
        if not self._worth_parsing(raw):
            return
        row = _parse(raw)
        if row is None:
            self.unreadable += 1
            return
        command = _typed_name(row)
        if self.typed is not None:
            self._judge_typed(row, ends_here=command is not None)
        if command is not None:
            self._start_typed(row, command)
        self._record_calls(row)
        self._record_answers(row)

    def _worth_parsing(self, raw: bytes) -> bool:
        if self.typed is not None or _SKILL_MARKER in raw or _COMMAND_MARKER in raw:
            return True
        if self.pending and _RESULT_MARKER in raw:
            return any(tool_use_id.encode() in raw for tool_use_id in self.pending)
        return False

    def _where(self, row: Row) -> _Where | None:
        session_id = privacy.clean_token(row.get("sessionId"), 64)
        stamp = row.get("timestamp")
        if session_id is None or not isinstance(stamp, str):
            return None
        try:
            return _Where(session_id, stamp, parse_utc(stamp))
        except ValueError:
            return None

    def _outside_window(self, where: _Where) -> bool:
        return self.since_ms is not None and where.at_ms < self.since_ms

    # --- typed commands -------------------------------------------------------------------------

    def _start_typed(self, row: Row, name: str) -> None:
        where = self._where(row)
        uuid = privacy.clean_token(row.get("uuid"), 64)
        prompt_id = privacy.clean_token(row.get("promptId"), 64)
        envelope_id = uuid or (f"typed-{prompt_id}" if prompt_id else None)
        if where is None or envelope_id is None:
            self.unreadable += 1
            return
        if self._outside_window(where):
            return
        counted = _envelope(
            "skill.user_typed",
            where,
            envelope_id=envelope_id,
            skill=name,
            is_eval=hook.is_eval_traffic(row.get("cwd"), {}),
            prompt_id=prompt_id,
            expansion_type="slash_command",
        )
        self.typed = _TypedCommand(counted, LOOKAHEAD_ROWS)

    def _judge_typed(self, row: Row, *, ends_here: bool) -> None:
        """The first row after a typed command that says what it was decides; the next command or
        running out of rows means it expanded into nothing (not counted)."""
        typed = self.typed
        if typed is None or ends_here:
            self.typed = None
        elif row.get("isMeta") is True:
            self.rows.append(typed.row)
            self.typed = None
        elif any(marker in _text(row) for marker in _LOCAL_OUTPUT):
            self.typed = None
        else:
            self.typed = _TypedCommand(typed.row, typed.left - 1) if typed.left > 1 else None

    # --- model-chosen calls ---------------------------------------------------------------------

    def _record_calls(self, row: Row) -> None:
        if row.get("type") != "assistant":
            return
        for index, block in enumerate(_blocks(row)):
            if not (
                isinstance(block, dict)
                and block.get("type") == "tool_use"
                and block.get("name") == "Skill"
            ):
                continue
            tool_use_id = privacy.clean_token(block.get("id"), 96)
            where = self._where(row)
            if tool_use_id is None or where is None:
                self.unreadable += 1
                continue
            if self._outside_window(where):
                continue
            tool_input = block.get("input")
            skill = privacy.safe_name(
                tool_input.get("skill") if isinstance(tool_input, dict) else None
            )
            call = _Pending(
                skill=skill,
                session_id=where.session_id,
                agent_id=privacy.clean_token(row.get("agentId"), 64),
                is_eval=hook.is_eval_traffic(row.get("cwd"), {}),
            )
            self.pending[tool_use_id] = call
            uuid = privacy.clean_token(row.get("uuid"), 64) or tool_use_id
            self.rows.append(
                _envelope(
                    "skill.agent_chosen",
                    where,
                    envelope_id=f"{uuid}:{index}",
                    skill=skill,
                    is_eval=call.is_eval,
                    agent_id=call.agent_id,
                    tool_use_id=tool_use_id,
                )
            )

    def _record_answers(self, row: Row) -> None:
        if row.get("type") != "user" or not self.pending:
            return
        for index, block in enumerate(_blocks(row)):
            if not (isinstance(block, dict) and block.get("type") == "tool_result"):
                continue
            tool_use_id = block.get("tool_use_id")
            call = self.pending.pop(tool_use_id, None) if isinstance(tool_use_id, str) else None
            if call is None or not isinstance(tool_use_id, str):
                continue
            where = self._where(row)
            if where is None:
                self.unreadable += 1  # undated answer: the call stays an attempt, nothing guessed
                continue
            uuid = privacy.clean_token(row.get("uuid"), 64) or tool_use_id
            failed = block.get("is_error") is True
            self.rows.append(
                _envelope(
                    "skill.load_failed" if failed else "skill.loaded",
                    _Where(call.session_id, where.emitted_at, where.at_ms),
                    envelope_id=f"{uuid}:{index}",
                    skill=call.skill,
                    is_eval=call.is_eval,
                    agent_id=call.agent_id,
                    tool_use_id=tool_use_id,
                )
            )
