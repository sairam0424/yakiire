"""Local drain of the hook spool into the telemetry store (S05 pipeline M1, unit U14).

`drain_spool` is the local-mode twin of the M3 flush: it reads the spool day files
(`YYYYMMDD.jsonl`) that the hook emitter appends to, wraps the envelopes as one OTLP/JSON logs body
(`otlp_wrap.wrap_envelopes`), decodes that body with the one decoder (`otlp.decode_logs`) and writes
it with `TelemetryStore.ingest(channel='spool')`. Local mode and the receiver therefore read hook
events through the same code.

Offsets. The state file (`drain-state.json`, `{"schema": 1, "files": {name: {"offset": n}}}`) is
written atomically with mode 0600 AFTER each committed batch, never before. A crash between the
commit and the state write replays the batch on the next run; the store dedupes it, so the counts
stay exact. A missing or corrupt state file means offset 0. A file that is smaller than its stored
offset restarts at 0 and the reset is written at once (an old offset left behind would cut the
next run into the middle of a line). The flush client of M3 keeps its own `flush-state.json`: the
two never share offsets and this module never opens that file.

Files. Only entries named `*.jsonl` directly in the spool folder are looked at, sorted by name;
every other name (and so the `rejected` folder) is ignored silently. A `*.jsonl` entry that is a
symlink, a pipe, a folder, a file with more than one hard link or one over `SPOOL_ACTIVE_CAP` is
refused and counted in `skipped_files`. A missing spool folder is an empty drain.

Lines. `fileio.capped_lines` yields each line with its newline, or None for a line longer than the
cap; the position after each item comes from `handle.tell()` (the discarded rest of an over-long
line cannot be summed). A line is consumed only when its newline has been seen; a last line
without one is left pending (reported in `pending_partial_bytes`) and read again, whole, on the
next pass. A line longer than the emitter's own cap INCLUDING its newline is rejected as
`line_too_long`; bytes that are not UTF-8 / JSON / an object are `bad_line`; a wrong `schema` or a
missing or invalid `envelope_id`, `emitted_at`, `event` or `session_id` (or an envelope the
wrapper refuses, e.g. a number that is not finite) is `bad_envelope`. A bad line never stops the
batch. A batch that holds only bad lines is still ingested as an empty result so that
`tel_batch.records_rejected` counts it.

The spool is read-only here: no spool file is modified, truncated, renamed or deleted, and the
`rejected` folder (that belongs to the flush of M3) is never created. A failure to write the state
after the commit is an `OSError` raised to the caller (never swallowed); `StoreBusy` and every other
store error propagate without moving the offset of the batch that failed.

PROPOSALS where the spec is silent: the reject reason of a line is `line_too_long`, `bad_line` or
`bad_envelope` as above; a valid `envelope_id` is a non-empty string of at most 128 characters; a
blank line is a `bad_line`; `bytes` of a batch row is the size of the wrapped OTLP body; the state
keeps only the names that are still in the spool folder; `files` counts the files that were opened.

Standard library, `core.*` and the telemetry modules named below only: no network import and no
process start. Nothing here is loaded by `import yakiire`, the hook emitter or any registered
command.
"""

from __future__ import annotations

import json
import os
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Final

from yakiire.core.clock import Clock, parse_utc
from yakiire.core.safeio import write_private_file
from yakiire.telemetry import fileio, otlp, privacy, spool
from yakiire.telemetry.otlp_wrap import wrap_envelopes
from yakiire.telemetry.pipeline_types import (
    IngestSummary,
    PayloadRejected,
    with_extra_rejected,
)
from yakiire.telemetry.store import TelemetryStore

__all__ = ["STATE_FILE_NAME", "DrainSummary", "drain_spool"]

STATE_FILE_NAME: Final[str] = "drain-state.json"

_STATE_SCHEMA: Final[int] = 1
_ENVELOPE_SCHEMA: Final[int] = 1
_MAX_STATE_BYTES: Final[int] = 1 << 20
_STATE_DIR_MODE: Final[int] = 0o700
_MAX_ENVELOPE_ID_CHARS: Final[int] = 128
_DEFAULT_MAX_BATCH: Final[int] = 500
_CHANNEL: Final[str] = "spool"
_NEWLINE: Final[bytes] = b"\n"
_TEXT_FIELDS: Final[tuple[str, ...]] = ("event", "session_id")

LINE_TOO_LONG: Final[str] = "line_too_long"
BAD_LINE: Final[str] = "bad_line"
BAD_ENVELOPE: Final[str] = "bad_envelope"


@dataclass(frozen=True, slots=True)
class DrainSummary:
    """What one `drain_spool` call did."""

    files: int  # spool files that were opened
    skipped_files: int  # `*.jsonl` entries that were refused (link, pipe, folder, hard link, size)
    lines_read: int  # lines consumed: valid and rejected, not the pending partial line
    accepted: int
    duplicate: int
    rejected: int
    batches: int  # ingest calls, so `tel_batch` rows
    pending_partial_bytes: int  # bytes of a last line that has no newline yet


@dataclass(frozen=True, slots=True)
class _Tally:
    """The counters of one file, added up into a `DrainSummary`."""

    lines_read: int = 0
    accepted: int = 0
    duplicate: int = 0
    rejected: int = 0
    batches: int = 0
    pending_partial_bytes: int = 0

    def after_batch(self, lines: int, summary: IngestSummary) -> _Tally:
        return _Tally(
            lines_read=self.lines_read + lines,
            accepted=self.accepted + summary.accepted,
            duplicate=self.duplicate + summary.duplicate,
            rejected=self.rejected + summary.rejected,
            batches=self.batches + 1,
            pending_partial_bytes=self.pending_partial_bytes,
        )

    def with_pending(self, pending_bytes: int) -> _Tally:
        return _Tally(
            lines_read=self.lines_read,
            accepted=self.accepted,
            duplicate=self.duplicate,
            rejected=self.rejected,
            batches=self.batches,
            pending_partial_bytes=self.pending_partial_bytes + pending_bytes,
        )

    def plus(self, other: _Tally) -> _Tally:
        return _Tally(
            lines_read=self.lines_read + other.lines_read,
            accepted=self.accepted + other.accepted,
            duplicate=self.duplicate + other.duplicate,
            rejected=self.rejected + other.rejected,
            batches=self.batches + other.batches,
            pending_partial_bytes=self.pending_partial_bytes + other.pending_partial_bytes,
        )


@dataclass(frozen=True, slots=True)
class _Chunk:
    """Up to `max_batch` valid envelopes (plus the bad lines read with them) and where they end."""

    envelopes: tuple[dict[str, object], ...]
    bad_lines: Mapping[str, int]
    lines: int
    end_offset: int  # the offset after the last consumed line
    pending_partial_bytes: int = 0


@dataclass(frozen=True, slots=True)
class _Parsed:
    envelope: dict[str, object] | None
    reason: str | None


@dataclass(frozen=True, slots=True)
class _Run:
    """The fixed inputs of one drain."""

    store: TelemetryStore
    clock: Clock
    state_path: Path
    max_batch: int
    live_names: frozenset[str]


def drain_spool(
    spool_dir: Path,
    state_path: Path,
    store: TelemetryStore,
    *,
    clock: Clock,
    max_batch: int = _DEFAULT_MAX_BATCH,
) -> DrainSummary:
    """Ingest every complete new line of every spool file once; see the module text."""
    if max_batch < 1:
        raise ValueError("max_batch must be at least 1")
    names = _spool_file_names(spool_dir)
    run = _Run(store, clock, state_path, max_batch, frozenset(names))
    offsets = _load_offsets(state_path)
    total = _Tally()
    opened = 0
    skipped = 0
    for name in names:
        handle = _open_spool_file(spool_dir / name)
        if handle is None:
            skipped += 1
            continue
        opened += 1
        with handle:
            tally, offsets = _drain_file(handle, name, offsets, run)
        total = total.plus(tally)
    return DrainSummary(
        files=opened,
        skipped_files=skipped,
        lines_read=total.lines_read,
        accepted=total.accepted,
        duplicate=total.duplicate,
        rejected=total.rejected,
        batches=total.batches,
        pending_partial_bytes=total.pending_partial_bytes,
    )


def _spool_file_names(spool_dir: Path) -> list[str]:
    """The `*.jsonl` names directly in the spool folder, sorted; none when it does not exist."""
    try:
        with os.scandir(spool_dir) as entries:
            return sorted(e.name for e in entries if e.name.endswith(spool.FILE_SUFFIX))
    except FileNotFoundError:
        return []


def _open_spool_file(path: Path) -> BinaryIO | None:
    """The spool file opened read-only, or None when it is not a plain single-link file."""
    try:
        handle = fileio.open_regular_file(path, max_bytes=spool.SPOOL_ACTIVE_CAP)
    except OSError:
        return None
    if os.fstat(handle.fileno()).st_nlink > 1:
        handle.close()
        return None
    return handle


def _drain_file(
    handle: BinaryIO, name: str, offsets: Mapping[str, int], run: _Run
) -> tuple[_Tally, dict[str, int]]:
    """Ingest the new lines of one open file; return its tally and the offsets after it."""
    current = dict(offsets)
    start = current.get(name, 0)
    if start > os.fstat(handle.fileno()).st_size:
        start = 0
        current[name] = 0
        _save_offsets(run.state_path, current, run.live_names)
    tally = _Tally()
    for chunk in _chunks(handle, start, run.max_batch):
        if chunk.lines:
            summary = _ingest_chunk(run, chunk)
            current[name] = chunk.end_offset
            _save_offsets(run.state_path, current, run.live_names)
            tally = tally.after_batch(chunk.lines, summary)
        tally = tally.with_pending(chunk.pending_partial_bytes)
    return tally, current


def _chunks(handle: BinaryIO, start: int, max_batch: int) -> Iterator[_Chunk]:
    """Chunks of consumed lines; the last one carries the bytes of a pending partial last line."""
    fd = handle.fileno()
    handle.seek(start)
    envelopes: list[dict[str, object]] = []
    bad: dict[str, int] = {}
    lines = 0
    consumed = start
    for item in fileio.capped_lines(handle, privacy.MAX_ENVELOPE_BYTES):
        end = handle.tell()
        if not _is_complete(fd, item, end):
            yield _Chunk(tuple(envelopes), dict(bad), lines, consumed, end - consumed)
            return
        parsed = _parse_line(item)
        consumed = end
        lines += 1
        if parsed.envelope is not None:
            envelopes.append(parsed.envelope)
        elif parsed.reason is not None:
            bad[parsed.reason] = bad.get(parsed.reason, 0) + 1
        if len(envelopes) >= max_batch:
            yield _Chunk(tuple(envelopes), dict(bad), lines, consumed)
            envelopes, bad, lines = [], {}, 0
    if lines:
        yield _Chunk(tuple(envelopes), dict(bad), lines, consumed)


def _is_complete(fd: int, item: bytes | None, end: int) -> bool:
    """True when the line that ended at `end` was closed by a newline."""
    if item is not None:
        return item.endswith(_NEWLINE)
    return os.pread(fd, 1, end - 1) == _NEWLINE  # an over-long line: look at the byte before `end`


def _parse_line(line: bytes | None) -> _Parsed:
    """The envelope of one complete line, or the reason it is rejected."""
    if line is None or len(line) > privacy.MAX_ENVELOPE_BYTES:
        return _Parsed(None, LINE_TOO_LONG)
    loaded = _load_object(line)
    if loaded is None:
        return _Parsed(None, BAD_LINE)
    if not _is_valid_envelope(loaded):
        return _Parsed(None, BAD_ENVELOPE)
    return _Parsed(loaded, None)


def _load_object(line: bytes) -> dict[str, object] | None:
    try:
        loaded = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):  # bad UTF-8 and bad JSON are both ValueError
        return None
    return loaded if isinstance(loaded, dict) else None


def _is_valid_envelope(envelope: Mapping[str, object]) -> bool:
    schema = envelope.get("schema")
    if type(schema) is not int or schema != _ENVELOPE_SCHEMA:
        return False
    envelope_id = envelope.get("envelope_id")
    if not isinstance(envelope_id, str) or not 0 < len(envelope_id) <= _MAX_ENVELOPE_ID_CHARS:
        return False
    for key in _TEXT_FIELDS:
        value = envelope.get(key)
        if not isinstance(value, str) or not value:
            return False
    return _is_utc_time(envelope.get("emitted_at"))


def _is_utc_time(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return parse_utc(value) >= 0
    except ValueError:
        return False


def _ingest_chunk(run: _Run, chunk: _Chunk) -> IngestSummary:
    """Wrap, decode and ingest one chunk (one transaction); bad lines are added as rejects."""
    body, unwrappable = _wrap(chunk.envelopes)
    decoded = otlp.decode_logs(body, otlp.JSON_TYPE, None, receive_ms=run.clock.now_ms())
    extra = dict(chunk.bad_lines)
    if unwrappable:
        extra[BAD_ENVELOPE] = extra.get(BAD_ENVELOPE, 0) + unwrappable
    return run.store.ingest(with_extra_rejected(decoded, extra), channel=_CHANNEL)


def _wrap(envelopes: Sequence[dict[str, object]]) -> tuple[bytes, int]:
    """The OTLP body of the envelopes, and how many the wrapper refused (left out of the body)."""
    try:
        return wrap_envelopes(envelopes), 0
    except PayloadRejected:
        pass  # one envelope is not wrappable (a number that is not finite): find which
    wrappable = [envelope for envelope in envelopes if _can_wrap(envelope)]
    return wrap_envelopes(wrappable), len(envelopes) - len(wrappable)


def _can_wrap(envelope: dict[str, object]) -> bool:
    try:
        wrap_envelopes([envelope])
    except PayloadRejected:
        return False
    return True


def _load_offsets(state_path: Path) -> dict[str, int]:
    """name -> offset from the state file; a missing or corrupt file (or entry) means offset 0."""
    try:
        loaded = json.loads(fileio.read_small_regular_file(state_path, _MAX_STATE_BYTES))
    except (OSError, ValueError, RecursionError):  # missing, not a regular file, too big, bad JSON
        return {}
    if not isinstance(loaded, dict) or loaded.get("schema") != _STATE_SCHEMA:
        return {}
    files = loaded.get("files")
    if not isinstance(files, dict):
        return {}
    offsets: dict[str, int] = {}
    for name, entry in files.items():
        offset = entry.get("offset") if isinstance(entry, dict) else None
        if isinstance(name, str) and type(offset) is int and offset >= 0:
            offsets[name] = offset
    return offsets


def _save_offsets(
    state_path: Path, offsets: Mapping[str, int], live_names: Collection[str]
) -> None:
    """Write the state atomically (0600); only the names still in the spool folder are kept.

    The folder of the state file is created (0700) when it is missing. A failure is an `OSError`
    (or `UnsafeFile` for a state path that is a link) and is not swallowed.
    """
    parent = state_path.parent
    if not parent.is_dir():
        parent.mkdir(mode=_STATE_DIR_MODE, parents=True, exist_ok=True)
    files = {name: {"offset": offsets[name]} for name in sorted(offsets) if name in live_names}
    document = {"schema": _STATE_SCHEMA, "files": files}
    write_private_file(state_path, json.dumps(document, separators=(",", ":")).encode("ascii"))
