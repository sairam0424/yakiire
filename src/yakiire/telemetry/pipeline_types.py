"""Shared types of the S05 telemetry pipeline (milestone M1).

Typed errors, the frozen record shapes the decoder, the store and the drain pass to each other,
and the few constants every module of the pipeline agrees on. Standard library and
`yakiire.core.errors` only, so any pipeline module can import it without a cycle.

Privacy: a raw user id may sit in `LogRecord.user_candidates` and `InstallEvent.user_ref` in
memory, never in a repr, and no error message of this package carries a record value.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from itertools import islice
from typing import ClassVar, Literal

from yakiire.core.errors import YakiireError

#: The channels `tel_batch.channel` accepts (store_schema.sql CHECK).
CHANNELS = ("otlp-logs", "otlp-metrics", "spool", "adapter", "replay")
#: The instrumentation scope of the hook emitter's own records.
HOOK_SCOPE = "yakiire.hook"
#: At most this many unknown event names are kept per batch.
MAX_UNKNOWN_NAMES = 64

Scalar = str | int | float | bool
Source = Literal["hook", "otel"]
InstallAction = Literal["install", "update", "remove"]


class TelemetryError(YakiireError):
    """Base class of the pipeline's own failures (exit code 1)."""

    exit_code: ClassVar[int] = 1


class OtlpDecodeError(TelemetryError):
    """The request body cannot be decoded; `status` is the HTTP answer (400, 413 or 415).

    The message is plain text written by the decoder and never holds payload text.
    """

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class PayloadRejected(TelemetryError):
    """A whole payload was refused before any record was read."""


class PrivacyViolation(TelemetryError):
    """A record carries a field the privacy rules forbid; the batch is rolled back."""


class StoreBusy(TelemetryError):
    """The store is locked by another writer; try again after `retry_after` seconds."""

    retry_after: ClassVar[int] = 2


@dataclass(frozen=True, slots=True)
class LogRecord:
    """One telemetry event after decoding, from the hook (`source='hook'`) or from OTLP."""

    source: Source
    event_name: str
    ts: str  # YYYY-MM-DDTHH:MM:SS.mmmZ
    seq: int | None
    session_id: str
    prompt_id: str | None
    agent: str
    agent_version: str | None
    agent_id: str | None
    parent_agent_id: str | None
    tool_use_id: str | None
    request_id: str | None
    skill_key: str | None
    team_key: str | None
    is_eval: bool
    attrs: Mapping[str, Scalar]
    #: (rank 1..3, raw id) pairs; memory only, never in a repr or a stored row.
    user_candidates: tuple[tuple[int, str], ...] = field(default=(), repr=False)


@dataclass(frozen=True, slots=True)
class DecodeResult:
    """What decoding one request body produced."""

    records: Sequence[LogRecord]
    rejected: Mapping[str, int]  # reason -> number of records
    ignored: int
    attrs_dropped: int
    unknown_events: Mapping[str, int]  # at most MAX_UNKNOWN_NAMES names
    bytes_in: int
    content_type: str | None = None

    @property
    def records_total(self) -> int:
        """Every record the body held: kept, rejected or ignored."""
        return len(self.records) + sum(self.rejected.values()) + self.ignored


@dataclass(frozen=True, slots=True)
class Decoded:
    """The outcome of decoding ONE record: exactly one of the three fields below is set."""

    record: LogRecord | None = None
    dropped: int = 0  # attributes dropped from this record
    rejected_reason: str | None = None
    ignored_name: str | None = None

    def __post_init__(self) -> None:
        chosen = sum(
            value is not None for value in (self.record, self.rejected_reason, self.ignored_name)
        )
        if chosen != 1:
            raise ValueError("Decoded needs exactly one of record, rejected_reason, ignored_name")


@dataclass(frozen=True, slots=True)
class IngestSummary:
    """What one ingest transaction did, mirrored in its `tel_batch` row."""

    batch_id: str
    records_total: int
    accepted: int
    duplicate: int
    rejected: int
    attrs_dropped: int
    sessions: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class InstallEvent:
    """One install, update or remove of a skill; the store pseudonymizes `user_ref`."""

    event_key: str
    ts: str
    user_ref: str = field(repr=False)  # RAW id
    team_key: str | None
    agent: str
    skill_key: str
    action: InstallAction
    version: str | None
    sha256: str | None


@dataclass(frozen=True, slots=True)
class SkillVersion:
    """One released version of a skill."""

    skill_key: str
    version: str
    sha256: str | None
    released_at: str


def with_extra_rejected(result: DecodeResult, reasons: Mapping[str, int]) -> DecodeResult:
    """Return a NEW result with `reasons` (reason -> count) added to `result.rejected`.

    Neither input is changed. A zero count is not stored; a negative count is a programming
    error.
    """
    if any(count < 0 for count in reasons.values()):
        raise ValueError("negative reject count")
    merged = dict(result.rejected)
    for reason, count in reasons.items():
        merged[reason] = merged.get(reason, 0) + count
    kept = {reason: count for reason, count in merged.items() if count > 0}
    return replace(result, rejected=kept, unknown_events=dict(result.unknown_events))


def cap_unknown(counts: Mapping[str, int], limit: int = MAX_UNKNOWN_NAMES) -> dict[str, int]:
    """Return a new dict holding the first `limit` names of `counts` in first-seen order."""
    if limit < 0:
        raise ValueError("negative limit")
    return dict(islice(counts.items(), limit))
