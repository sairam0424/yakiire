"""The transactional lock-plus-ledger write of the lock commands (wave 2, S12-C; contract 6, 8, 9).

`commit_change` is what `lock add` and `lock remove` call; `append_only` is what `lock approve`
calls (it writes no lock bytes). Both append the ledger rows of a change and publish
`security.lock.changed` once, at the very end.

LOCK WRITE, in this order, under the one `flock` of `lockfile.update_lock`:

1. build the new lock with `change`;
2. read it back through `parse_lock(dump_lock(new))` HERE, so a lock that would not read back fails
   with zero ledger rows (`update_lock` repeats the check, but only after the rows are written);
3. append the ledger steps;
4. return the new lock; `update_lock` writes it atomically.

A failure of step 1 or 2, or of the `flock` itself, leaves the lock and the ledger as they were and
passes the original error through. A failure of an append, when no row was written yet, writes
nothing else; when at least one row was written a compensating `fail` row follows (best effort,
stage `ledger_append`) and a `StoreError` becomes `LedgerWriteFailed` while `LedgerTampered` passes
through. A failure of the FILE write, after the rows: once the flock is released one compensating
`fail` row (stage `lock_write`, `ref` = id of the first row, `error` = the CLASS NAME only, never
its message) and `LockWriteFailed`; no event. Ledger rows are append-only, so a failed write leaves
the rows and the `fail` row: an approval stands even when the lock write failed (S12G-10, a known
limit stated in the help). A removal row that `lock remove` wrote stays too, so that approval is
withdrawn although the entry is still in `skills.lock`. A `StoreError` after a row was committed
(the mirror line) leaves the row stored (`Ledger.append` heals the line on the next append) and no
event is published.

The `Announcement` says what the event is about and what a `fail` row refers to. Engine modules
(`lockfile`, `events`) are imported inside the functions, so importing this module loads neither
`sqlite3`, `typer` nor `ruamel`; it starts no process and opens no connection.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Final, Protocol

from yakiire.supplychain.errors import StoreError, SupplychainError
from yakiire.supplychain.lock_errors import LedgerWriteFailed, LockWriteFailed

if TYPE_CHECKING:
    from yakiire.core.events import EventSink
    from yakiire.supplychain.ledger import LedgerEvent
    from yakiire.supplychain.lockfile import Lockfile

__all__ = [
    "STAGE_LEDGER_APPEND",
    "STAGE_LOCK_WRITE",
    "Announcement",
    "LedgerAppender",
    "LedgerStep",
    "append_only",
    "commit_change",
]

FAIL_EVENT: Final = "fail"
STAGE_LOCK_WRITE: Final = "lock_write"
STAGE_LEDGER_APPEND: Final = "ledger_append"


class LedgerAppender(Protocol):
    """What the transaction needs of a ledger: `ledger.Ledger.append`."""

    def append(
        self,
        event: str,
        subject_key: str,
        *,
        folder_hash: str | None,
        tier: str | None,
        actor: str,
        detail: Mapping[str, object],
    ) -> "LedgerEvent": ...


@dataclass(frozen=True, slots=True)
class LedgerStep:
    """One ledger row of the change, as `Ledger.append` takes it (without the actor)."""

    event: str
    subject_key: str
    folder_hash: str | None
    tier: str | None
    detail: Mapping[str, object]


@dataclass(frozen=True, slots=True)
class Announcement:
    """What `security.lock.changed` carries (key, action, bare-hex folder hash, tier class name);
    the same four values name the change in a compensating `fail` row."""

    key: str
    action: str
    folder_hash: str | None
    tier: str | None


@dataclass(slots=True)
class _Progress:
    """What one transaction did so far: the rows it wrote and whether the callback returned."""

    rows: list["LedgerEvent"] = field(default_factory=list)
    callback_returned: bool = False


def commit_change(
    lock_path: Path | str,
    change: "Callable[[Lockfile], Lockfile]",
    steps: Sequence[LedgerStep],
    *,
    ledger: LedgerAppender,
    actor: str,
    sink: "EventSink",
    announce: Announcement,
) -> "tuple[LedgerEvent, ...]":
    """Apply `change` to the lock at `lock_path` and append `steps`, as one transaction.

    Returns the rows written. Raises the original error of `change`, `LockCorrupt` for a lock that
    would not read back, `LockBusy` or the read errors of `update_lock` (all with nothing written),
    `LedgerWriteFailed`, `LedgerTampered` or `LockWriteFailed` as the module text says. Nothing is
    published unless the lock and the ledger both succeeded.
    """
    from yakiire.supplychain.lockfile import dump_lock, parse_lock, update_lock

    _require_steps(steps)
    target = Path(lock_path)
    progress = _Progress()

    def locked_change(current: "Lockfile") -> "Lockfile":
        new = change(current)
        parse_lock(dump_lock(new), source=target.name)
        _append_all(ledger, steps, actor, announce, progress)
        progress.callback_returned = True
        return new

    try:
        update_lock(target, locked_change)
    except Exception as exc:
        if not progress.callback_returned:
            raise
        recorded = _compensate(ledger, actor, announce, progress.rows, STAGE_LOCK_WRITE, exc)
        note = "" if recorded else "; the fail row could not be recorded"
        raise LockWriteFailed(
            "", f"skills.lock could not be written ({type(exc).__name__}){note}"
        ) from exc
    _publish(sink, announce)
    return tuple(progress.rows)


def append_only(
    steps: Sequence[LedgerStep],
    *,
    ledger: LedgerAppender,
    actor: str,
    sink: "EventSink",
    announce: Announcement,
) -> "tuple[LedgerEvent, ...]":
    """Append `steps` and publish the event; no lock file is read, written or created.

    The path of `lock approve`: an approval is a ledger row only. A failed append follows the
    rules of `commit_change`; the event is published only after every row was written.
    """
    _require_steps(steps)
    progress = _Progress()
    _append_all(ledger, steps, actor, announce, progress)
    _publish(sink, announce)
    return tuple(progress.rows)


def _require_steps(steps: Sequence[LedgerStep]) -> None:
    if not steps:
        raise ValueError("a ledger change needs at least one step")


def _append_all(
    ledger: LedgerAppender,
    steps: Sequence[LedgerStep],
    actor: str,
    announce: Announcement,
    progress: _Progress,
) -> None:
    for step in steps:
        try:
            row = ledger.append(
                step.event,
                step.subject_key,
                folder_hash=step.folder_hash,
                tier=step.tier,
                actor=actor,
                detail=step.detail,
            )
        except (SupplychainError, ValueError) as exc:
            _compensate(ledger, actor, announce, progress.rows, STAGE_LEDGER_APPEND, exc)
            if isinstance(exc, StoreError):
                raise LedgerWriteFailed("", str(exc)) from exc
            raise
        progress.rows.append(row)


def _compensate(
    ledger: LedgerAppender,
    actor: str,
    announce: Announcement,
    written: Sequence["LedgerEvent"],
    stage: str,
    cause: Exception,
) -> bool:
    """Append the `fail` row that names the first row of the change; True when it was recorded.

    Nothing is appended when no row was written. The append is best effort: when it fails too, the
    first error is the one reported, so this one returns False instead of raising.
    """
    if not written:
        return False
    detail: dict[str, object] = {
        "stage": stage,
        "action": announce.action,
        "ref": written[0].id,
        "error": type(cause).__name__,
    }
    try:
        ledger.append(
            FAIL_EVENT,
            announce.key,
            folder_hash=announce.folder_hash,
            tier=announce.tier,
            actor=actor,
            detail=detail,
        )
    except (SupplychainError, ValueError, OSError):
        return False
    return True


def _publish(sink: "EventSink", announce: Announcement) -> None:
    from yakiire.supplychain import events

    payload = events.lock_changed(
        key=announce.key,
        action=announce.action,
        folder_hash=announce.folder_hash,
        tier=announce.tier,
    )
    events.publish(sink, events.LOCK_CHANGED, payload)
