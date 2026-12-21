"""The read side of the lock command: status, ledger show, ledger verify, policy show and check.

Wave 2, S12-C, contract sections 1 to 4. Every function takes what it needs, reads, and returns a
`CommandResult`: the exit code, the text of standard output and the lines of standard error. None of
them prints, so a test can look at the result and `cli_lock` prints it. Nothing here writes: a home
is opened with `read_home` (a missing one is an empty store), the store is opened read-only, and the
ledger copy is read through `core.safeio.read_untrusted_text` (at most 4 MiB). The only SQL is the
one `Ledger.verify_chain` and the revocation lookup already run.

Every string an operator sees that this program did not make (a key, a name, an origin, an actor, a
note, a path, a hash read from a file) goes through `render.safe` once, in text and in JSON alike.
`--json` prints ONE compact line; on a failure it prints the object of `render.error_json` and the
text lines still go to standard error.

`run` turns any exception into a result with `lock_errors.describe`, so a command never shows a
traceback and never shows the message of an error that is not one of ours. A negative result of a
read (`ledger verify` on a tampered chain, `policy check` on an invalid file) is a result with exit
1, not an exception.

Standard library, `supplychain.errors`, `lock_errors` and `render` at the top level; the engine
(ledger, store, revocation, policy, lockfile, homecheck, safeio) is imported inside the functions,
so importing this module loads neither `sqlite3`, `typer` nor `ruamel` (contract section 10).
"""

import json
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

from yakiire.supplychain.errors import PolicyError, StoreError
from yakiire.supplychain.lock_errors import BadUsage, describe
from yakiire.supplychain.render import compact_json, error_json, error_lines, safe

if TYPE_CHECKING:
    from yakiire.supplychain.ledger import ChainReport
    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.lockfile import LockEntry, Lockfile

__all__ = [
    "MIRROR_READ_LIMIT",
    "CommandResult",
    "failure",
    "ledger_show",
    "ledger_verify",
    "policy_check",
    "policy_show",
    "run",
    "status",
]

EXIT_OK: Final = 0
EXIT_NEGATIVE: Final = 1
MIRROR_READ_LIMIT: Final = 4 * 1024 * 1024
HASH_SCHEME: Final = "sha256:"
HASH_CHARS_SHOWN: Final = 12
_ABSENT: Final = "-"
_ULID: Final = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}")
_ANCHOR: Final = re.compile(r"[0-9a-fA-F]{64}")
_TAMPERED_FALLBACK: Final = "tampered"


@dataclass(frozen=True, slots=True)
class CommandResult:
    """What a command returns: the exit code, standard output text and standard error lines."""

    exit_code: int = EXIT_OK
    out: str = ""
    err: tuple[str, ...] = ()


def failure(error: Exception, *, as_json: bool) -> CommandResult:
    """The result of a failed command: the error lines, and the JSON object with `--json`."""
    report = describe(error)
    return CommandResult(
        report.exit_code, error_json(report) if as_json else "", error_lines(report)
    )


def run(body: Callable[[], CommandResult], *, as_json: bool) -> CommandResult:
    """`body()`, or the failure result of any exception it raises (no traceback, ever)."""
    try:
        return body()
    except Exception as error:
        return failure(error, as_json=as_json)


# --- status -------------------------------------------------------------------------------------


def status(deps: "LockDeps", *, scope: str, home_opt: Path | None, as_json: bool) -> CommandResult:
    """List the entries of the lock of `scope`, each `locked` or `revoked`; creates nothing."""
    from yakiire.supplychain.lock_context import lock_path, read_home, resolve_home
    from yakiire.supplychain.lockfile import load_lock_or_empty

    chosen = _scope(scope)
    home = resolve_home(home_opt, deps)
    checked = read_home(home, deps)
    lock = load_lock_or_empty(lock_path(chosen, home, deps.cwd))
    revoked = _revoked_keys(lock, checked, deps)
    rows = [_status_row(key, entry, revoked) for key, entry in sorted(lock.entries.items())]
    if as_json:
        return CommandResult(out=compact_json({"ok": True, "scope": chosen, "entries": rows}))
    return CommandResult(out=_status_text(chosen, rows))


def _revoked_keys(lock: "Lockfile", home: Path | None, deps: "LockDeps") -> frozenset[str]:
    """The keys the read-only revocation view marks as revoked; a missing store marks none."""
    from yakiire.supplychain.lock_context import open_ledger
    from yakiire.supplychain.revocation import StoreRevocations

    if home is None or not lock.entries:
        return frozenset()
    handle = open_ledger(home, deps, write=False)
    if handle is None:
        return frozenset()
    try:
        view = StoreRevocations(handle.conn, deps.clock)
        return frozenset(
            key
            for key, entry in lock.entries.items()
            if view.is_revoked(
                skill_sha256=entry.folder_hash,
                file_sha256s=(),
                name=entry.name,
                asset_kind=entry.kind,
                origin=entry.origin,
                identity=entry.provenance.identity,
            )
            is not None
        )
    finally:
        handle.close()


def _status_row(key: str, entry: "LockEntry", revoked: frozenset[str]) -> dict[str, object]:
    return {
        "key": safe(key),
        "state": "revoked" if key in revoked else "locked",
        "approved_at_tier": safe(entry.approved_at_tier),
        "folder_hash": safe(HASH_SCHEME + entry.folder_hash),
        "risk_class": safe(entry.risk_class),
        "recommendation": safe(entry.scan.recommendation),
        "provenance_level": entry.provenance.level,
    }


def _status_text(scope: str, rows: list[dict[str, object]]) -> str:
    lines = [f"scope: {scope}", f"entries: {len(rows)}"]
    if not rows:
        lines.append("nothing is locked")
    for row in rows:
        lines.append(f"{row['key']}  {row['state']}")
        lines.append(f"  approved_at_tier: {row['approved_at_tier']}")
        lines.append(f"  folder_hash: {row['folder_hash']}")
        lines.append(f"  risk_class: {row['risk_class']}")
        lines.append(f"  recommendation: {row['recommendation']}")
        lines.append(f"  provenance_level: {row['provenance_level']}")
    return "\n".join(lines) + "\n"


# --- ledger -------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Chain:
    """The chain report as the commands print it: `reason` and `bad_id` already printable."""

    rows: int
    head: str
    tampered: bool
    reason: str | None
    bad_id: str | None
    warnings: tuple[str, ...]


def ledger_verify(
    deps: "LockDeps", *, anchor: str | None, home_opt: Path | None, as_json: bool
) -> CommandResult:
    """Verify the ledger chain: exit 0 when it holds, 1 when it is tampered, 2 when unreadable."""
    wanted = _anchor(anchor)
    chain = _chain_of(deps, home_opt, wanted)
    notes = tuple(f"note: {warning}" for warning in chain.warnings)
    if as_json:
        return CommandResult(_exit_of(chain), compact_json(_chain_object(chain)), notes)
    lines = ["chain: tampered" if chain.tampered else "chain: ok"]
    if chain.tampered:
        lines.append(f"reason: {chain.reason or _TAMPERED_FALLBACK}")
        if chain.bad_id is not None:
            lines.append(f"bad_id: {chain.bad_id}")
    lines.append(f"rows {chain.rows} head {chain.head}")
    return CommandResult(_exit_of(chain), "\n".join(lines) + "\n", notes)


def ledger_show(
    deps: "LockDeps", *, limit: int, home_opt: Path | None, as_json: bool
) -> CommandResult:
    """Verify the chain, then list the newest `limit` events (oldest first) from the ledger copy.

    The exit status is 0 even for a tampered chain: `ledger verify` is the command that fails.
    """
    count = _limit(limit)
    chain = _chain_of(deps, home_opt, None)
    events = _newest_events(deps, home_opt, count) if chain.rows or chain.tampered else []
    notes = tuple(f"note: {warning}" for warning in chain.warnings)
    if as_json:
        document = {**_chain_object(chain), "ok": True, "events": events}
        return CommandResult(EXIT_OK, compact_json(document), notes)
    if chain.tampered:
        marker = "chain: tampered" + ("" if chain.bad_id is None else f" at {chain.bad_id}")
    else:
        marker = "chain: ok"
    lines = [marker, *[_event_text(row) for row in events]]
    if not events:
        lines.append("no events")
    return CommandResult(EXIT_OK, "\n".join(lines) + "\n", notes)


def _chain_of(deps: "LockDeps", home_opt: Path | None, anchor: str | None) -> _Chain:
    from yakiire.supplychain.ledger import ANCHOR_MISMATCH, GENESIS_PREV_HASH
    from yakiire.supplychain.lock_context import open_ledger, read_home, resolve_home

    checked = read_home(resolve_home(home_opt, deps), deps)
    handle = None if checked is None else open_ledger(checked, deps, write=False)
    if handle is None:  # no store: an empty ledger, whose head is the genesis hash
        mismatch = anchor is not None and anchor.lower() != GENESIS_PREV_HASH
        reason = ANCHOR_MISMATCH if mismatch else None
        return _Chain(0, GENESIS_PREV_HASH, mismatch, reason, None, ())
    try:
        return _chain_from(handle.ledger.verify_chain(anchor=anchor))
    finally:
        handle.close()


def _chain_from(report: "ChainReport") -> _Chain:
    bad_id = report.bad_id if report.bad_id is not None and _ULID.fullmatch(report.bad_id) else None
    reason = safe(report.reason) if report.tampered and report.reason else None
    warnings = tuple(safe(each) for each in report.warnings)
    return _Chain(report.rows, report.head_hash, report.tampered, reason, bad_id, warnings)


def _exit_of(chain: _Chain) -> int:
    return EXIT_NEGATIVE if chain.tampered else EXIT_OK


def _chain_object(chain: _Chain) -> dict[str, object]:
    document: dict[str, object] = {"ok": not chain.tampered}
    document["chain"] = "tampered" if chain.tampered else "ok"
    if chain.tampered:
        document["reason"] = chain.reason or _TAMPERED_FALLBACK
        if chain.bad_id is not None:
            document["bad_id"] = chain.bad_id
    document["rows"] = chain.rows
    document["head"] = chain.head
    return document


def _newest_events(deps: "LockDeps", home_opt: Path | None, count: int) -> list[dict[str, object]]:
    from yakiire.core.safeio import UnsafeFile, read_untrusted_text
    from yakiire.supplychain.homecheck import ledger_mirror_path
    from yakiire.supplychain.lock_context import read_home, resolve_home

    checked = read_home(resolve_home(home_opt, deps), deps)
    if checked is None:
        return []
    mirror = ledger_mirror_path(checked)
    if not os.path.lexists(mirror):
        return []
    try:
        text = read_untrusted_text(mirror, max_bytes=MIRROR_READ_LIMIT)
    except UnsafeFile as error:
        problem = "is larger than 4 MiB" if error.reason == "too_large" else "cannot be read"
        raise StoreError("ledger mirror", problem) from error
    except OSError as error:
        raise StoreError("ledger mirror", "cannot be read") from error
    numbered = [(number, line) for number, line in enumerate(text.split("\n"), 1) if line]
    return [_event_row(number, line) for number, line in numbered[-count:]]


def _event_row(number: int, line: str) -> dict[str, object]:
    try:
        raw = json.loads(line)
    except (ValueError, RecursionError):
        return {"line": number, "unreadable": True}
    if not isinstance(raw, dict):
        return {"line": number, "unreadable": True}
    return {
        "id": _field(raw, "id"),
        "ts": _field(raw, "ts"),
        "event": _field(raw, "event"),
        "subject_key": _field(raw, "subject_key"),
        "folder_hash": _field(raw, "folder_hash"),
        "tier": _field(raw, "tier"),
        "actor": _field(raw, "actor"),
        "detail": _clean(raw.get("detail")),
    }


def _field(raw: dict[str, object], name: str) -> str | None:
    value = raw.get(name)
    return safe(value) if isinstance(value, str) else None


def _clean(value: object) -> object:
    """`value` with every string (and every key) made printable; other scalars as they are."""
    if isinstance(value, str):
        return safe(value)
    if isinstance(value, dict):
        return {safe(str(key)): _clean(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_clean(item) for item in value]
    return value


def _event_text(row: dict[str, object]) -> str:
    if row.get("unreadable"):
        return f"(unreadable ledger copy line {row['line']})"
    folder = row.get("folder_hash")
    short = folder[:HASH_CHARS_SHOWN] if isinstance(folder, str) else _ABSENT
    parts = [
        _shown(row.get("id")),
        _shown(row.get("ts")),
        _shown(row.get("event")),
        _shown(row.get("subject_key")),
        _shown(row.get("actor")),
        _shown(row.get("tier")),
        short,
    ]
    return "  ".join(parts)


def _shown(value: object) -> str:
    return value if isinstance(value, str) and value else _ABSENT


def _limit(value: int) -> int:
    if value < 1:
        raise BadUsage("--limit", "must be at least 1")
    return value


def _anchor(value: str | None) -> str | None:
    if value is None:
        return None
    if not _ANCHOR.fullmatch(value):
        raise BadUsage("--anchor", "must be 64 hexadecimal characters")
    return value


def _scope(value: str) -> str:
    from yakiire.supplychain.lock_context import SCOPES

    if value not in SCOPES:
        raise BadUsage("--scope", "must be user or project")
    return value


# --- policy -------------------------------------------------------------------------------------


def policy_show(deps: "LockDeps", *, home_opt: Path | None, as_json: bool) -> CommandResult:
    """The policy in force: the user policy tightened by the project policy, with its warnings."""
    from yakiire.supplychain.lock_context import load_effective_policy, read_home, resolve_home
    from yakiire.supplychain.policy import dump_policy, policy_to_dict

    checked = read_home(resolve_home(home_opt, deps), deps)
    policy, warnings = load_effective_policy(checked, deps.cwd, euid=deps.euid)
    shown = tuple(safe(each) for each in warnings)
    notes = tuple(f"note: {each}" for each in shown)
    if as_json:
        document = {"ok": True, "policy": policy_to_dict(policy), "warnings": list(shown)}
        return CommandResult(EXIT_OK, compact_json(document), notes)
    return CommandResult(EXIT_OK, dump_policy(policy) + "\n", notes)


def policy_check(file: Path, *, as_json: bool) -> CommandResult:
    """Check one policy file; it reads nothing else (no home, no project file).

    Valid: exit 0. Not valid: exit 1, the message names the place and the kind of problem and never
    the value. A file that cannot be read (missing, a folder, a link, no permission): exit 2.
    """
    from yakiire.supplychain.policy import load_policy

    try:
        load_policy(file)
    except PolicyError as error:
        if not _readable_file(file):
            raise BadUsage("policy file", "cannot be read") from error
        report = describe(error)
        out = error_json(report) if as_json else "policy: invalid\n"
        return CommandResult(EXIT_NEGATIVE, out, error_lines(report))
    return CommandResult(
        EXIT_OK, compact_json({"ok": True, "valid": True}) if as_json else "policy: valid\n"
    )


def _readable_file(path: Path) -> bool:
    """Whether `path` is a regular file this process may read (a link does not count)."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and os.access(path, os.R_OK)
