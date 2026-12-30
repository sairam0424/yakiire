"""`lock approve KEY --hash HEX` and `lock remove KEY` (wave 2, S12-C, unit U7).

Contract sections 5, 6, 8 and 9.

APPROVE is the approval path: it records that a person looked at an entry of `skills.lock` and
approved exactly its folder hash at the tier the entry was locked at. The order is fixed and each
step happens before the next one starts:

1. every argument and option text is validated (the key rules of the lock, `--hash`, `--scope`,
   `--as`, `--note`); a bad one is exit 2 and nothing else happens;
2. the yakiire home is made safe for a write (`write_home`: a missing home is created with mode
   0700, anything else unsafe is refused as `unsafe_home`) BEFORE the lock or any ledger is read;
3. the entry is read from the lock: an unknown key is `UnknownKey`, a `--hash` that is not the hash
   of the entry is `HashMismatch`, so a pasted hash cannot approve a tree that was not reviewed
   (S12G-9). The tier is the `approved_at_tier` of the entry, never an option (OD-W2-16 A);
4. `terminal_gate.require_approval` shows the screen (every field printable, 12 hex of the hash,
   `findings: not stored in the lock`), reads ONE line and compares it with a per-call challenge. A
   refusal here has touched no store: the ledger is opened only after the approval;
5. only then the ledger is opened and `lock_txn.append_only` appends the ONE `approve` row
   (`note`, `channel`, and `ruleset_version` and `report_sha256` when the entry carries them), and
   `security.lock.changed` (action `approve`) is published after the row. The lock file is not
   read for writing, rewritten or created: its bytes and its modification time stay as they were.

REMOVE needs no terminal, because it tightens. It checks the entry exists, then
`lock_txn.commit_change` removes it from the lock and appends the `remove` row under the one flock,
and publishes `security.lock.changed` (action `remove`) once both succeeded.

WITHDRAWAL (D-7a). The `remove` row withdraws the approvals of the same kind and name at the hash
of the entry, whatever their origin or tier (`Ledger.approvals_for`), so the same folder is asked
for again when it needs an approval. The gate reads an approval by folder hash and tier only, so
one under another name for the same folder still counts (S12G-10). `lock revoke` writes no
`remove` row: a revoked value is denied before any approval is read.

Neither command reads a configuration file or any setting (R-INERT, contract section 11): nothing a
project writes can turn the approval off. Standard library, `lock_errors`, `lock_read` and `render`
at the top level; the engine and `typer` are imported inside the functions (contract section 10).
"""

import re
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

from yakiire.supplychain.errors import StoreError
from yakiire.supplychain.lock_errors import BadText, BadUsage, HashMismatch, UnknownKey
from yakiire.supplychain.lock_read import CommandResult
from yakiire.supplychain.render import (
    ApprovalSubject,
    approval_screen,
    compact_json,
    plain_text,
    safe,
)

if TYPE_CHECKING:
    import typer

    from yakiire.supplychain.baseline_event import LedgerHandle
    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.lockfile import LockEntry, Lockfile

__all__ = [
    "ACTION_APPROVE",
    "ACTION_REMOVE",
    "approval_detail",
    "approval_subject",
    "register",
    "removal",
    "run_approve",
    "run_remove",
    "valid_hash",
    "valid_key",
    "valid_scope",
]

ACTION_APPROVE: Final = "approve"
ACTION_REMOVE: Final = "remove"
HASH_SCHEME: Final = "sha256:"
HASH_CHARS_SHOWN: Final = 12
_HEX64: Final = re.compile(r"[0-9a-f]{64}")
_PAST: Final = {ACTION_APPROVE: "approved", ACTION_REMOVE: "removed"}
_KEY_LABEL: Final = "KEY"


# --- the arguments ------------------------------------------------------------------------------


def valid_key(value: str) -> str:
    """`value` when it is the key of a lock entry (`kind:name@origin`), else `BadText` (exit 2)."""
    from yakiire.supplychain.lockfile import _KEY

    text = plain_text(_KEY_LABEL, value)
    if ".." in text or _KEY.fullmatch(text) is None:
        raise BadText(_KEY_LABEL, "is not <kind>:<name>@<origin>", offending=value)
    return text


def valid_hash(value: str | None) -> str:
    """The bare 64-hex hash of `--hash` (the `sha256:` scheme is accepted), else `BadUsage`."""
    if value is None:
        raise BadUsage("--hash", "is required")
    bare = value.removeprefix(HASH_SCHEME)
    if _HEX64.fullmatch(bare) is None:
        raise BadUsage(
            "--hash",
            "must be 64 lowercase hexadecimal characters, with or without sha256:",
            offending=value,
        )
    return bare


def valid_scope(value: str) -> str:
    """`user` or `project`, else `BadUsage`."""
    from yakiire.supplychain.lock_context import SCOPES

    if value not in SCOPES:
        raise BadUsage("--scope", "must be user or project")
    return value


def _actor(as_name: str | None, deps: "LockDeps") -> str:
    """The actor of the change: `--as`, else `$YAKIIRE_ACTOR`, else `local`; plain text either way.

    The check is on the resolved value too, so a hostile `$YAKIIRE_ACTOR` cannot put control
    characters into a ledger row.
    """
    from yakiire.supplychain.ledger import resolve_actor

    given = None if as_name is None else plain_text("--as", as_name)
    return plain_text("actor", resolve_actor(given, deps.environ))


# --- what is shown and what is recorded ---------------------------------------------------------


def approval_subject(entry: "LockEntry") -> ApprovalSubject:
    """What the person reads before approving `entry`: the lock does not store the findings."""
    return ApprovalSubject(
        key=entry.key,
        tier=entry.approved_at_tier,
        origin=entry.origin,
        risk_class=entry.risk_class,
        recommendation=entry.scan.recommendation,
        ask_reason=None,
        findings=None,
        file_count=entry.file_count,
        url_count=len(entry.external_urls),
        hash_hex=entry.folder_hash,
    )


def approval_detail(entry: "LockEntry", note: str, channel: str) -> dict[str, object]:
    """The `detail` of the `approve` row. `ruleset_version` and `report_sha256` are recorded for a
    later gate and only when the entry carries them; the existing gate does not read them (S12G-10,
    documented and not fixed)."""
    detail: dict[str, object] = {"note": note, "channel": channel}
    if entry.scan.ruleset_version:
        detail["ruleset_version"] = entry.scan.ruleset_version
    if entry.scan.report_sha256 is not None:
        detail["report_sha256"] = entry.scan.report_sha256
    return detail


def _success(action: str, entry: "LockEntry", *, as_json: bool) -> CommandResult:
    if as_json:
        return CommandResult(
            out=compact_json(
                {
                    "ok": True,
                    "action": action,
                    "key": entry.key,
                    "folder_hash": entry.folder_hash,
                    "tier": entry.approved_at_tier,
                }
            )
        )
    shown = entry.folder_hash.removeprefix(HASH_SCHEME)[:HASH_CHARS_SHOWN]
    lines = (
        f"{_PAST[action]}: {safe(entry.key)}",
        f"tier: {safe(entry.approved_at_tier)}",
        f"hash: {safe(shown)}",
    )
    return CommandResult(out="\n".join(lines) + "\n")


# --- the lock and the ledger --------------------------------------------------------------------


def _locked_entry(path: Path, key: str) -> "LockEntry":
    """The entry `key` of the lock at `path`; a missing lock file is an empty lock."""
    from yakiire.supplychain.lockfile import load_lock_or_empty

    entry = load_lock_or_empty(path).entries.get(key)
    if entry is None:
        raise UnknownKey(_KEY_LABEL)
    return entry


def _writable_ledger(home: Path, deps: "LockDeps") -> "LedgerHandle":
    from yakiire.supplychain.lock_context import open_ledger

    handle = open_ledger(home, deps, write=True)
    if handle is None:
        raise StoreError("ledger", "the ledger could not be opened for writing")
    return handle


def removal(key: str, expected: "LockEntry") -> "Callable[[Lockfile], Lockfile]":
    """The `change` of `lock remove`: drop `key`, if it is still the entry that was read.

    It runs under the flock. The ledger row names the hash and the tier that were read before the
    lock was taken, so an entry that is gone or has changed since is refused, not removed under a
    row that describes something else.
    """
    from yakiire.supplychain.lockfile import without_entry

    def change(current: "Lockfile") -> "Lockfile":
        found = current.entries.get(key)
        if found is None:
            raise UnknownKey(_KEY_LABEL)
        if (found.folder_hash, found.approved_at_tier) != (
            expected.folder_hash,
            expected.approved_at_tier,
        ):
            raise HashMismatch(_KEY_LABEL, "the entry changed while the command ran")
        return without_entry(current, key)

    return change


# --- lock approve -------------------------------------------------------------------------------


def run_approve(
    deps: "LockDeps",
    *,
    key: str,
    hash_hex: str | None,
    as_name: str | None,
    note: str | None,
    scope: str,
    home_opt: Path | None,
    as_json: bool,
) -> CommandResult:
    """Approve the entry `key` at its own tier, after the terminal rule and the challenge."""
    from yakiire.supplychain.lock_context import lock_path, resolve_home, write_home
    from yakiire.supplychain.lock_txn import Announcement, LedgerStep, append_only
    from yakiire.supplychain.terminal_gate import make_challenge, require_approval

    chosen_key = valid_key(key)
    chosen_hash = valid_hash(hash_hex)
    chosen_scope = valid_scope(scope)
    actor = _actor(as_name, deps)
    chosen_note = "" if note is None else plain_text("--note", note)
    home = write_home(resolve_home(home_opt, deps), deps)
    entry = _locked_entry(lock_path(chosen_scope, home, deps.cwd), chosen_key)
    if chosen_hash != entry.folder_hash:
        raise HashMismatch("--hash")
    challenge = make_challenge(entry.folder_hash)
    subject = replace(approval_subject(entry), scope=chosen_scope, from_lock=True)
    screen = approval_screen(subject, challenge)
    channel = require_approval(
        deps.terminal,
        screen_lines=screen[:-1],
        subject_hash=entry.folder_hash,
        nonce=challenge.rpartition("-")[2],
    )
    step = LedgerStep(
        ACTION_APPROVE,
        entry.key,
        entry.folder_hash,
        entry.approved_at_tier,
        approval_detail(entry, chosen_note, channel),
    )
    announce = Announcement(entry.key, ACTION_APPROVE, entry.folder_hash, entry.approved_at_tier)
    handle = _writable_ledger(home, deps)
    try:
        append_only((step,), ledger=handle.ledger, actor=actor, sink=deps.sink, announce=announce)
    finally:
        handle.close()
    return _success(ACTION_APPROVE, entry, as_json=as_json)


# --- lock remove --------------------------------------------------------------------------------


def run_remove(
    deps: "LockDeps",
    *,
    key: str,
    as_name: str | None,
    scope: str,
    home_opt: Path | None,
    as_json: bool,
) -> CommandResult:
    """Remove the entry `key` from the lock and record it; no terminal, because it tightens."""
    from yakiire.supplychain.lock_context import lock_path, resolve_home, write_home
    from yakiire.supplychain.lock_txn import Announcement, LedgerStep, commit_change

    chosen_key = valid_key(key)
    chosen_scope = valid_scope(scope)
    actor = _actor(as_name, deps)
    home = write_home(resolve_home(home_opt, deps), deps)
    target = lock_path(chosen_scope, home, deps.cwd)
    entry = _locked_entry(target, chosen_key)
    step = LedgerStep(ACTION_REMOVE, entry.key, entry.folder_hash, entry.approved_at_tier, {})
    announce = Announcement(entry.key, ACTION_REMOVE, entry.folder_hash, entry.approved_at_tier)
    handle = _writable_ledger(home, deps)
    try:
        commit_change(
            target,
            removal(chosen_key, entry),
            (step,),
            ledger=handle.ledger,
            actor=actor,
            sink=deps.sink,
            announce=announce,
        )
    finally:
        handle.close()
    return _success(ACTION_REMOVE, entry, as_json=as_json)


# --- the commands -------------------------------------------------------------------------------


def register(app: "typer.Typer", deps: "LockDeps | None") -> None:
    """Add `approve` and `remove` to the `lock` app."""
    import typer

    from yakiire.supplychain import lock_help, lock_read
    from yakiire.supplychain.cli_lock import emit, resolve_deps

    @app.command("approve", help=lock_help.APPROVE_HELP, short_help=lock_help.APPROVE_SUMMARY)
    def approve_command(
        key: Annotated[str, typer.Argument(help=lock_help.ARG_KEY)],
        hash_hex: Annotated[str | None, typer.Option("--hash", help=lock_help.OPT_HASH)] = None,
        as_name: Annotated[str | None, typer.Option("--as", help=lock_help.OPT_AS_ACTOR)] = None,
        note: Annotated[str | None, typer.Option("--note", help=lock_help.OPT_NOTE)] = None,
        scope: Annotated[str, typer.Option("--scope", help=lock_help.OPT_SCOPE)] = "user",
        home: Annotated[Path | None, typer.Option("--home", help=lock_help.OPT_HOME)] = None,
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(
            lock_read.run(
                lambda: run_approve(
                    resolve_deps(deps),
                    key=key,
                    hash_hex=hash_hex,
                    as_name=as_name,
                    note=note,
                    scope=scope,
                    home_opt=home,
                    as_json=as_json,
                ),
                as_json=as_json,
            )
        )

    @app.command("remove", help=lock_help.REMOVE_HELP, short_help=lock_help.REMOVE_SUMMARY)
    def remove_command(
        key: Annotated[str, typer.Argument(help=lock_help.ARG_KEY)],
        as_name: Annotated[str | None, typer.Option("--as", help=lock_help.OPT_AS_ACTOR)] = None,
        scope: Annotated[str, typer.Option("--scope", help=lock_help.OPT_SCOPE)] = "user",
        home: Annotated[Path | None, typer.Option("--home", help=lock_help.OPT_HOME)] = None,
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(
            lock_read.run(
                lambda: run_remove(
                    resolve_deps(deps),
                    key=key,
                    as_name=as_name,
                    scope=scope,
                    home_opt=home,
                    as_json=as_json,
                ),
                as_json=as_json,
            )
        )
