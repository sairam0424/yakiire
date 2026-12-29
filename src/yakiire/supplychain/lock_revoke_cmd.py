"""`lock revoke`: add a revocation to the store and record it in the ledger (wave 2, S12-C, U13).

Contract sections 3, 5, 6, 8 and 9.

Exactly ONE selector names what is revoked: `--hash HEX` (a skill folder hash, kind `skill_sha256`),
`--name NAME` with `--kind skill|plugin` (kind `name`), `--publisher ORIGIN`, `--signer IDENTITY`,
or `--import FILE` (a revocation feed of the engine, `revocation.parse_feed`). Zero or two selectors
are `BadUsage` (exit 2) and nothing is written. `--reason` is required (3 to 200 characters, plain
text), `--ref` and `--as` are plain text too. The command needs no terminal and no challenge: a
revocation only tightens.
A feed is imported `tighten_only`: a `withdrawn` entry never lifts an active revocation. How
many entries were not applied for that reason is the last `note:` line (with `--json` the key
`withdrawn_kept`, and no line) and `withdrawn_kept` in the ledger row, only when not 0.

The order is fixed, and it is FAIL-SAFE:

1. every argument and option text is validated; a bad one is exit 2 and nothing else happens. A
   name, publisher or signer that looks like a secret is refused here, and so is a feed with such
   an entry id or target (after step 2, before the store is opened);
2. the yakiire home is made safe for a write (`write_home`) BEFORE the feed file is read, the store
   is opened or the ledger is touched;
3. the store takes the revocation in its own SQLite transaction (`add_local_revocation`, or
   `import_feed` for a feed);
4. only then the ledger gets ONE `revoke` row. A ledger failure after step 3 is exit 2
   (`ledger_write_failed`, or `ledger_tampered`) and the revocation STAYS: a tightening is never
   rolled back;
5. the entries of the USER `skills.lock` that the store now revokes are listed. This command has no
   `--scope`, so the project lock is not read (a PROPOSAL, noted for W12). A lock that cannot be
   read is a `note:` line, never a failure after the revocation was written.

`--import` reads the file with `read_untrusted_text` (at most 1 MiB). An applied feed writes one
`revoke` row `{import_sha256, serial, entries, reason, ref}` (subject `revoke:import:<sha256>`,
plus `withdrawn_kept` as said above). A
rejected feed (a lower serial, a reused serial, a feed from the future) appends the
`FeedImport.ledger_request` as the `fail` event and is exit 2 `feed_rejected` with the library's
reason as the `detail`; the same feed again is a no-op: exit 0, no row (PROPOSAL).

`--emit-managed-settings` is accepted only with `--import` (PROPOSAL: a single hash, name, publisher
or signer has no `plugin@marketplace` pair). It prints `revocation.emit_managed_settings(
feed.entries)` and nothing else on standard output, so it can be redirected; the notes go to
standard error. With `--json` the settings are one key of the JSON object. It never writes a file.
The settings follow the feed FILE, not the store: a plugin name the feed withdraws is not in
them even when its revocation stays active here (a known limit).

No `security.*` event is published by this command (contract section 9). Like every command of the
wave it reads no configuration file (R-INERT, section 11). Standard library, `lock_errors`,
`lock_read` and `render` at the top level; the engine and `typer` are imported inside the functions
(contract section 10).
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

from yakiire.supplychain.errors import StoreError
from yakiire.supplychain.lock_errors import BadText, BadUsage, FeedRejected, LedgerWriteFailed
from yakiire.supplychain.lock_read import CommandResult
from yakiire.supplychain.render import compact_json, plain_text, safe

if TYPE_CHECKING:
    import sqlite3

    import typer

    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.lock_txn import LedgerAppender
    from yakiire.supplychain.revocation import Feed, FeedImport
    from yakiire.supplychain.views import RevocationKind

__all__ = [
    "ACTION_IMPORT",
    "ACTION_REVOKE",
    "IMPORT_MAX_BYTES",
    "Target",
    "choose_selector",
    "import_revocations",
    "record_revocation",
    "register",
    "run_revoke",
    "valid_reason",
]

ACTION_REVOKE: Final = "revoke"
ACTION_IMPORT: Final = "revoke_import"
REVOKE_EVENT: Final = "revoke"
FEED_SOURCE: Final = "import"
IMPORT_MAX_BYTES: Final = 1024 * 1024
MIN_REASON_CHARS: Final = 3
ASSET_KINDS: Final = ("skill", "plugin")
_SUBJECT: Final = "revoke:{kind}:{value}"
_SELECTORS: Final = "--hash, --name, --publisher, --signer or --import"
_KEPT_NOTE: Final = (
    "note: withdrawn entries not applied: {count} "
    "(a feed can only add revocations; an active revocation stays active)"
)


@dataclass(frozen=True, slots=True)
class Target:
    """What one revocation names: the kind, the value, and the asset kind for a `name`."""

    kind: "RevocationKind"
    value: str
    asset_kind: str | None = None


# --- the arguments ------------------------------------------------------------------------------


def choose_selector(
    *,
    hash_hex: str | None,
    name: str | None,
    asset_kind: str | None,
    publisher: str | None,
    signer: str | None,
    import_file: Path | None,
) -> "Target | Path":
    """The one selector that was given, as a `Target` or the feed file; anything else is `BadUsage`.

    `--kind` belongs to `--name` and to nothing else, and `--name` needs it: the store keeps a name
    per asset kind.
    """
    from yakiire.supplychain.lock_write_cmd import valid_hash

    given = (hash_hex, name, publisher, signer, import_file)
    if sum(each is not None for each in given) != 1:
        raise BadUsage("revoke", f"needs exactly one of {_SELECTORS}")
    if asset_kind is not None and name is None:
        raise BadUsage("--kind", "is only used with --name")
    if import_file is not None:
        return import_file
    if hash_hex is not None:
        return Target("skill_sha256", valid_hash(hash_hex))
    if name is not None:
        if asset_kind not in ASSET_KINDS:
            raise BadUsage("--kind", "must be skill or plugin, and --name needs it")
        return Target("name", _named("--name", name), asset_kind)
    if publisher is not None:
        return Target("publisher", _named("--publisher", publisher))
    return Target("signer", _named("--signer", signer if signer is not None else ""))


def _named(label: str, value: str) -> str:
    """`value` as plain text that is not empty or blank, else `BadText` or `BadUsage`."""
    from yakiire.supplychain.lock_add_cmd import refuse_secret_shaped

    text = plain_text(label, value)
    if not text.strip():
        raise BadUsage(label, "must not be empty")
    refuse_secret_shaped(label, text)
    return text


def valid_reason(value: str | None) -> str:
    """`--reason`: required, plain text of 3 to 200 characters."""
    if value is None:
        raise BadUsage("--reason", "is required")
    text = plain_text("--reason", value)
    if len(text) < MIN_REASON_CHARS:
        raise BadText(
            "--reason", f"the text is shorter than {MIN_REASON_CHARS} characters", offending=value
        )
    return text


def _actor(as_name: str | None, deps: "LockDeps") -> str:
    """The actor: `--as`, else `$YAKIIRE_ACTOR`, else `local`; plain text either way."""
    from yakiire.supplychain.ledger import resolve_actor

    given = None if as_name is None else plain_text("--as", as_name)
    return plain_text("actor", resolve_actor(given, deps.environ))


# --- the store, then the ledger -----------------------------------------------------------------


def _append(
    ledger: "LedgerAppender",
    event: str,
    subject: str,
    detail: Mapping[str, object],
    actor: str,
) -> None:
    """One ledger row; a store failure is `ledger_write_failed`, a tampered chain passes through."""
    try:
        ledger.append(event, subject, folder_hash=None, tier=None, actor=actor, detail=detail)
    except StoreError as exc:
        raise LedgerWriteFailed("", str(exc)) from exc


def record_revocation(
    conn: "sqlite3.Connection",
    ledger: "LedgerAppender",
    deps: "LockDeps",
    *,
    target: Target,
    reason: str,
    reference: str | None,
    actor: str,
) -> None:
    """Revoke `target` in the store (its own transaction), THEN append the `revoke` row.

    A failure of the append leaves the revocation in the store: it is never rolled back.
    """
    from yakiire.supplychain.revocation import add_local_revocation

    add_local_revocation(
        conn,
        kind=target.kind,
        value=target.value,
        asset_kind=target.asset_kind,
        reason=reason,
        reference=reference,
        now_ms=deps.clock.now_ms(),
        ids=deps.ids,
    )
    detail: dict[str, object] = {
        "kind": target.kind,
        "value": target.value,
        "reason": reason,
        "ref": reference,
    }
    if target.asset_kind is not None:
        detail["asset_kind"] = target.asset_kind
    subject = _SUBJECT.format(kind=target.kind, value=target.value)
    _append(ledger, REVOKE_EVENT, subject, detail, actor)


def import_revocations(
    conn: "sqlite3.Connection",
    ledger: "LedgerAppender",
    deps: "LockDeps",
    *,
    feed: "Feed",
    reason: str,
    reference: str | None,
    actor: str,
) -> "FeedImport":
    """Import `feed` in one store transaction, then record the outcome in the ledger.

    The import is `tighten_only`: a withdrawn entry whose revocation is active is not applied
    and is counted in `kept`.

    Applied: one `revoke` row. Rejected: the library's own `fail` request is appended and the
    result is `FeedRejected` (reason `feed_rejected`, the library reason as detail). A no-op writes
    nothing.
    """
    from yakiire.supplychain.revocation import import_feed

    # authentic=True: the operator names this file on the command line and so vouches for it. No
    # signature is checked in this version (the unsigned feed is a documented limit, D-6), so
    # the import is tighten_only: a `withdrawn` entry never lifts an active revocation.
    outcome = import_feed(
        conn,
        feed,
        FEED_SOURCE,
        deps.clock.now_ms(),
        authentic=True,
        ids=deps.ids,
        tighten_only=True,
    )
    if outcome.status == "applied":
        detail: dict[str, object] = {
            "import_sha256": feed.subject_sha256,
            "serial": feed.serial,
            "entries": outcome.entries,
            "reason": reason,
            "ref": reference,
        }
        if outcome.kept > 0:
            detail["withdrawn_kept"] = outcome.kept
        subject = _SUBJECT.format(kind=FEED_SOURCE, value=feed.subject_sha256)
        _append(ledger, REVOKE_EVENT, subject, detail, actor)
    elif outcome.status == "rejected":
        request = outcome.ledger_request
        if request is not None:
            _append(ledger, request.event, request.subject_key, request.detail, actor)
        raise FeedRejected("revocation feed", "was rejected", detail=outcome.reason or "")
    return outcome


def _read_feed(path: Path, deps: "LockDeps") -> "Feed":
    from yakiire.core.safeio import read_untrusted_text
    from yakiire.supplychain.lock_add_cmd import refuse_secret_shaped
    from yakiire.supplychain.revocation import parse_feed

    try:
        text = read_untrusted_text(deps.cwd / path, max_bytes=IMPORT_MAX_BYTES)
    except OSError:
        raise BadUsage("--import", "the feed file cannot be read") from None
    feed = parse_feed(text)
    for entry in feed.entries:  # kept by the store and printed; summaries are redacted there
        refuse_secret_shaped("--import", entry.id)
        refuse_secret_shaped("--import", entry.value)
    return feed


# --- what is shown ------------------------------------------------------------------------------


def _matching_keys(
    conn: "sqlite3.Connection", home: Path, deps: "LockDeps"
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The keys of the USER lock that the store now revokes, and the notes (a lock that fails)."""
    from yakiire.core.errors import YakiireError
    from yakiire.supplychain.lock_context import lock_path
    from yakiire.supplychain.lockfile import load_lock_or_empty
    from yakiire.supplychain.revocation import is_revoked

    try:
        lock = load_lock_or_empty(lock_path("user", home, deps.cwd))
    except YakiireError as error:
        reason = getattr(error, "reason", "error")
        return (), (f"note: the user skills.lock could not be read ({safe(str(reason))})",)
    keys = tuple(
        key
        for key, entry in sorted(lock.entries.items())
        if is_revoked(
            conn,
            skill_sha256=entry.folder_hash,
            file_sha256s=(),
            name=entry.name,
            asset_kind=entry.kind,
            origin=entry.origin,
            identity=entry.provenance.identity,
        )
        is not None
    )
    return keys, ()


def _lines(head: str, keys: tuple[str, ...], notes: tuple[str, ...]) -> tuple[str, ...]:
    count = str(len(keys)) if keys else "none"
    shown = [f"entries of the user skills.lock now revoked: {count}"]
    shown.extend(f"  {safe(key)}" for key in keys)
    return (head, *shown, *notes)


def _single_result(
    target: Target, keys: tuple[str, ...], notes: tuple[str, ...], *, as_json: bool
) -> CommandResult:
    if as_json:
        document: dict[str, object] = {
            "ok": True,
            "action": ACTION_REVOKE,
            "kind": target.kind,
            "value": target.value,
            "asset_kind": target.asset_kind,
            "matches": list(keys),
        }
        return CommandResult(out=compact_json(document), err=notes)
    suffix = "" if target.asset_kind is None else f" ({safe(target.asset_kind)})"
    head = f"revoked: {target.kind} {safe(target.value)}{suffix}"
    return CommandResult(out="\n".join(_lines(head, keys, ())) + "\n", err=notes)


def _import_result(
    outcome: "FeedImport",
    feed: "Feed",
    keys: tuple[str, ...],
    notes: tuple[str, ...],
    *,
    managed: str | None,
    as_json: bool,
) -> CommandResult:
    if as_json:
        document: dict[str, object] = {
            "ok": True,
            "action": ACTION_IMPORT,
            "status": outcome.status,
            "serial": feed.serial,
            "entries": len(feed.entries),
            "matches": list(keys),
        }
        if outcome.kept > 0:
            document["withdrawn_kept"] = outcome.kept
        if managed is not None:
            document["managed_settings"] = json.loads(managed)
        return CommandResult(out=compact_json(document), err=notes)
    if outcome.status == "noop":
        head = f"unchanged: serial {feed.serial} was already imported"
    else:
        head = f"imported: serial {feed.serial}, {len(feed.entries)} entries"
    kept = (_KEPT_NOTE.format(count=outcome.kept),) if outcome.kept > 0 else ()
    lines = _lines(head, keys, (*notes, *kept))
    if managed is None:
        return CommandResult(out="\n".join(lines) + "\n")
    return CommandResult(out=managed, err=lines)


# --- lock revoke --------------------------------------------------------------------------------


def run_revoke(
    deps: "LockDeps",
    *,
    hash_hex: str | None,
    name: str | None,
    asset_kind: str | None,
    publisher: str | None,
    signer: str | None,
    import_file: Path | None,
    reason: str | None,
    reference: str | None,
    emit_managed: bool,
    as_name: str | None,
    home_opt: Path | None,
    as_json: bool,
) -> CommandResult:
    """Revoke what the one selector names, record it, and list the user-lock entries it hits."""
    from yakiire.supplychain import revocation
    from yakiire.supplychain.lock_context import open_ledger, resolve_home, write_home

    chosen = choose_selector(
        hash_hex=hash_hex,
        name=name,
        asset_kind=asset_kind,
        publisher=publisher,
        signer=signer,
        import_file=import_file,
    )
    if emit_managed and not isinstance(chosen, Path):
        raise BadUsage("--emit-managed-settings", "is only used with --import")
    chosen_reason = valid_reason(reason)
    chosen_ref = None if reference is None else plain_text("--ref", reference)
    actor = _actor(as_name, deps)
    home = write_home(resolve_home(home_opt, deps), deps)
    feed = _read_feed(chosen, deps) if isinstance(chosen, Path) else None
    handle = open_ledger(home, deps, write=True)
    if handle is None:
        raise StoreError("ledger", "the ledger could not be opened for writing")
    try:
        if feed is None:
            assert isinstance(chosen, Target)
            record_revocation(
                handle.conn,
                handle.ledger,
                deps,
                target=chosen,
                reason=chosen_reason,
                reference=chosen_ref,
                actor=actor,
            )
            keys, notes = _matching_keys(handle.conn, home, deps)
            return _single_result(chosen, keys, notes, as_json=as_json)
        outcome = import_revocations(
            handle.conn,
            handle.ledger,
            deps,
            feed=feed,
            reason=chosen_reason,
            reference=chosen_ref,
            actor=actor,
        )
        keys, notes = _matching_keys(handle.conn, home, deps)
        managed = revocation.emit_managed_settings(feed.entries) if emit_managed else None
        return _import_result(outcome, feed, keys, notes, managed=managed, as_json=as_json)
    finally:
        handle.close()


# --- the command --------------------------------------------------------------------------------


def register(app: "typer.Typer", deps: "LockDeps | None") -> None:
    """Add `revoke` to the `lock` app."""
    import typer

    from yakiire.supplychain import lock_help, lock_read
    from yakiire.supplychain.cli_lock import emit, resolve_deps

    @app.command("revoke", help=lock_help.REVOKE_HELP, short_help=lock_help.REVOKE_SUMMARY)
    def revoke_command(
        hash_hex: Annotated[
            str | None, typer.Option("--hash", help=lock_help.OPT_REVOKE_HASH)
        ] = None,
        name: Annotated[str | None, typer.Option("--name", help=lock_help.OPT_REVOKE_NAME)] = None,
        asset_kind: Annotated[
            str | None, typer.Option("--kind", help=lock_help.OPT_REVOKE_KIND)
        ] = None,
        publisher: Annotated[
            str | None, typer.Option("--publisher", help=lock_help.OPT_REVOKE_PUBLISHER)
        ] = None,
        signer: Annotated[
            str | None, typer.Option("--signer", help=lock_help.OPT_REVOKE_SIGNER)
        ] = None,
        import_file: Annotated[
            Path | None, typer.Option("--import", help=lock_help.OPT_REVOKE_IMPORT)
        ] = None,
        reason: Annotated[
            str | None, typer.Option("--reason", help=lock_help.OPT_REVOKE_REASON)
        ] = None,
        reference: Annotated[
            str | None, typer.Option("--ref", help=lock_help.OPT_REVOKE_REF)
        ] = None,
        emit_managed: Annotated[
            bool, typer.Option("--emit-managed-settings", help=lock_help.OPT_EMIT_MANAGED)
        ] = False,
        as_name: Annotated[str | None, typer.Option("--as", help=lock_help.OPT_AS_ACTOR)] = None,
        home: Annotated[Path | None, typer.Option("--home", help=lock_help.OPT_HOME)] = None,
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(
            lock_read.run(
                lambda: run_revoke(
                    resolve_deps(deps),
                    hash_hex=hash_hex,
                    name=name,
                    asset_kind=asset_kind,
                    publisher=publisher,
                    signer=signer,
                    import_file=import_file,
                    reason=reason,
                    reference=reference,
                    emit_managed=emit_managed,
                    as_name=as_name,
                    home_opt=home,
                    as_json=as_json,
                ),
                as_json=as_json,
            )
        )
