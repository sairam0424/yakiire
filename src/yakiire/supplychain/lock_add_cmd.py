"""`lock add PATH`: scan a skill folder, ask the install gate, and lock it (wave 2, S12-C, unit U8).

Contract sections 4, 6, 8 and 9. This unit builds everything except the approval of an `ask`: with
`--approve` an `ask` exits 2 (`bad_usage`) until the approval path replaces that one branch. The
order is fixed and every step happens before the next one starts:

1. every argument and option text is validated (tier, origin, `--key`, `--commit`, `--source-url`,
   `--as`, `--note`, `--scope`); a bad one is exit 2 and nothing else happens;
2. the SOURCE PATH RULE: PATH must be a real folder inside the current folder (the scope root of
   both scopes), not a link, not the root itself, with no link on the way and no `..` segment. Its
   POSIX relative path is what the lock records. A refusal is `source_path_unsupported`, exit 2,
   before any scan, any home check, any ledger row;
3. the yakiire home is made safe for a write (`write_home`) BEFORE the policy, the ledger or the
   store is read;
4. the folder is scanned ONCE (`lock_gate.scan_candidate`); the hash the gate evaluates is the hash
   of the entry (one scan, one hash);
5. the gate decides with the ledger opened READ-ONLY (a home with no store is an empty one), so
   that an approval already recorded for exactly this hash and tier still counts and a refusal
   creates nothing, not even an empty store. `deny` is exit 1 and writes nothing. `ask` without
   `--approve` is exit 3 (`reason: security_refusal`, the decision on standard output) and writes
   nothing. `allow` goes on;
6. only now are the store opened for writing and the project folder `<cwd>/.yakiire` made (project
   scope), and `lock_txn.commit_change` writes the lock entry and the `install` row
   (`{"decision": "allow"}`) under the one flock, then publishes `security.lock.changed` (action
   `add`) once both succeeded. An existing key is replaced.

The entry takes its fields only from the scan and the options: kind skill; the bare folder hash
(the file shows `sha256:` in front); file count and bytes of the target; `has_scripts`, the external
URLs and the risk class of the features; the scanner name, version, ruleset and mode of the models,
the recommendation, the completeness and the report hash; provenance level 0, basis `tofu`; the
approved tier is the tier of the option. `--yes`, `--force` and every other approval switch do not
exist, and no configuration file is read (R-INERT, contract section 11).

Standard library, `lock_errors`, `lock_read`, `render`, `lock_gate`, `lock_check_cmd` and
`lock_write_cmd` at the top level; the engine and `typer` are imported inside the functions
(contract section 10).
"""

import os
import re
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

from yakiire.supplychain.lock_check_cmd import (
    EXIT_ASK,
    EXIT_DENY,
    REFUSAL_LINE,
    decision_json,
    decision_text,
)
from yakiire.supplychain.lock_errors import (
    BadText,
    BadUsage,
    PluginUnsupported,
    SourcePathUnsupported,
)
from yakiire.supplychain.lock_gate import DEFAULT_ORIGIN, DEFAULT_TIER, valid_origin, valid_tier
from yakiire.supplychain.lock_read import CommandResult
from yakiire.supplychain.lock_write_cmd import valid_key, valid_scope
from yakiire.supplychain.render import compact_json, plain_text, safe

if TYPE_CHECKING:
    import typer

    from yakiire.security.models import Recommendation as ScanRecommendation
    from yakiire.security.models import ScanResult
    from yakiire.supplychain.baseline_event import LedgerHandle
    from yakiire.supplychain.gate import GateDecision
    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.lockfile import LockEntry
    from yakiire.supplychain.lockfile import Recommendation as LockRecommendation
    from yakiire.supplychain.policy import Tier

__all__ = [
    "ACTION_ADD",
    "EVENT_INSTALL",
    "build_entry",
    "register",
    "run_add",
    "source_relative",
    "valid_commit",
]

ACTION_ADD: Final = "add"
EVENT_INSTALL: Final = "install"
HASH_CHARS_SHOWN: Final = 12
APPROVAL_LATER: Final = "approval path arrives in U9"
_COMMIT: Final = re.compile(r"[0-9a-f]{40}", re.ASCII)
_PLUGIN_PREFIX: Final = "plugin:"
_SEPARATOR: Final = "/"
_PATH_LABEL: Final = "PATH"


# --- the arguments ------------------------------------------------------------------------------


def valid_commit(value: str) -> str:
    """`value` when it is 40 lowercase hexadecimal characters, else `BadText` (exit 2)."""
    text = plain_text("--commit", value)
    if _COMMIT.fullmatch(text) is None:
        raise BadText("--commit", "must be 40 lowercase hexadecimal characters", offending=value)
    return text


def source_relative(path: Path, root: Path) -> str:
    """The POSIX path of the folder `path` relative to `root`, or `SourcePathUnsupported`.

    `path` is a real folder inside `root`: not `root` itself, not a link, no link on the way
    (checked from `root` down), no `..` segment as typed, and its real location is where its
    relative path says. Nothing is scanned or written. A path that is not a folder is `BadUsage`
    (the same refusal as `lock check`).
    """
    text = os.fspath(path)
    if not text or "\0" in text:
        raise SourcePathUnsupported(_PATH_LABEL, "is empty or holds a NUL character")
    if ".." in text.split(_SEPARATOR):
        raise SourcePathUnsupported(_PATH_LABEL, "must not hold a .. segment")
    base = os.path.abspath(root)
    lexical = os.path.abspath(os.path.join(base, text))
    relative = os.path.relpath(lexical, base)
    if relative == os.curdir:
        raise SourcePathUnsupported(_PATH_LABEL, "is the current folder itself")
    parts = relative.split(os.sep)
    if parts[0] == os.pardir:
        raise SourcePathUnsupported(_PATH_LABEL, "is outside the current folder")
    walked = base
    for part in parts:
        walked = os.path.join(walked, part)
        if os.path.islink(walked):
            raise SourcePathUnsupported(_PATH_LABEL, "is a link or passes through a link")
    if not os.path.isdir(lexical):
        raise BadUsage(_PATH_LABEL, "is not a folder")
    if os.path.realpath(lexical) != os.path.join(os.path.realpath(base), relative):
        raise SourcePathUnsupported(_PATH_LABEL, "does not lie where its path says")
    return _SEPARATOR.join(parts)


def _key_and_names(
    key_opt: str | None, origin_opt: str | None, relative: str
) -> tuple[str, str, str]:
    """The key, the name and the origin of the entry: from `--key`, else from the folder name."""
    from yakiire.supplychain.lockfile import _KEY, lock_key

    if key_opt is None:
        origin = valid_origin(DEFAULT_ORIGIN if origin_opt is None else origin_opt)
        name = relative.rpartition(_SEPARATOR)[2]
        return valid_key(lock_key("skill", name, origin)), name, origin
    text = plain_text("--key", key_opt)
    if text.startswith(_PLUGIN_PREFIX):
        raise PluginUnsupported("--key", "plugin entries cannot be locked yet")
    chosen = valid_key(text)
    matched = _KEY.fullmatch(chosen)
    if matched is None:
        raise BadText("--key", "is not <kind>:<name>@<origin>", offending=key_opt)
    name, origin = matched.group(2), matched.group(3)
    if origin_opt is not None and origin_opt != origin:
        raise BadUsage("--origin", "does not match the origin of --key")
    return chosen, name, origin


def _actor(as_name: str | None, deps: "LockDeps") -> str:
    """The actor: `--as`, else `$YAKIIRE_ACTOR`, else `local`; plain text either way."""
    from yakiire.supplychain.ledger import resolve_actor

    given = None if as_name is None else plain_text("--as", as_name)
    return plain_text("actor", resolve_actor(given, deps.environ))


# --- the entry ----------------------------------------------------------------------------------


def _recommendation(value: "ScanRecommendation") -> "LockRecommendation":
    from yakiire.security.models import Recommendation

    if value is Recommendation.SAFE:
        return "SAFE"
    if value is Recommendation.CAUTION:
        return "CAUTION"
    return "DO_NOT_INSTALL"


def build_entry(
    scan: "ScanResult",
    digest: str,
    *,
    name: str,
    origin: str,
    tier: "Tier",
    relative: str,
    source_url: str | None,
    commit: str | None,
) -> "LockEntry":
    """The lock entry of a scanned folder: every field from the scan or from the options."""
    from yakiire.security.models import RULESET_VERSION, SCANNER_MODE, SCANNER_NAME, SCANNER_VERSION
    from yakiire.supplychain.lockfile import LockEntry, LockProvenance, LockScan, LockSource

    return LockEntry(
        kind="skill",
        name=name,
        origin=origin,
        tier=tier,
        approved_at_tier=tier,
        folder_hash=digest,
        file_count=scan.target.file_count,
        total_bytes=scan.target.total_bytes,
        has_scripts=scan.features.has_scripts,
        external_urls=scan.features.external_urls,
        risk_class=scan.features.risk_class,
        scan=LockScan(
            tool=SCANNER_NAME,
            version=SCANNER_VERSION,
            ruleset_version=RULESET_VERSION,
            mode=SCANNER_MODE,
            recommendation=_recommendation(scan.risk.recommendation),
            complete=scan.completeness.is_complete,
            report_sha256=scan.report_sha256,
        ),
        provenance=LockProvenance(level=0, basis="tofu"),
        source=LockSource(type="path", path=relative, url=source_url, commit=commit),
    )


def _evaluated_hash(decision: "GateDecision", scan: "ScanResult") -> str:
    """The hash the gate evaluated: the one hash of the one scan (an allow always has it)."""
    digest = decision.scanned_hash
    if digest is None or digest != scan.target.folder_hash:
        raise ValueError("an allow must carry the hash of the scanned folder")
    return digest


def _success(entry: "LockEntry", *, as_json: bool) -> CommandResult:
    if as_json:
        return CommandResult(
            out=compact_json(
                {
                    "ok": True,
                    "action": ACTION_ADD,
                    "key": entry.key,
                    "folder_hash": entry.folder_hash,
                    "tier": entry.approved_at_tier,
                }
            )
        )
    lines = (
        f"added: {safe(entry.key)}",
        f"tier: {safe(entry.approved_at_tier)}",
        f"hash: {safe(entry.folder_hash[:HASH_CHARS_SHOWN])}",
    )
    return CommandResult(out="\n".join(lines) + "\n")


def _writable_ledger(home: Path, deps: "LockDeps") -> "LedgerHandle":
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.lock_context import open_ledger

    handle = open_ledger(home, deps, write=True)
    if handle is None:
        raise StoreError("ledger", "the ledger could not be opened for writing")
    return handle


# --- lock add -----------------------------------------------------------------------------------


def run_add(
    deps: "LockDeps",
    *,
    path: Path,
    key: str | None,
    tier: str,
    origin: str | None,
    commit: str | None,
    source_url: str | None,
    approve: bool,
    as_name: str | None,
    note: str | None,
    scope: str,
    home_opt: Path | None,
    as_json: bool,
) -> CommandResult:
    """Lock the folder `path` when the gate allows it; exit 1 on a deny, 3 on an unanswered ask."""
    from yakiire.supplychain.lock_context import (
        ensure_project_folder,
        load_effective_policy,
        lock_path,
        resolve_home,
        write_home,
    )
    from yakiire.supplychain.lock_gate import decide, scan_candidate
    from yakiire.supplychain.lock_txn import Announcement, LedgerStep, commit_change
    from yakiire.supplychain.lockfile import with_entry

    chosen_tier = valid_tier(tier)
    chosen_scope = valid_scope(scope)
    chosen_commit = None if commit is None else valid_commit(commit)
    chosen_url = None if source_url is None else plain_text("--source-url", source_url)
    actor = _actor(as_name, deps)
    if note is not None:
        plain_text("--note", note)
    relative = source_relative(path, deps.cwd)
    chosen_key, name, chosen_origin = _key_and_names(key, origin, relative)
    home = write_home(resolve_home(home_opt, deps), deps)
    policy, warnings = load_effective_policy(home, deps.cwd, euid=deps.euid)
    scan, found = scan_candidate(
        Path(relative), tier=chosen_tier, origin=chosen_origin, version=None, deps=deps
    )
    candidate = replace(found, name=name)
    decision = decide(candidate, scan, home=home, deps=deps, write_ledger=False, policy=policy)
    notes = tuple(f"note: {safe(each)}" for each in warnings)
    if decision.decision == "deny":
        out = decision_json(decision) if as_json else decision_text(decision)
        return CommandResult(EXIT_DENY, out, notes)
    if decision.decision == "ask":
        if approve:
            raise BadUsage("--approve", APPROVAL_LATER)
        out = decision_json(decision) if as_json else decision_text(decision)
        return CommandResult(EXIT_ASK, out, (*notes, REFUSAL_LINE))
    entry = build_entry(
        scan,
        _evaluated_hash(decision, scan),
        name=name,
        origin=chosen_origin,
        tier=chosen_tier,
        relative=relative,
        source_url=chosen_url,
        commit=chosen_commit,
    )
    step = LedgerStep(
        EVENT_INSTALL,
        entry.key,
        entry.folder_hash,
        entry.approved_at_tier,
        {"decision": decision.decision},
    )
    announce = Announcement(entry.key, ACTION_ADD, entry.folder_hash, entry.approved_at_tier)
    if chosen_scope == "project":
        ensure_project_folder(deps.cwd)
    handle = _writable_ledger(home, deps)
    try:
        commit_change(
            lock_path(chosen_scope, home, deps.cwd),
            lambda current: with_entry(current, entry.key, entry),
            (step,),
            ledger=handle.ledger,
            actor=actor,
            sink=deps.sink,
            announce=announce,
        )
    finally:
        handle.close()
    return CommandResult(out=_success(entry, as_json=as_json).out, err=notes)


# --- the command --------------------------------------------------------------------------------


def register(app: "typer.Typer", deps: "LockDeps | None") -> None:
    """Add `add` to the `lock` app."""
    import typer

    from yakiire.supplychain import lock_help, lock_read
    from yakiire.supplychain.cli_lock import emit, resolve_deps

    @app.command("add", help=lock_help.ADD_HELP, short_help=lock_help.ADD_SUMMARY)
    def add_command(
        path: Annotated[Path, typer.Argument(help=lock_help.ARG_ADD_PATH)],
        key: Annotated[str | None, typer.Option("--key", help=lock_help.OPT_KEY)] = None,
        tier: Annotated[str, typer.Option("--tier", help=lock_help.OPT_TIER)] = DEFAULT_TIER,
        origin: Annotated[str | None, typer.Option("--origin", help=lock_help.OPT_ORIGIN)] = None,
        commit: Annotated[str | None, typer.Option("--commit", help=lock_help.OPT_COMMIT)] = None,
        source_url: Annotated[
            str | None, typer.Option("--source-url", help=lock_help.OPT_SOURCE_URL)
        ] = None,
        approve: Annotated[bool, typer.Option("--approve", help=lock_help.OPT_APPROVE)] = False,
        as_name: Annotated[str | None, typer.Option("--as", help=lock_help.OPT_AS_ACTOR)] = None,
        note: Annotated[str | None, typer.Option("--note", help=lock_help.OPT_NOTE)] = None,
        scope: Annotated[str, typer.Option("--scope", help=lock_help.OPT_SCOPE)] = "user",
        home: Annotated[Path | None, typer.Option("--home", help=lock_help.OPT_HOME)] = None,
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(
            lock_read.run(
                lambda: run_add(
                    resolve_deps(deps),
                    path=path,
                    key=key,
                    tier=tier,
                    origin=origin,
                    commit=commit,
                    source_url=source_url,
                    approve=approve,
                    as_name=as_name,
                    note=note,
                    scope=scope,
                    home_opt=home,
                    as_json=as_json,
                ),
                as_json=as_json,
            )
        )
