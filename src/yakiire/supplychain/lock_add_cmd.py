"""`lock add PATH`: scan a skill folder, ask the install gate, and lock it (wave 2, S12-C, unit U8).

Contract sections 4, 5, 6, 8 and 9. `--approve` on an `ask` (unit U9) is the second of the two
approval paths of the lock CLI; the first is `lock approve`. The order is fixed and every step
happens before the next one starts:

1. every argument and option text is validated (tier, origin, `--key`, `--commit`, `--source-url`,
   `--as`, `--note`, `--scope`); a bad one is exit 2 and nothing else happens. `--source-url` may
   not carry credentials, a query, a fragment or a scheme other than https, ssh or git, because the
   lock is meant to be committed; for the same reason a folder path, name, origin or address that
   looks like a secret is refused (after step 2, which reads the path);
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
   nothing. `allow` goes on. `--approve` on an `allow` is ignored: no terminal, no approve row;
6. an `ask` with `--approve` is put to the person. The screen shows the LIVE scan (tier, origin,
   key, risk class, recommendation, the reason of the ask, up to 5 findings as rule, severity and
   file:line, the file and URL counts, the first 12 hex of the hash) and `terminal_gate` reads ONE
   line and compares it with a per-call challenge. A refusal (no terminal, a wrong, empty, long or
   non-ASCII answer, the end of input) is exit 2 and NOTHING was written: the ledger was opened
   read-only, so no row, no store, no project folder, no lock byte and no event exist;
7. only now are the store opened for writing and the project folder `<cwd>/.yakiire` made (project
   scope), and `lock_txn.commit_change` writes the lock entry and the `install` row
   (`{"decision": "allow"}`, or `"ask"` for an approved ask) under the one flock, then the
   `approve` row of an approved ask (note, channel `tty_challenge`, ruleset version and report
   hash), then publishes `security.lock.changed` (action `add`) once both succeeded. An existing
   key is replaced. If the lock file cannot be written after the rows, the rows stay, a `fail` row
   follows and the approval stands (S12G-10, a known limit, stated in the help).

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
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final
from urllib.parse import unquote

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
from yakiire.supplychain.lock_write_cmd import (
    approval_detail,
    approval_subject,
    valid_key,
    valid_scope,
)
from yakiire.supplychain.render import (
    FindingRow,
    approval_screen,
    compact_json,
    plain_text,
    safe,
)

if TYPE_CHECKING:
    import typer

    from yakiire.security.models import Recommendation as ScanRecommendation
    from yakiire.security.models import ScanResult
    from yakiire.supplychain.baseline_event import LedgerHandle
    from yakiire.supplychain.gate import GateDecision
    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.lock_txn import LedgerStep
    from yakiire.supplychain.lockfile import LockEntry
    from yakiire.supplychain.lockfile import Recommendation as LockRecommendation
    from yakiire.supplychain.policy import Tier

__all__ = [
    "ACTION_ADD",
    "EVENT_INSTALL",
    "build_entry",
    "refuse_secret_shaped",
    "register",
    "run_add",
    "source_relative",
    "valid_commit",
]

ACTION_ADD: Final = "add"
EVENT_INSTALL: Final = "install"
EVENT_APPROVE: Final = "approve"
HASH_CHARS_SHOWN: Final = 12
_COMMIT: Final = re.compile(r"[0-9a-f]{40}", re.ASCII)
_ENTROPY_RULE: Final = "R8-entropy"
_LOOKS_SECRET: Final = (
    "looks like a secret (a token, key or password): the value is not shown and nothing was written"
)
_PLUGIN_PREFIX: Final = "plugin:"
_SEPARATOR: Final = "/"
_PATH_LABEL: Final = "PATH"
_URL_LABEL: Final = "--source-url"
_SCHEME_MARK: Final = "://"
# `name:secret@` with no slash or space between: the user info of an address
_NAME_AND_SECRET: Final = re.compile(r":[^/@\s]*@")
_URL_SCHEMES: Final = frozenset({"https", "ssh", "git"})
_NO_AT_SCHEMES: Final = frozenset({"https", "git"})
_URL_HAS_QUERY: Final = (
    "must not carry a query or a fragment: a token can hide there "
    "(skills.lock is meant to be committed)"
)
_URL_BAD_SCHEME: Final = "must start with https://, ssh:// or git://"
_URL_HAS_CREDENTIALS: Final = (
    "must not carry credentials in the address: a user name or password would be committed"
)


# --- the arguments ------------------------------------------------------------------------------


def valid_commit(value: str) -> str:
    """`value` when it is 40 lowercase hexadecimal characters, else `BadText` (exit 2)."""
    text = plain_text("--commit", value)
    if _COMMIT.fullmatch(text) is None:
        raise BadText("--commit", "must be 40 lowercase hexadecimal characters", offending=value)
    return text


def refuse_secret_shaped(label: str, value: str) -> None:
    """`BadUsage` naming `label`, never `value`, when a named rule of the redactor matches it.

    The named rules of the redactor decide. They read the folded copy the redactor reads.
    """
    from yakiire.core.redact import RULES, _shadow

    folded = _shadow(value).text
    for rule in RULES:
        if rule.name != _ENTROPY_RULE and any(end > start for start, end in rule.find(folded)):
            raise BadUsage(label, _LOOKS_SECRET)


def _percent_forms(text: str) -> Iterator[str]:
    """`text`, then what each round of percent decoding makes of it, until none changes it."""
    yield text
    while (decoded := unquote(text)) != text:
        text = decoded
        yield text


def _refuse_secrets(
    key_opt: str | None, name: str, origin: str, relative: str, source_url: str | None
) -> None:
    """Every text of the command that the lock entry would carry, checked before any write."""
    refuse_secret_shaped(_PATH_LABEL, relative)  # without `--key` the name is its last part
    if key_opt is not None:
        refuse_secret_shaped("--key", name)
    refuse_secret_shaped("--origin" if key_opt is None else "--key", origin)
    if source_url is not None:
        for spelled in _percent_forms(source_url):
            refuse_secret_shaped(_URL_LABEL, spelled)


def _unmarked_userinfo(text: str) -> bool:
    """User info in a text with no `://`: `name:secret@` anywhere (a mistyped scheme), or any
    `@` in the first part of an address that starts with a slash (`//token@host`)."""
    if _NAME_AND_SECRET.search(text):
        return True
    return text.startswith(_SEPARATOR) and "@" in text.lstrip(_SEPARATOR).partition(_SEPARATOR)[0]


def _checked_source_url(text: str) -> str:
    """`text` unchanged when it has no place for a secret, else `BadUsage` (exit 2).

    `skills.lock` is meant to be committed. In this order: no `?` and no `#`; a text with `://`
    starts with https, ssh or git; no credentials. For https and git any `@` after the scheme counts
    as credentials (so a password that holds a `/` is caught). For ssh, and for a text with no
    scheme, a `:` before the last `@` of the part up to the first `/` does; a text with no `://`
    is also refused for `name:secret@` anywhere or an `@` in the first part after a leading
    slash. The refusal never repeats the address.

    Known limits: a token used as the ssh user name cannot be told from `git`; an ssh or scheme-less
    password that holds a `/` is not seen; an https path that holds `@` is refused; http, file and
    every scheme with a plus (`git+https://`, `git+ssh://`) are refused; a `skills.lock` written
    before is not read or cleaned.
    """
    if "?" in text or "#" in text:
        raise BadUsage(_URL_LABEL, _URL_HAS_QUERY)
    head, mark, tail = text.partition(_SCHEME_MARK)
    scheme = head.lower() if mark else ""
    rest = tail if mark else text
    if mark and scheme not in _URL_SCHEMES:
        raise BadUsage(_URL_LABEL, _URL_BAD_SCHEME)
    if scheme in _NO_AT_SCHEMES:
        has_credentials = "@" in rest
    else:
        userinfo = rest.partition(_SEPARATOR)[0].rpartition("@")[0]
        has_credentials = ":" in userinfo
    if not mark and not has_credentials:
        has_credentials = _unmarked_userinfo(text)
    if has_credentials:
        raise BadUsage(_URL_LABEL, _URL_HAS_CREDENTIALS)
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


# --- the approval of an ask and the write -------------------------------------------------------


def _install_step(entry: "LockEntry", decision: str) -> "LedgerStep":
    """The `install` row: the decision the gate gave, `allow` or (an approved ask) `ask`."""
    from yakiire.supplychain.lock_txn import LedgerStep

    return LedgerStep(
        EVENT_INSTALL,
        entry.key,
        entry.folder_hash,
        entry.approved_at_tier,
        {"decision": decision},
    )


def _approve_step(entry: "LockEntry", note: str, channel: str) -> "LedgerStep":
    """The `approve` row of an approved ask, the same detail as `lock approve` records."""
    from yakiire.supplychain.lock_txn import LedgerStep

    return LedgerStep(
        EVENT_APPROVE,
        entry.key,
        entry.folder_hash,
        entry.approved_at_tier,
        approval_detail(entry, note, channel),
    )


def _finding_rows(scan: "ScanResult") -> tuple[FindingRow, ...]:
    """The findings that count (not suppressed), most severe first, as the screen shows them."""
    from yakiire.security.models import Severity

    rank = {severity: place for place, severity in enumerate(Severity)}
    live = sorted(
        (each for each in scan.findings if not each.suppressed),
        key=lambda each: (rank[each.severity], each.file, each.line, each.rule_id),
    )
    return tuple((each.rule_id, each.severity.value, each.file, each.line) for each in live)


def _ask_the_person(deps: "LockDeps", entry: "LockEntry", reason: str, scan: "ScanResult") -> str:
    """Show the live scan, read ONE answer, and return the channel; or raise (no write was made).

    The terminal rule is checked before anything is printed. The challenge is fresh at each call
    and starts with 8 hex of the hash that will be locked, so an answer cannot be replayed.
    """
    from yakiire.supplychain.terminal_gate import make_challenge, require_approval

    subject = replace(approval_subject(entry), ask_reason=reason, findings=_finding_rows(scan))
    challenge = make_challenge(entry.folder_hash)
    screen = approval_screen(subject, challenge)
    return require_approval(
        deps.terminal,
        screen_lines=screen[:-1],
        subject_hash=entry.folder_hash,
        nonce=challenge.rpartition("-")[2],
    )


def _write_change(
    deps: "LockDeps",
    home: Path,
    scope: str,
    entry: "LockEntry",
    steps: "tuple[LedgerStep, ...]",
    actor: str,
) -> None:
    """Write the entry and the rows of `steps` as one transaction, then publish the event."""
    from yakiire.supplychain.lock_context import ensure_project_folder, lock_path
    from yakiire.supplychain.lock_txn import Announcement, commit_change
    from yakiire.supplychain.lockfile import with_entry

    announce = Announcement(entry.key, ACTION_ADD, entry.folder_hash, entry.approved_at_tier)
    if scope == "project":
        ensure_project_folder(deps.cwd)
    handle = _writable_ledger(home, deps)
    try:
        commit_change(
            lock_path(scope, home, deps.cwd),
            lambda current: with_entry(current, entry.key, entry),
            steps,
            ledger=handle.ledger,
            actor=actor,
            sink=deps.sink,
            announce=announce,
        )
    finally:
        handle.close()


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
    from yakiire.supplychain.lock_context import load_effective_policy, resolve_home, write_home
    from yakiire.supplychain.lock_gate import decide, scan_candidate

    chosen_tier = valid_tier(tier)
    chosen_scope = valid_scope(scope)
    chosen_commit = None if commit is None else valid_commit(commit)
    chosen_url = (
        None if source_url is None else _checked_source_url(plain_text(_URL_LABEL, source_url))
    )
    actor = _actor(as_name, deps)
    chosen_note = "" if note is None else plain_text("--note", note)
    relative = source_relative(path, deps.cwd)
    chosen_key, name, chosen_origin = _key_and_names(key, origin, relative)
    _refuse_secrets(key, name, chosen_origin, relative, chosen_url)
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
    if decision.decision == "ask" and not approve:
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
    steps: tuple[LedgerStep, ...] = (_install_step(entry, decision.decision),)
    if decision.decision == "ask":
        channel = _ask_the_person(deps, entry, decision.reason, scan)
        steps = (*steps, _approve_step(entry, chosen_note, channel))
    _write_change(deps, home, chosen_scope, entry, steps, actor)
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
