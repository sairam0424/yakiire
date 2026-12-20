"""The scan extension that the root command loads: `prepare` and `finish` (S12-B, G, D-7).

`scan skill` and `scan plugin` hand every option that only the extension understands to
`prepare` before any path is scanned, and `prepare` answers with the values the scan needs: the
tier, the baseline that may suppress findings, the exit floor and the notes for standard error.
It is the only code that reads the yakiire home on behalf of a scan, and it creates nothing there.
It runs these steps, in this order, and every refusal is a typed exit-2 error with a fixed reason:

1. `--output`: the two refusals of `output.check_output_destination` (a link, a non-regular file),
   so a bad destination fails before the scan has run.
2. The home folder, only when `--record`, `--baseline` or `--skillspector` is set. It is `--home`,
   else `$YAKIIRE_HOME`, else `~/.yakiire`. A baseline or the outside scanner needs a home that
   passes `homecheck.require_safe_home`. A recorded run also accepts a home that does not exist
   yet (`finish` creates it); any other problem of the home is `HomeUnsafe`. This check comes
   before everything that depends on the tier: even a baseline that the tier then ignores needs a
   safe home. A read never creates the home, the database, the folder `security` or the mirror.
3. The baseline, only with `--baseline` (a tier is needed, else `baseline_needs_tier`).
   - A tier in `BASELINE_IGNORED_TIERS` (always-on, core) ignores the baseline: the file is not
     read, the note is `reason: baseline_ignored_for_tier` and the exit floor stays 0.
   - Otherwise the file is read once, through the safe reader and capped at 1 MiB (`baseline_
     unreadable`), parsed (`baseline_invalid`; the text is never echoed) and hashed.
   - A baseline written for another ruleset is stale: it suppresses nothing, the note is `reason:
     baseline_stale` and the exit floor is 3. The ledger is not read.
   - Otherwise the file counts only if a chain-verified `baseline` event of the HOME ledger
     approves exactly this hash, tier and ruleset (D-7 option 2). Approved: `Prepared.baseline`
     and `baseline_sha256` are set. Not approved, or the ledger does not verify: nothing is
     suppressed, the exit floor is 3 and the notes are `reason: baseline_unapproved` and `note:
     baseline <12 hex> has no verified approval for tier <tier>`, with `reason: ledger_tampered`
     added for a ledger that does not verify. A store that cannot be read is NOT "unapproved": it
     is a `StoreError` (exit 2).

4. The outside scanner, only with `--skillspector`: the settings are read from the HOME only
   (`<home>/config.yaml`, never a file of the project or of the scanned folder), and the scanner
   runs only when `scanner.skillspector.enabled` and `scanner.skillspector.osv_ack` are both true.
   Otherwise the call is `SkillSpectorDisabled` (exit 2) and nothing is started. Without the flag
   the scanner never runs, whatever the config says.

`finish` runs after the scan, in this order, and never prints (the notes it returns are for the
command line). (1) The exit code: the code the scan ended with, lifted to 3 by the floor of
`prepare` or by a SkillSpector run that failed, and only a 0 is lifted (a 1 and a 2 stay). (2) The
notes for every outside verdict: `reason: <token>` for each failed one (once per token) and `note:
skillspector <RECOMMENDATION>, <n> issue(s); --json shows them` for a given one. (3) `--output`,
FIRST of the writes: the report text, exactly as it was rendered, mode 0600. (4) `--record`, when
results exist: the home is created if it is missing (mode 0700), one run with its results and the
artifact rows of the scanned folders is stored with the FINAL exit code, and, only when a tier is
in play, ONE ledger event `scan` (subject `scan:<run id>`, folder hash and tier column empty;
`run_id`, `tier`, `baseline_sha256` and `ruleset_version` in the detail). `--tier` or `--baseline`
without `--record` never opens the store for writing. A refused or failed step raises and the
command line makes it exit 2; what an earlier step already wrote (the output file) stays.

Heavy modules (the store, the ledger reader, the baseline parser) are imported inside the methods
that use them, so loading this module costs the standard library and a few small core modules.
The extension keeps no state of its own: `environ`, `clock`, `ids` and `euid` only make it testable.
"""

import hashlib
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Final

from yakiire.core.clock import Clock, SystemClock
from yakiire.core.config import home_dir
from yakiire.core.ids import UlidGenerator
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.core.terminal import printable
from yakiire.security.extension import Finished, Prepared
from yakiire.supplychain.errors import LedgerTampered, StoreError, SupplychainError
from yakiire.supplychain.homecheck import (
    HomeUnsafe,
    ensure_safe_home,
    home_problem,
    require_safe_home,
)
from yakiire.supplychain.output import check_output_destination, write_output

if TYPE_CHECKING:
    from yakiire.core.folderhash import TreeManifest
    from yakiire.security.baseline import Baseline, Tier
    from yakiire.security.extension import ExternalVerdict, Kind, ScanExtension, ScanExtras
    from yakiire.security.models import ScanResult
    from yakiire.supplychain.dbguard import IdSource

__all__ = [
    "BASELINE_REASONS",
    "MAX_BASELINE_BYTES",
    "BaselineRefused",
    "SkillSpectorDisabled",
    "SupplychainScanExtension",
    "make_extension",
]

MAX_BASELINE_BYTES: Final = 1 << 20  # 1 MiB, the cap of every baseline read (OD-W2-19)
UNAPPROVED_FLOOR: Final = 3
FAILED_SCANNER_FLOOR: Final = 3

_NEEDS_TIER: Final = "baseline_needs_tier"
_INVALID: Final = "baseline_invalid"
_UNREADABLE: Final = "baseline_unreadable"
BASELINE_REASONS: Final = (_NEEDS_TIER, _INVALID, _UNREADABLE)
_PHRASES: Final = {
    _NEEDS_TIER: "--baseline needs --tier",
    _INVALID: "the baseline file is not a valid baseline",
    _UNREADABLE: "the baseline file cannot be read",
}

_HOME_MISSING: Final = "home_missing"
_SHORT_HASH_CHARS: Final = 12
_NOTE_IGNORED: Final = "reason: baseline_ignored_for_tier"
_NOTE_STALE: Final = "reason: baseline_stale"
_NOTE_UNAPPROVED: Final = "reason: baseline_unapproved"
_NOTE_TAMPERED: Final = "reason: ledger_tampered"
_NOTE_WRITTEN: Final = "note: report written to "
_NOTE_RECORDED: Final = "note: recorded run "
_SCAN_EVENT: Final = "scan"
_WHERE_STORE: Final = "security store"


class BaselineRefused(SupplychainError):
    """The scan baseline cannot be used: `reason` is one of `BASELINE_REASONS`. Exit code 2.

    The reason differs from one instance to the next, so it is kept in the instance. The message is
    the reason, a fixed phrase and the path; the text of the file is never in it.
    """

    summary: ClassVar[str] = "the scan baseline cannot be used"

    def __init__(self, reason: str, path: Path | str | None = None) -> None:
        if reason not in BASELINE_REASONS:
            raise ValueError(f"unknown baseline reason: {reason!r}")
        phrase = _PHRASES[reason]
        super().__init__(reason, phrase if path is None else f"{phrase} ({os.fspath(path)})")
        vars(self)["reason"] = reason


class SkillSpectorDisabled(SupplychainError):
    """`--skillspector` was given and the HOME config does not enable the scanner. Exit code 2.

    The scanner may send the names of the dependencies to api.osv.dev, so both
    `scanner.skillspector.enabled` and `scanner.skillspector.osv_ack` must be true in the
    `config.yaml` of the yakiire home. A file of the project or of the scanned folder never counts.
    """

    reason: ClassVar[str] = "skillspector_disabled"
    summary: ClassVar[str] = (
        "--skillspector needs scanner.skillspector.enabled and scanner.skillspector.osv_ack "
        "to be true in the config.yaml of the yakiire home"
    )

    def __init__(self) -> None:
        super().__init__(self.reason)


class SupplychainScanExtension:
    """The `ScanExtension` that the root command loads (see the module text)."""

    def __init__(
        self,
        environ: Mapping[str, str] | None = None,
        clock: Clock | None = None,
        ids: "IdSource | None" = None,
        *,
        euid: int | None = None,
    ) -> None:
        self._environ = environ
        self._clock = clock
        self._ids = ids
        self._euid = euid

    def prepare(self, extras: "ScanExtras", *, ruleset_version: str) -> Prepared:
        """Steps 1 to 4 of the module text; every refusal is a typed exit-2 error."""
        if extras.output is not None:
            check_output_destination(extras.output)
        tier = _checked_tier(extras.tier)
        if extras.baseline is None:
            prepared = Prepared(tier, None, None, None, (), 0, self._home_for(extras))
        else:
            home = self._safe_home(extras)
            if tier is None:
                raise BaselineRefused(_NEEDS_TIER)
            prepared = self._prepare_baseline(extras.baseline, tier, ruleset_version, home)
        if not extras.skillspector:
            return prepared
        return replace(prepared, external=self._outside_scanner(prepared, extras))

    def finish(
        self,
        extras: "ScanExtras",
        prepared: Prepared,
        results: "Sequence[ScanResult]",
        *,
        folders: Sequence[Path],
        rendered: str,
        exit_code: int,
        target_kind: "Kind",
    ) -> Finished:
        """Lift the exit code, write the report and record the run; return the notes, print none.

        The order is the one of the module text: the notes of the outside verdicts, `--output`,
        then `--record`. Any refusal raises, and the report file an earlier step wrote stays.
        """
        from yakiire.security.external import lift_exit

        notes = _verdict_notes(results)
        final = lift_exit(exit_code, _floor_of(prepared, results))
        if extras.output is not None:
            written = write_output(extras.output, rendered)
            notes.append(_NOTE_WRITTEN + printable(os.fspath(written)))
        if extras.record and results:
            run_id = self._record(extras, prepared, results, folders, final, target_kind)
            notes.append(_NOTE_RECORDED + run_id)
        return Finished(tuple(notes), final)

    def _outside_scanner(
        self, prepared: Prepared, extras: "ScanExtras"
    ) -> "Callable[[Path], ExternalVerdict]":
        """Step 4: the runner of SkillSpector, only if the HOME config enables it (enabled AND
        osv_ack). The settings come from `<home>/config.yaml` and from nowhere else."""
        from yakiire.core.settings_file import load_settings
        from yakiire.supplychain.skillspector import is_enabled, run_skillspector

        home = prepared.home if prepared.home is not None else self._safe_home(extras)
        if not is_enabled(load_settings(home)):
            raise SkillSpectorDisabled
        return partial(run_skillspector, environ=self._environ)

    def _record(
        self,
        extras: "ScanExtras",
        prepared: Prepared,
        results: "Sequence[ScanResult]",
        folders: Sequence[Path],
        exit_code: int,
        target_kind: "Kind",
    ) -> str:
        """Store one run with its artifacts, and the ledger event when a tier is in play."""
        from yakiire.security.models import RULESET_VERSION
        from yakiire.supplychain.baseline_event import ledger_for
        from yakiire.supplychain.ledger import resolve_actor
        from yakiire.supplychain.store import record_scan

        chosen = prepared.home if prepared.home is not None else self._chosen_home(extras)
        home = ensure_safe_home(chosen, euid=self._euid)
        clock = self._clock if self._clock is not None else SystemClock()
        ids = self._ids if self._ids is not None else UlidGenerator(clock)
        handle = ledger_for(home, clock, ids, write=True)
        if handle is None:
            raise StoreError(_WHERE_STORE, "the store cannot be opened")
        try:
            run_id = record_scan(
                handle.conn,
                results,
                clock=clock,
                ids=ids,
                exit_code=exit_code,
                target_kind=target_kind,
                manifests=_manifests(folders),
            )
            if prepared.tier is not None:
                actor = resolve_actor(None, os.environ if self._environ is None else self._environ)
                handle.ledger.append(
                    _SCAN_EVENT,
                    f"scan:{run_id}",
                    folder_hash=None,
                    tier=None,
                    actor=actor,
                    detail={
                        "run_id": run_id,
                        "tier": prepared.tier,
                        "baseline_sha256": prepared.baseline_sha256,
                        "ruleset_version": RULESET_VERSION,
                    },
                )
        finally:
            handle.close()
        return run_id

    def _home_for(self, extras: "ScanExtras") -> Path | None:
        """The home that step 2 checked when no baseline is read, or None when nothing asks."""
        if extras.skillspector:
            return self._safe_home(extras)
        if not extras.record:
            return None
        home = self._chosen_home(extras)
        problem = home_problem(home, euid=self._euid)
        if problem is not None and problem.reason != _HOME_MISSING:
            raise HomeUnsafe(problem.reason, home)
        return home

    def _safe_home(self, extras: "ScanExtras") -> Path:
        """The home of a read (a baseline, the outside scanner): it must pass the home check."""
        return require_safe_home(self._chosen_home(extras), euid=self._euid)

    def _chosen_home(self, extras: "ScanExtras") -> Path:
        """`--home`, else `$YAKIIRE_HOME`, else `~/.yakiire`; a relative `$YAKIIRE_HOME` fails."""
        return extras.home if extras.home is not None else home_dir(self._environ)

    def _prepare_baseline(
        self, path: Path, tier: "Tier", ruleset_version: str, home: Path
    ) -> Prepared:
        from yakiire.security.baseline import BASELINE_IGNORED_TIERS, stale

        if tier in BASELINE_IGNORED_TIERS:
            return Prepared(tier, None, None, None, (_NOTE_IGNORED,), 0, home)
        data = _read_baseline_bytes(path)
        baseline = _parse(data, path)
        if stale(baseline, ruleset_version):
            return Prepared(tier, None, None, None, (_NOTE_STALE,), UNAPPROVED_FLOOR, home)
        sha256 = hashlib.sha256(data).hexdigest()
        approved, tampered = self._is_approved(home, sha256, tier, ruleset_version)
        if approved:
            return Prepared(tier, baseline, sha256, None, (), 0, home)
        notes = [
            _NOTE_UNAPPROVED,
            f"note: baseline {sha256[:_SHORT_HASH_CHARS]} has no verified approval for tier {tier}",
        ]
        if tampered:
            notes.append(_NOTE_TAMPERED)
        return Prepared(tier, None, None, None, tuple(notes), UNAPPROVED_FLOOR, home)

    def _is_approved(
        self, home: Path, sha256: str, tier: str, ruleset_version: str
    ) -> tuple[bool, bool]:
        """(approved, ledger_tampered). A store that cannot be read raises `StoreError`."""
        from yakiire.supplychain.baseline_event import is_baseline_approved, ledger_for

        clock = self._clock if self._clock is not None else SystemClock()
        ids = self._ids if self._ids is not None else UlidGenerator(clock)
        handle = ledger_for(home, clock, ids, write=False)
        if handle is None:
            return False, False
        try:
            found = is_baseline_approved(
                handle, baseline_sha256=sha256, tier=tier, ruleset_version=ruleset_version
            )
        except LedgerTampered:
            return False, True
        finally:
            handle.close()
        return found, False


def _floor_of(prepared: Prepared, results: "Sequence[ScanResult]") -> int:
    """The exit floor: that of `prepare`, or 3 when a requested SkillSpector run failed."""
    from yakiire.security.external import external_error_token

    failed = any(external_error_token(each) is not None for each in results)
    return max(prepared.exit_floor, FAILED_SCANNER_FLOOR if failed else 0)


def _verdict_notes(results: "Sequence[ScanResult]") -> list[str]:
    """One `reason: <token>` per failed token and one `note:` per given verdict, in result order."""
    from yakiire.security.external import external_error_token

    notes: list[str] = []
    for each in results:
        if each.external is None:
            continue
        token = external_error_token(each)
        if token is None:
            given = _given_note(each.external)
            if given is not None:
                notes.append(given)
            continue
        note = f"reason: {printable(token)}"
        if note not in notes:
            notes.append(note)
    return notes


def _given_note(external: Mapping[str, object]) -> str | None:
    recommendation = external.get("recommendation")
    if not isinstance(recommendation, str):
        return None
    issues = external.get("issues")
    count = len(issues) if isinstance(issues, (list, tuple)) else 0
    return f"note: skillspector {printable(recommendation)}, {count} issue(s); --json shows them"


def _manifests(folders: Sequence[Path]) -> "dict[str, TreeManifest]":
    """The tree manifest of each scanned folder by its hash; one that cannot be hashed again (it
    changed or went away since the scan) is left out and so gets no artifact rows."""
    from yakiire.core.folderhash import HashRefused, tree_manifest

    found: dict[str, TreeManifest] = {}
    for folder in folders:
        try:
            manifest = tree_manifest(folder)
        except (HashRefused, OSError):
            continue
        found[manifest.folder_hash] = manifest
    return found


def _checked_tier(tier: "Tier | None") -> "Tier | None":
    """`tier` when it is one of the four tiers (or None): a value of another kind never reaches a
    note or the ledger."""
    if tier is None:
        return None
    from yakiire.security.baseline import TIERS

    if tier not in TIERS:
        raise ValueError(f"tier must be one of {', '.join(TIERS)}")
    return tier


def _read_baseline_bytes(path: Path) -> bytes:
    try:
        return read_untrusted_bytes(path, max_bytes=MAX_BASELINE_BYTES)
    except (UnsafeFile, OSError) as error:
        raise BaselineRefused(_UNREADABLE, path) from error


def _parse(data: bytes, path: Path) -> "Baseline":
    from yakiire.security.baseline import BaselineError, parse_baseline

    try:
        return parse_baseline(data.decode("utf-8"))
    except (UnicodeDecodeError, BaselineError) as error:
        raise BaselineRefused(_INVALID, path) from error


def make_extension(
    environ: Mapping[str, str] | None = None,
    clock: Clock | None = None,
    ids: "IdSource | None" = None,
) -> "ScanExtension":
    """The extension for the root command; the arguments only make it testable."""
    return SupplychainScanExtension(environ, clock, ids)
