"""The scan extension that the root command loads, part 1: `prepare` (S12-B, G, D-7).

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

Step 4 (the outside scanner, `--skillspector`) is added by the next unit; until then `external`
stays None. `finish` is a pass-through that returns the exit code it was given; the next unit
replaces it with the real report writer and recorder.

Heavy modules (the store, the ledger reader, the baseline parser) are imported inside the methods
that use them, so loading this module costs the standard library and a few small core modules.
The extension keeps no state of its own: `environ`, `clock`, `ids` and `euid` only make it testable.
"""

import hashlib
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Final

from yakiire.core.clock import Clock, SystemClock
from yakiire.core.config import home_dir
from yakiire.core.ids import UlidGenerator
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.security.extension import Finished, Prepared
from yakiire.supplychain.errors import LedgerTampered, SupplychainError
from yakiire.supplychain.homecheck import HomeUnsafe, home_problem, require_safe_home
from yakiire.supplychain.output import check_output_destination

if TYPE_CHECKING:
    from yakiire.security.baseline import Baseline, Tier
    from yakiire.security.extension import Kind, ScanExtension, ScanExtras
    from yakiire.security.models import ScanResult
    from yakiire.supplychain.dbguard import IdSource

__all__ = [
    "BASELINE_REASONS",
    "MAX_BASELINE_BYTES",
    "BaselineRefused",
    "SupplychainScanExtension",
    "make_extension",
]

MAX_BASELINE_BYTES: Final = 1 << 20  # 1 MiB, the cap of every baseline read (OD-W2-19)
UNAPPROVED_FLOOR: Final = 3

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
        """Steps 1 to 3 of the module text; every refusal is a typed exit-2 error."""
        if extras.output is not None:
            check_output_destination(extras.output)
        tier = _checked_tier(extras.tier)
        if extras.baseline is None:
            return Prepared(tier, None, None, None, (), 0, self._home_for(extras))
        home = self._safe_home(extras)
        if tier is None:
            raise BaselineRefused(_NEEDS_TIER)
        return self._prepare_baseline(extras.baseline, tier, ruleset_version, home)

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
        """A pass-through until the next unit writes the report and records the run."""
        return Finished((), exit_code)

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
