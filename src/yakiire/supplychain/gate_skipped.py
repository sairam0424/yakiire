"""The ledger event of an install whose gate was skipped (`install --no-scan`, S12-gate-inputs).

An install that the owner forces past the scan leaves a trace: one `install` event whose detail
says `gate: skipped`. This module builds that event (`skipped_gate_event`) and writes it through a
ledger (`SkippedGateEvent.append_to`); the install command of a later wave is the caller that
appends it. Nothing here decides whether the gate may be skipped, and nothing here reads a store.

The event is exactly:

    event        install
    subject_key  `<kind>:<name>@<origin>`, name and origin passed through `events.clean_text`
    folder_hash  the tree hash of the candidate (64 lowercase hex) or None, in the ledger COLUMN
    tier         a tier of the policy or None, in the ledger COLUMN
    actor        who forced the install, passed through `events.clean_text`
    detail       exactly {"gate": "skipped", "via": "--no-scan"}

The folder hash and the tier travel in the columns because `Ledger.append` takes them as keywords
and the readers of the ledger (`approvals_for`, the index on `folder_hash`) look at the columns:
the detail never carries them. The old three-field `revocation.LedgerRequest` cannot carry them
and is not used. A text that looks like a path becomes `<path>`, secrets are redacted and the text
is cut to `events.MAX_VALUE_CHARS`, so a payload never names the user's folders.

`skipped_gate_event` refuses with `ValueError`: an empty name, origin or actor, a kind that is not
`[a-z][a-z-]{0,31}`, a folder hash that is not 64 lowercase hex and a tier outside `policy.TIERS`.
The refusal names the field and never echoes its value. The ledger is reached through a local
protocol, so this module imports no database library and neither `ledger` nor `revocation`.

Standard library plus `events.clean_text` and the tier tuple of `policy`.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Protocol

from yakiire.supplychain.events import clean_text
from yakiire.supplychain.policy import TIERS

__all__ = ["SkippedGateEvent", "skipped_gate_event"]

_EVENT: Final = "install"
_GATE_DETAIL: Final[Mapping[str, object]] = MappingProxyType(
    {"gate": "skipped", "via": "--no-scan"}
)
_KIND: Final = re.compile(r"[a-z][a-z-]{0,31}")
_FOLDER_HASH: Final = re.compile(r"[0-9a-f]{64}")


class _Appender[Result](Protocol):
    """What `append_to` needs of a ledger: `Ledger.append` fits."""

    def append(
        self,
        event: str,
        subject_key: str,
        *,
        folder_hash: str | None,
        tier: str | None,
        actor: str,
        detail: Mapping[str, object],
    ) -> Result: ...


@dataclass(frozen=True, slots=True)
class SkippedGateEvent:
    """One `install` event with `gate: skipped`, ready to append. Build it with
    `skipped_gate_event`, which checks and cleans every field."""

    event: str
    subject_key: str
    folder_hash: str | None
    tier: str | None
    actor: str
    detail: Mapping[str, object]

    def append_to[Result](self, ledger: _Appender[Result]) -> Result:
        """Append this event to `ledger` and return what the ledger answers. The errors of the
        ledger (`StoreError`, `LedgerTampered`) pass through."""
        return ledger.append(
            self.event,
            self.subject_key,
            folder_hash=self.folder_hash,
            tier=self.tier,
            actor=self.actor,
            detail=self.detail,
        )


def _clean_required(field: str, value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty text")
    return clean_text(value)


def _checked_kind(kind: str) -> str:
    if not isinstance(kind, str) or _KIND.fullmatch(kind) is None:
        raise ValueError("kind must be a lowercase word of at most 32 letters and hyphens")
    return kind


def _checked_folder_hash(folder_hash: str | None) -> str | None:
    if folder_hash is None:
        return None
    if not isinstance(folder_hash, str) or _FOLDER_HASH.fullmatch(folder_hash) is None:
        raise ValueError("folder_hash must be 64 lowercase hex characters or None")
    return folder_hash


def _checked_tier(tier: str | None) -> str | None:
    if tier is None:
        return None
    if tier not in TIERS:
        raise ValueError(f"tier must be one of {', '.join(TIERS)} or None")
    return tier


def skipped_gate_event(
    *,
    kind: str,
    name: str,
    origin: str,
    folder_hash: str | None,
    tier: str | None,
    actor: str,
) -> SkippedGateEvent:
    """The `install` event of `<kind>:<name>@<origin>` whose gate was skipped by `--no-scan`.

    Raises ValueError for a kind, name, origin, actor, folder hash or tier that the module text
    refuses."""
    checked_kind = _checked_kind(kind)
    clean_name = _clean_required("name", name)
    clean_origin = _clean_required("origin", origin)
    clean_actor = _clean_required("actor", actor)
    return SkippedGateEvent(
        event=_EVENT,
        subject_key=f"{checked_kind}:{clean_name}@{clean_origin}",
        folder_hash=_checked_folder_hash(folder_hash),
        tier=_checked_tier(tier),
        actor=clean_actor,
        detail=_GATE_DETAIL,
    )
