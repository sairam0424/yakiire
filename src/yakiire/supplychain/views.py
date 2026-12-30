"""The two read-only views the install gate depends on, and the record a revocation match gives.

The gate (`yakiire.supplychain.gate`) asks these Protocols and never the engines behind them, so the
gate, the ledger and the revocation store each depend on this module only. Standard library only.

Both views can fail, and a failure is never an answer: an implementation that cannot read its store
raises (`StoreError`, `LedgerTampered`), it does not return "none revoked" or "no approvals".
"""

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Final, Literal, Protocol

__all__ = [
    "REVOCATION_KINDS",
    "ApprovalSource",
    "LedgerEventView",
    "RevocationHit",
    "RevocationKind",
    "RevocationSource",
    "RevocationView",
]

RevocationKind = Literal["skill_sha256", "file_sha256", "name", "publisher", "signer"]
RevocationSource = Literal["marketplace", "local", "import"]

# The kinds of the `sec_revocation` table (S12 4.3), in the order the gate checks them.
REVOCATION_KINDS: Final[tuple[RevocationKind, ...]] = (
    "skill_sha256",
    "file_sha256",
    "name",
    "publisher",
    "signer",
)


@dataclass(frozen=True, slots=True)
class RevocationHit:
    """One active revocation that matched. `value` and `reason` come from a feed or an operator:
    they are untrusted text, to be passed through `core.terminal.printable` before display."""

    kind: RevocationKind
    value: str
    asset_kind: str | None
    source: RevocationSource
    reason: str | None
    reference: str | None


class RevocationView(Protocol):
    """What the gate may ask of the revocation store (S12 5.10)."""

    @property
    def feed_age_hours(self) -> float | None:
        """Hours since the signed `generated_at` of the oldest configured feed (S12G-5, D-6), or
        None when no feed was ever seen. A fresh feed never hides a stale one. None is not "fresh":
        a caller that has a feed configured treats it as stale."""
        ...

    def is_revoked(
        self,
        *,
        skill_sha256: str | None,
        file_sha256s: Collection[str],
        name: str | None,
        asset_kind: str | None,
        origin: str | None,
        identity: str | None,
    ) -> RevocationHit | None:
        """The first active revocation that matches, in the order of `REVOCATION_KINDS`, or None.

        Every argument is required, so that leaving one out is a type error and not a silent skip
        (S12G-6): pass None, or an empty collection, for what the caller does not have.
        `file_sha256s` are the sha256 of the files of the tree. Raises `StoreError` when the store
        cannot be read.
        """
        ...


class LedgerEventView(Protocol):
    """One ledger line as the gate reads it (S12 4.2): read-only fields."""

    @property
    def id(self) -> str: ...

    @property
    def ts(self) -> str: ...

    @property
    def event(self) -> str: ...

    @property
    def subject_key(self) -> str: ...

    @property
    def folder_hash(self) -> str | None: ...

    @property
    def tier(self) -> str | None: ...

    @property
    def actor(self) -> str: ...

    @property
    def detail(self) -> Mapping[str, object]: ...

    @property
    def prev_hash(self) -> str: ...

    @property
    def hash(self) -> str: ...


class ApprovalSource(Protocol):
    """What the gate may ask of the ledger (S12 5.8)."""

    def approvals_for(self, folder_hash: str, tier_class: str) -> tuple[LedgerEventView, ...]:
        """The `approve` events for exactly this tree hash and exactly this tier that no later
        `remove` withdrew, oldest first.

        An event is returned only if the chain verifies up to and including it, and up to every
        removal of the hash (S12G-4): when it does not, this raises `LedgerTampered`, and a gate
        treats that as a denial, never as "no approval needed".
        """
        ...
