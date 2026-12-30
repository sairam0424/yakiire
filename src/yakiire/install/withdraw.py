"""The writer side of D-7a: a removal withdraws the approval that let the item in.

An approval is the ledger event `approve` of a subject (`<kind>:<name>@<origin>`) at a folder hash.
`lock add` files one under the origin it is given (`local` when it is given none), while removing an
installed item writes the marketplace name as the origin. A `remove` event says that the approvals
of that name at that hash no longer stand, so the next install of the item must ask again instead
of riding on an old answer.

THE READER is `supplychain.ledger.Ledger.approvals_for`: it leaves out an approval that a later
`remove` event of the same name and folder hash follows, whatever kind, origin or tier the removal
names, so an install or a `lock check` that needs an approval asks for it again. `lock remove`
writes the same event. The reader does not compare agents: removing an item from one agent
withdraws its approvals for all of them. Approvals are keyed by hash and tier, so another name
approved with an identical tree still passes that hash.

`install` does not import `supplychain`: `LedgerAppender` is the one method of
`supplychain.ledger.Ledger` that is used, and the real ledger satisfies it structurally (a mypy
check in the tests). `Ledger.append` raises `StoreError` while the connection has a transaction
open, so a withdraw must run outside any open transaction; `apply_plan` calls its `before_remove`
hook before the adapter and outside every recorder transaction.
"""

from collections.abc import Mapping
from typing import Final, Protocol

from yakiire.install.gate_plan import key_of
from yakiire.install.seam import PlannedOp

EVENT_REMOVE: Final = "remove"
REASON_WITHDRAWN: Final = "withdrawn_on_remove"


class LedgerAppender(Protocol):
    """The one method of the supply-chain ledger that the withdraw writer needs."""

    def append(
        self,
        event: str,
        subject_key: str,
        *,
        folder_hash: str | None,
        tier: str | None,
        actor: str,
        detail: Mapping[str, object],
    ) -> object: ...


class WithdrawSink(Protocol):
    """Withdraws the approval of one removed item; it raises when it cannot (fail closed)."""

    def withdraw(
        self,
        subject_key: str,
        source_sha256: str,
        tier: str | None,
        actor: str,
        *,
        agent: str | None = None,
    ) -> None: ...


class LedgerWithdrawSink:
    """A `WithdrawSink` that appends a `remove` event to a ledger."""

    def __init__(self, ledger: LedgerAppender) -> None:
        self._ledger = ledger

    def withdraw(
        self,
        subject_key: str,
        source_sha256: str,
        tier: str | None,
        actor: str,
        *,
        agent: str | None = None,
    ) -> None:
        """Append `remove` for `subject_key` at `source_sha256`; the ledger's errors propagate."""
        detail: dict[str, object] = {"reason": REASON_WITHDRAWN}
        if agent is not None:
            detail["agent"] = agent
        self._ledger.append(
            EVENT_REMOVE,
            subject_key,
            folder_hash=source_sha256,
            tier=tier,
            actor=actor,
            detail=detail,
        )


def subject_key_of(op: PlannedOp) -> str:
    """`<kind>:<name>@<marketplace>` of the item the op's gate key names (the install gate's key).

    A native op names its plugin; every other op names its skill, so the subject is the one the
    install gate approved and the skipped-gate event used.
    """
    key = key_of(op)
    return f"{key.kind}:{key.name}@{key.marketplace}"
