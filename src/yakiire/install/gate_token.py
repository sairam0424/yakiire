"""The token that proves an item went through the security gate (S03 D-1 option 2).

`GateToken` wraps one `gate.GatedItem`, the answer of `gate.gate_all` for one candidate: its hash
is the one the gate scanned (or, for an override-only `--no-scan` ask, the installer hash), and
its `asked` flag says a human answered a question. The only way to get a token is
`gate_to_tokens`, which runs `gate_all` over the whole plan first: every deny raises
E_SECURITY_GATE (exit 3) before a single token exists, no question is put once any item is
denied, and a `--no-scan` ask is answered only by `override` (never by `asker`, so `--yes` cannot
approve it). The gate is therefore never skipped on the way to a token (R-6).

A token cannot be built by hand: `__post_init__` refuses (TypeError) every issuer but the
module-private sentinel below, and the static test `test_gated_entry_static.py` shows that no
other src module names the sentinel or calls `GateToken(...)`. That is convention strength, not
a security boundary inside one process: Python cannot hide a module global. (`dataclasses.replace`
carries the issuer of an existing token over, so `gated_stage.install_gated` re-checks the
decision and the kind of the item it is handed instead of trusting the token alone.)

Pure: no I/O and no state; the gate it is given does the scanning.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Final

from yakiire.install.gate import Asker, CandidateLike, GatedItem, InstallGate, gate_all

GATE_SKIPPED: Final = "skipped"


class _Issuer:
    """The type of the one sentinel only `gate_to_tokens` hands to a `GateToken`."""

    __slots__ = ()


_ISSUER: Final = _Issuer()


@dataclass(frozen=True, slots=True)
class GateToken:
    """One gated item: proof that the gate allowed it (or a human approved it) at `source_sha256`.

    Build it with `gate_to_tokens` only; any other construction raises TypeError.
    """

    item: GatedItem
    _issuer: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._issuer is not _ISSUER:
            raise TypeError("a GateToken is issued by gate_to_tokens only")

    @property
    def source_sha256(self) -> str:
        """The hash the gate scanned; the stage must copy to exactly this hash."""
        return self.item.source_sha256

    @property
    def candidate(self) -> CandidateLike:
        return self.item.candidate

    @property
    def asked(self) -> bool:
        """True when the item was an `ask` that a human answered yes."""
        return self.item.asked

    @property
    def skipped_gate(self) -> bool:
        """True when the scan was skipped (an approved `--no-scan`); the caller logs that."""
        return self.item.outcome.observed.get("gate") == GATE_SKIPPED


def gate_to_tokens(
    gate: InstallGate,
    candidates: Iterable[CandidateLike],
    asker: Asker | None = None,
    *,
    override: Asker | None = None,
) -> tuple[GateToken, ...]:
    """Gate every candidate, then wrap each answer in a token, in the order given.

    `gate.gate_all` decides the whole plan before it asks anything and raises E_SECURITY_GATE
    (exit 3) for a deny, for an ask with nobody to answer it and for an answer of no; so the
    tuple returned here is the proof that every item passed. An empty plan is an empty tuple.
    """
    gated = gate_all(gate, candidates, asker, override=override)
    return tuple(GateToken(item, _ISSUER) for item in gated)
