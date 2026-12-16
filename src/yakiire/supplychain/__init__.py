"""The supply-chain engine (S12 part 2): policy, install gate, ledger, lock file, store, revocation.

A sibling of `yakiire.security`, which stays the pure scanner. This file imports nothing of the
package and does no work at import (D-S12-3): importing `yakiire.supplychain` loads no module below
it and no database library. The public names are exported lazily (PEP 562): reading one imports
only the module that holds it, and the modules of this package that module imports, and keeps the
object in this namespace. Standard library only.
"""

from importlib import import_module
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:  # the names the lazy lookup below gives, for the type checker
    from yakiire.supplychain.errors import (
        ApprovalRequiresTerminal,
        LedgerTampered,
        LockCorrupt,
        LockVersionUnsupported,
        PolicyError,
        StoreError,
        SupplychainError,
    )
    from yakiire.supplychain.gate import GateDecision, InstallCandidate, evaluate_install
    from yakiire.supplychain.provenance import ProvenanceResult, provenance_level
    from yakiire.supplychain.views import (
        REVOCATION_KINDS,
        ApprovalSource,
        LedgerEventView,
        RevocationHit,
        RevocationView,
    )

__all__ = [
    "REVOCATION_KINDS",
    "ApprovalRequiresTerminal",
    "ApprovalSource",
    "GateDecision",
    "InstallCandidate",
    "LedgerEventView",
    "LedgerTampered",
    "LockCorrupt",
    "LockVersionUnsupported",
    "PolicyError",
    "ProvenanceResult",
    "RevocationHit",
    "RevocationView",
    "StoreError",
    "SupplychainError",
    "evaluate_install",
    "provenance_level",
]

# public name -> the one module of this package that holds it
_EXPORTS: Final = {
    "ApprovalRequiresTerminal": "errors",
    "ApprovalSource": "views",
    "GateDecision": "gate",
    "InstallCandidate": "gate",
    "LedgerEventView": "views",
    "LedgerTampered": "errors",
    "LockCorrupt": "errors",
    "LockVersionUnsupported": "errors",
    "PolicyError": "errors",
    "ProvenanceResult": "provenance",
    "REVOCATION_KINDS": "views",
    "RevocationHit": "views",
    "RevocationView": "views",
    "StoreError": "errors",
    "SupplychainError": "errors",
    "evaluate_install": "gate",
    "provenance_level": "provenance",
}


def __getattr__(name: str) -> object:
    """A public name, imported from its module when first asked for (PEP 562)."""
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value: object = getattr(import_module(f"{__name__}.{module}"), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})
