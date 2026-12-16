"""The typed errors of the supply-chain engine (S12 4.4, D-S12-28).

Every error derives from `SecurityError` (so from `YakiireError`): the command line turns it into
`error: ...` on stderr and the exit code of its class. Each carries a stable `reason` string that a
gate decision, a ledger event or a `--json` report can name. None is swallowed.

An error says WHERE (a field path such as `policy forbidden_indicators[1]`, a file and a line
number) and WHAT KIND of problem, never the content that caused it: the text of a policy field or
of a lock-file line is untrusted and can hold a secret or terminal escape sequences. A caller that
wants to say that a value existed hands it over as `offending`: only its length is kept (in the
message), the value itself is not stored anywhere on the error. The place is made printable once,
in `SecurityError`, where the message is built.

`VerifierUnavailable` belongs to wave 3 and is not defined here.
"""

from typing import ClassVar

from yakiire.security.errors import SecurityError

__all__ = [
    "ApprovalRequiresTerminal",
    "LedgerTampered",
    "LockCorrupt",
    "LockVersionUnsupported",
    "PolicyError",
    "StoreError",
    "SupplychainError",
]


class SupplychainError(SecurityError):
    """Base class of the engine's errors: a place, a problem and the `reason` of the class."""

    reason: ClassVar[str]
    summary: ClassVar[str]

    def __init__(self, where: str = "", problem: str = "", *, offending: str | None = None) -> None:
        text = problem or self.summary
        message = f"{where}: {text}" if where else text
        if offending is not None:
            message += f" (value withheld, {len(offending)} characters)"
        super().__init__(message)


class PolicyError(SupplychainError):
    """The policy file is not valid: an unknown key, an unknown indicator kind, an extra field, a
    bad hash, or a project policy that loosens the user policy (S12 4.2, D-S12-25)."""

    reason: ClassVar[str] = "policy_invalid"
    summary: ClassVar[str] = "the policy is not valid"


class LockCorrupt(SupplychainError):
    """`skills.lock` cannot be read as a lock file (S12 4.2, 5.7)."""

    reason: ClassVar[str] = "lock_corrupt"
    summary: ClassVar[str] = "skills.lock cannot be read as a lock file"


class LockVersionUnsupported(SupplychainError):
    """`skills.lock` has a `lock_version` this yakiire does not read."""

    reason: ClassVar[str] = "lock_version_unsupported"
    summary: ClassVar[str] = "skills.lock has a version this yakiire does not read"


class LedgerTampered(SupplychainError):
    """The ledger does not verify: a hash that does not recompute, a broken link, a row the JSONL
    mirror does not equal. An approval that rests on such a row is not an approval (S12G-4)."""

    reason: ClassVar[str] = "ledger_tampered"
    summary: ClassVar[str] = "the ledger does not verify"


class ApprovalRequiresTerminal(SupplychainError):
    """An approval was asked for outside an interactive terminal (S12 5.8).

    Exit code 2, inherited from `SecurityError`: `lock add --approve`, `lock approve` and `scan
    baseline add` exit 2 with this reason (S12 5.8). The exit 3 `security_refusal` of the `lock`
    group is the unanswered `ask` of the gate, which is not an error class. The terminal rule is
    accident prevention, not a security boundary: any pseudo-terminal satisfies it, so a program
    that can open one can approve (design review S12G-1; owner answer of 16 Dec 2026). It stops a
    script or an agent that runs without a terminal from approving by mistake, and nothing more.
    """

    reason: ClassVar[str] = "approval_requires_terminal"
    summary: ClassVar[str] = "approval needs an interactive terminal"


class StoreError(SupplychainError):
    """The security store (the `sec_*` tables) cannot be used: it cannot be opened, or a read or a
    write failed. A caller never treats this as "nothing found" (S12G-6)."""

    reason: ClassVar[str] = "store_error"
    summary: ClassVar[str] = "the security store cannot be used"
