"""Doubles of `gate.InstallGate` for the feed tests: the S12 rows G5 and G6, and fixed answers.

`S12MatrixGate` plays the two rows of the S12 install matrix that decide an unsigned experiment
feed (provenance level 1, scan SAFE, risk R1): G5 denies a `core` or `always-on` candidate whose
provenance is below the signed level (`provenance_shortfall`), G6 allows a `domain` candidate
below risk class R3. A candidate with no `provenance_level` at all is denied (D-S12-10 style).

CT-08 (plan step 22) binds the real S12 gate to the same attributes (`provenance_level`, `subject`,
`commit`, the tier of the candidate) and checks this double against it; until then this file is
the only statement of rows G5 and G6 in the tests of this lane.
"""

from dataclasses import dataclass, field
from typing import Final

from yakiire.install.gate import CandidateLike, Decision, GateOutcome

SIGNED_LEVEL: Final = 2
HIGH_TIERS: Final = frozenset({"core", "always-on"})
BLOCKED_RISKS: Final = frozenset({"R3", "R4"})


@dataclass(slots=True)
class S12MatrixGate:
    """Rows G5 and G6 of S12 for a candidate that carries `provenance_level`; records each call."""

    risk: str = "R1"
    seen: list[CandidateLike] = field(default_factory=list)

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        self.seen.append(candidate)
        level = getattr(candidate, "provenance_level", None)
        if not isinstance(level, int) or isinstance(level, bool):
            return GateOutcome("deny", "provenance_missing", observed={"tier": candidate.tier})
        observed = {"tier": candidate.tier, "provenance_level": level, "risk": self.risk}
        if candidate.tier in HIGH_TIERS:
            if level < SIGNED_LEVEL:
                return GateOutcome(
                    "deny",
                    "provenance_shortfall",
                    required={"provenance_level": SIGNED_LEVEL},
                    observed=observed,
                )
            return GateOutcome("allow", "G5", observed=observed)
        if candidate.tier == "domain" and level >= 1 and self.risk not in BLOCKED_RISKS:
            return GateOutcome("allow", "G6", observed=observed)
        return GateOutcome("deny", "tier_or_risk_refused", observed=observed)


@dataclass(slots=True)
class FixedGate:
    """Answers every candidate the same way and records what it was asked."""

    decision: Decision = "allow"
    reason: str = "fixed"
    seen: list[CandidateLike] = field(default_factory=list)

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        self.seen.append(candidate)
        return GateOutcome(self.decision, self.reason)
