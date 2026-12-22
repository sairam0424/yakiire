"""Member hashes of a plugin candidate, and the revocation check that reads them (S03 D-3, D-5).

A skills-dir install gates every skill folder as its own catalog item (D-3 option 3), so the
revocation hook sees the hash of each skill that lands on a disk. A native Claude install copies
the whole plugin: the hash of the plugin tree alone would let a plugin carry a revoked skill whose
hash the hook never saw. `MemberCandidate` therefore carries the strict hash of every skill folder
of the plugin, and `MemberRevocationGate` asks the revocation hook about each one after the inner
gate decided (D-5, the install side: the member hashes feed `is_revoked` at install).

The check is on top of the inner gate, never instead of it: an inner deny is returned unchanged,
and so is an allow or an ask of a candidate that has no members (a skill, or a plugin with none).
An `ask` gets the member check too, because an approval must never reach a revoked member.

Pure: no I/O of its own beyond hashing the skill folders `members_of` is asked about.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.folderhash import HashRefused
from yakiire.install.catalog_model import CatalogPlugin
from yakiire.install.gate import (
    CandidateLike,
    GateOutcome,
    InstallGate,
    Revoked,
    installer_source_hash,
)
from yakiire.install.skillstore.hashroles import refusal_of, strict_folder_hash

PLUGIN_KIND: Final = "plugin"
REASON_REVOKED: Final = "revoked"
_HEX_DIGEST: Final = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class MemberCandidate:
    """A plugin candidate that names the strict hash of each of its skill folders.

    It satisfies `gate.CandidateLike`; `member_hashes` is empty for a plugin with no skills.
    """

    kind: str
    name: str
    origin: str
    tier: str | None
    tree: Path
    version: str | None
    member_hashes: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.kind != PLUGIN_KIND:
            raise ValueError(f"a member candidate is a {PLUGIN_KIND}, not {self.kind!r}")
        for digest in self.member_hashes:
            if _HEX_DIGEST.fullmatch(digest) is None:
                raise ValueError(
                    "a member hash is 64 lowercase hex characters, got " + repr(digest[:80])
                )


def members_of(
    plugin: CatalogPlugin, hasher: Callable[[Path], str] = strict_folder_hash
) -> tuple[str, ...]:
    """The hash of every skill folder of `plugin`, in catalog order.

    The default hasher is strict (a symlink or special file in a skill is refused, like a staged
    skill). A hash refusal becomes the installer error of `hashroles.refusal_of`; a size cap is
    E_SKILL_TOO_LARGE.
    """
    return tuple(_member_hash(skill.path, hasher) for skill in plugin.skills)


def _member_hash(folder: Path, hasher: Callable[[Path], str]) -> str:
    try:
        return hasher(folder)
    except HashRefused as exc:
        raise refusal_of(exc) from exc


def _source_hash(candidate: CandidateLike, outcome: GateOutcome) -> str:
    named = outcome.scanned_hash or outcome.observed.get("source_sha256")
    return named if isinstance(named, str) and named else installer_source_hash(candidate)


class MemberRevocationGate:
    """An `InstallGate` that also denies a plugin one of whose member skills is revoked."""

    def __init__(self, inner: InstallGate, revoked: Revoked) -> None:
        self._inner = inner
        self._revoked = revoked

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        """The inner outcome, or a `revoked` deny at the first member the hook lists.

        `revoked(candidate, member_hash)` is called once per member, in order, and stops at the
        first hit. The deny carries `member_sha256`, `revoked` and the `source_sha256` of the
        whole plugin tree in `observed`.
        """
        outcome = self._inner.decide(candidate)
        if outcome.decision == "deny" or not isinstance(candidate, MemberCandidate):
            return outcome
        for member in candidate.member_hashes:
            listed = self._revoked(candidate, member)
            if listed is not None:
                observed: dict[str, object] = {
                    "member_sha256": member,
                    "revoked": listed,
                    "source_sha256": _source_hash(candidate, outcome),
                }
                return GateOutcome("deny", REASON_REVOKED, observed=observed)
        return outcome
