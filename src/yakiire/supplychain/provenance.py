"""The provenance record the install gate reads, and the level rule of S12 5.9 (D-S12-17, D-S12-20).

Wave 2 builds the pure half: the record (`ProvenanceResult`) and the function that turns it into a
level from 0 to 3 (`provenance_level`). The verifiers that fill the record (cosign, gh, the
`lock provenance verify` command) are wave 3, so nothing here runs a program, reads a file or
looks at a clock. Standard library and `yakiire.supplychain.policy` only.

A level says how much evidence ties the scanned tree to what a publisher vouched for:

- 3: a verified signature from a signer of the policy whose `max_level` is 3, whose index entry
  equals the scanned tree, with the repository id checked (`repo_id_check == "ok"`) and the signer
  pinned to a reusable workflow (`signer_workflow` set in the policy);
- 2: the same without the repository id or the workflow pin, or from a signer with `max_level` 2;
- 1: no signature, but the source is pinned to a 40-hex commit and the (unsigned) index entry equals
  the scanned tree: integrity, not authorship;
- 0: nothing else.

A signature counts only when it checks out against the policy: verified, the digest of the subject
equals the digest that was checked, and the id, identity, issuer and backend of the result are the
ones of the signer the policy names (an exact match, as D-S12-20 says: no pattern, no prefix). Any
other result gives at most level 1. An index entry that does not equal the scanned tree gives 0
whatever the signature says.
"""

from dataclasses import asdict, dataclass
from typing import Final, Literal

from yakiire.supplychain.policy import SignerBackend, TrustedSigner

__all__ = ["MAX_LEVEL", "ProvenanceResult", "RepoIdCheck", "provenance_level"]

type RepoIdCheck = Literal["ok", "mismatch", "skipped"]

MAX_LEVEL: Final = 3
UNATTESTED_CAP: Final = 2  # the level of a signature whose repository id or workflow is not checked


@dataclass(frozen=True, slots=True)
class ProvenanceResult:
    """What a verifier found out about the subject (`index.json`) that vouches for a tree.

    `subject_sha256` is the digest of the subject as it was read and `checked_sha256` the digest the
    signature or attestation was checked against; they must be equal and known for a signature to
    count. `content_hash` is the `content_hash` of the index entry for the asset (the folder hash
    of the tree as published): it is evidence only if `verified` is true, and a plain claim of an
    unsigned index otherwise. `reason` is a short code (`verifier_missing`, `verifier_exit_1`,
    `timeout`), never the text of an error.
    """

    verified: bool
    backend: SignerBackend
    subject: str
    subject_sha256: str | None = None
    checked_sha256: str | None = None
    content_hash: str | None = None
    signer_id: str | None = None
    identity: str | None = None
    issuer: str | None = None
    repo_id_check: RepoIdCheck | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, object]:
        """The fields in declaration order, ready for JSON."""
        return asdict(self)


def _signed_level(result: ProvenanceResult | None, signer: TrustedSigner | None) -> int | None:
    """The level a signature gives, or None when there is no signature that checks out."""
    if result is None or signer is None or not result.verified:
        return None
    if result.subject_sha256 is None or result.subject_sha256 != result.checked_sha256:
        return None
    named = (result.signer_id, result.identity, result.issuer, result.backend)
    if named != (signer.id, signer.identity, signer.issuer, signer.backend):
        return None
    level = max(0, min(signer.max_level, MAX_LEVEL))
    if result.repo_id_check == "ok" and signer.signer_workflow:
        return level
    return min(level, UNATTESTED_CAP)


def provenance_level(
    result: ProvenanceResult | None,
    *,
    hash_matches_index: bool,
    commit_pinned: bool,
    signer: TrustedSigner | None,
) -> int:
    """The provenance level 0 to 3 of S12 5.9.

    `hash_matches_index`: the index entry's `content_hash` equals the folder hash of the scanned
    source tree (not of an installed copy, D-X-8). `commit_pinned`: the source names a 40-hex
    commit. `signer`: the policy's trusted signer that the result claims, or None.
    """
    if not hash_matches_index:
        return 0
    signed = _signed_level(result, signer)
    if signed is not None:
        return signed
    return 1 if commit_pinned else 0
