"""S12 step 4: the provenance level of S12 5.9 (D-S12-17, D-S12-20) and the record it reads.

What is pinned, as a table written here from the spec text and not derived from the code:

- a verified result whose subject digest equals the digest checked, for the signer the policy
  names (same id, identity, issuer and backend) and whose index entry equals the scanned tree, gives
  min(signer.max_level, 3), capped at 2 unless `repo_id_check == "ok"` and the signer has a
  `signer_workflow`: max_level 2 gives 2, 3 without the repository check gives 2, 3 with both
  gives 3;
- else a 40-hex commit pin plus an index entry that equals the scanned tree gives 1 (integrity, not
  signature), and anything else gives 0;
- a verified result that does not check out (subject digest differs from the digest checked, no
  digest, another signer, identity, issuer or backend) is not signed: it can give 1 or 0 and never
  more; an index entry that does not equal the scanned tree gives 0 whatever the signature says;
- the answer is an integer from 0 to 3 for every input, and an unverified result never gives more
  than 1.

The records: `ProvenanceResult` is a frozen value with a `to_dict`, `SourceRef.commit_pinned` is
true only for 40 lowercase hex characters.

The modules are imported inside the test bodies, so that each test fails on its own while they are
absent.
"""

import dataclasses
from typing import TYPE_CHECKING, Any, Final

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tests.supplychain.gate_support import (
    COMMIT,
    DIGEST,
    SIGNER_ID,
    SIGNER_IDENTITY,
    SIGNER_ISSUER,
    signed_result,
    trusted_signer,
    unsigned_result,
)
from yakiire.supplychain.policy import TrustedSigner

if TYPE_CHECKING:
    from yakiire.supplychain.provenance import ProvenanceResult, RepoIdCheck

TREE: Final = "a" * 64
OTHER: Final = "b" * 64
RESULT_FIELDS: Final = (
    "verified",
    "backend",
    "subject",
    "subject_sha256",
    "checked_sha256",
    "content_hash",
    "signer_id",
    "identity",
    "issuer",
    "repo_id_check",
    "reason",
)


def level(
    result: "ProvenanceResult | None",
    *,
    matches: bool = True,
    pinned: bool = True,
    signer: TrustedSigner | None = None,
) -> int:
    from yakiire.supplychain.provenance import provenance_level

    return provenance_level(result, hash_matches_index=matches, commit_pinned=pinned, signer=signer)


# --- the signed levels --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "signer", "repo_id_check", "expected"),
    [
        ("max_level 2, repository check ok", trusted_signer(2), "ok", 2),
        ("max_level 2, no repository check", trusted_signer(2), None, 2),
        ("max_level 3, repository check ok and a workflow", trusted_signer(3), "ok", 3),
        ("max_level 3, no repository check", trusted_signer(3), None, 2),
        ("max_level 3, repository check skipped", trusted_signer(3), "skipped", 2),
        ("max_level 3, repository check mismatch", trusted_signer(3), "mismatch", 2),
        ("max_level 3, ok, signer without a workflow", trusted_signer(3, workflow=None), "ok", 2),
        ("max_level 3, ok, an empty workflow", trusted_signer(3, workflow=""), "ok", 2),
        ("max_level 1", trusted_signer(1), "ok", 1),
        ("max_level 0", trusted_signer(0), "ok", 0),
    ],
)
def test_a_verified_result_gives_the_signer_level_capped_at_two_without_the_repository_check(
    label: str, signer: TrustedSigner, repo_id_check: "RepoIdCheck | None", expected: int
) -> None:
    result = signed_result(TREE, repo_id_check=repo_id_check)
    assert level(result, signer=signer) == expected, label


def test_a_signer_level_above_three_is_clamped_to_three() -> None:
    assert level(signed_result(TREE), signer=trusted_signer(7)) == 3


def test_a_verified_result_needs_no_commit_pin() -> None:
    assert level(signed_result(TREE), pinned=False, signer=trusted_signer(2)) == 2


# --- a signature that does not check out is not a signature -------------------------------------

DEFECTS: Final[dict[str, dict[str, Any]]] = {
    "the result is not verified": {"verified": False},
    "the subject digest differs from the digest checked": {"checked_sha256": OTHER},
    "no subject digest": {"subject_sha256": None},
    "no digest checked": {"checked_sha256": None},
    "neither digest is known": {"subject_sha256": None, "checked_sha256": None},
    "another signer id": {"signer_id": "someone-else"},
    "no signer id": {"signer_id": None},
    "another identity": {"identity": SIGNER_IDENTITY + "x"},
    "no identity": {"identity": None},
    "another issuer": {"issuer": SIGNER_ISSUER + "x"},
    "no issuer": {"issuer": None},
    "another backend": {"backend": "gh"},
}


@pytest.mark.parametrize("defect", sorted(DEFECTS))
def test_a_signature_that_does_not_check_out_falls_back_to_the_pin_and_never_higher(
    defect: str,
) -> None:
    from yakiire.supplychain.provenance import ProvenanceResult

    good = signed_result(TREE)
    broken = dataclasses.replace(good, **DEFECTS[defect])
    assert isinstance(broken, ProvenanceResult)
    signer = trusted_signer(3)
    assert level(broken, signer=signer) == 1, defect
    assert level(broken, pinned=False, signer=signer) == 0, defect


def test_a_verified_result_without_a_matching_policy_signer_is_not_signed() -> None:
    assert level(signed_result(TREE), signer=None) == 1
    assert level(signed_result(TREE), pinned=False, signer=None) == 0


@pytest.mark.parametrize("pinned", [True, False])
def test_an_index_entry_that_does_not_equal_the_tree_gives_zero_whatever_the_signature(
    pinned: bool,
) -> None:
    assert level(signed_result(OTHER), matches=False, pinned=pinned, signer=trusted_signer(3)) == 0


def test_a_signed_result_for_another_tree_is_a_zero_even_with_a_pin() -> None:
    result = signed_result(OTHER, checked_sha256=OTHER)
    assert level(result, matches=False, pinned=True, signer=trusted_signer(2)) == 0


# --- level 1 and level 0 ------------------------------------------------------------------------


@pytest.mark.parametrize("unsigned", [False, True])
def test_a_commit_pin_and_an_index_entry_that_equals_the_tree_give_one(unsigned: bool) -> None:
    shown = unsigned_result(TREE) if unsigned else None
    assert level(shown, matches=True, pinned=True) == 1


@pytest.mark.parametrize("unsigned", [False, True])
@pytest.mark.parametrize(("matches", "pinned"), [(True, False), (False, True), (False, False)])
def test_without_both_the_pin_and_the_index_equality_the_level_is_zero(
    unsigned: bool, matches: bool, pinned: bool
) -> None:
    shown = unsigned_result(TREE) if unsigned else None
    assert level(shown, matches=matches, pinned=pinned) == 0


def test_a_policy_signer_does_not_lift_an_unverified_result() -> None:
    assert level(unsigned_result(TREE), signer=trusted_signer(3)) == 1


# --- the range ----------------------------------------------------------------------------------

_RESULTS = st.deferred(
    lambda: st.one_of(
        st.none(),
        st.just(unsigned_result(TREE)),
        st.builds(
            signed_result,
            st.sampled_from([TREE, OTHER, None]),
            verified=st.booleans(),
            subject_sha256=st.sampled_from([DIGEST, OTHER, None]),
            checked_sha256=st.sampled_from([DIGEST, OTHER, None]),
            signer_id=st.sampled_from([SIGNER_ID, "x", None]),
            repo_id_check=st.sampled_from(["ok", "skipped", "mismatch", None]),
        ),
    )
)
_SIGNERS = st.one_of(
    st.none(), st.integers(min_value=-2, max_value=9).map(lambda each: trusted_signer(each))
)


@given(result=_RESULTS, matches=st.booleans(), pinned=st.booleans(), signer=_SIGNERS)
def test_the_level_is_an_integer_from_zero_to_three_and_unverified_gives_at_most_one(
    result: "ProvenanceResult | None",
    matches: bool,
    pinned: bool,
    signer: TrustedSigner | None,
) -> None:
    got = level(result, matches=matches, pinned=pinned, signer=signer)
    assert got in (0, 1, 2, 3)
    if result is None or not result.verified:
        assert got <= 1
    if not matches:
        assert got == 0


# --- the records --------------------------------------------------------------------------------


def test_a_provenance_result_has_these_fields_and_is_a_frozen_value() -> None:
    from yakiire.supplychain.provenance import ProvenanceResult

    assert tuple(each.name for each in dataclasses.fields(ProvenanceResult)) == RESULT_FIELDS
    assert hash(signed_result(TREE)) == hash(signed_result(TREE))
    assert signed_result(TREE) == signed_result(TREE)
    assert signed_result(TREE) != signed_result(OTHER)


def test_a_provenance_result_reports_every_field_in_its_dict() -> None:
    shown = signed_result(TREE).to_dict()
    assert tuple(shown) == RESULT_FIELDS
    assert shown["verified"] is True
    assert shown["content_hash"] == TREE
    assert shown["repo_id_check"] == "ok"
    assert unsigned_result(TREE).to_dict()["reason"] == "verifier_missing"


@pytest.mark.parametrize(
    ("commit", "expected"),
    [
        (COMMIT, True),
        ("a" * 40, True),
        (None, False),
        ("", False),
        ("a" * 39, False),
        ("a" * 41, False),
        ("A" * 40, False),
        ("g" * 40, False),
        (COMMIT + "\n", False),
        ("a" * 64, False),
    ],
)
def test_a_commit_is_pinned_only_by_forty_lowercase_hex_characters(
    commit: str | None, expected: bool
) -> None:
    from yakiire.supplychain.gate import SourceRef

    assert SourceRef(type="git", commit=commit).commit_pinned is expected
