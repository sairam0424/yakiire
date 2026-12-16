"""S12 step 3: sanction_for, the ADR state logic over a policy (S12 5.11 step 5, 6.4 Policy).

What is pinned: the precedence forbidden > approved > unsanctioned > unknown for the same asset
(whatever kind of indicator or id decides it); every indicator kind matches what it names and
nothing else (a skill_sha256 against any hash the asset is known by, a file_sha256 against any file
hash of the tree, a name only for the same asset kind, a publisher against the origin, a signer
against the signer identity); an asset without a catalog id is never matched by id; unsanctioned
needs approved ids and a catalog id, or an approved indicator that addresses the asset; with no
approved id and no addressing indicator the answer is unknown.
"""

from typing import Final

import pytest

from tests.supplychain.policy_support import SHA_A, SHA_B, SHA_C, SIGNER_IDENTITY
from yakiire.supplychain.policy import (
    AssetView,
    FileSha256Indicator,
    Indicator,
    NameIndicator,
    Policy,
    PublisherIndicator,
    SignerIndicator,
    SkillSha256Indicator,
    sanction_for,
)

# (label, indicator, an asset it matches, an asset it does not match, and the answer for that
# second asset under an APPROVED indicator)
CASES: Final[list[tuple[str, Indicator, AssetView, AssetView, str]]] = [
    (
        "skill_sha256",
        SkillSha256Indicator(SHA_A),
        AssetView("skill", skill_sha256s=(SHA_B, SHA_A)),
        AssetView("skill", skill_sha256s=(SHA_B,)),
        "unsanctioned",
    ),
    (
        "file_sha256",
        FileSha256Indicator(SHA_A),
        AssetView("skill", file_sha256s=(SHA_B, SHA_A)),
        AssetView("skill", file_sha256s=(SHA_B,), skill_sha256s=(SHA_A,)),
        "unsanctioned",
    ),
    (
        "name",
        NameIndicator("skill", "free-money"),
        AssetView("skill", name="free-money"),
        AssetView("plugin", name="free-money"),
        "unknown",
    ),
    (
        "name_other_name",
        NameIndicator("skill", "free-money"),
        AssetView("skill", name="free-money"),
        AssetView("skill", name="free-money-2"),
        "unsanctioned",
    ),
    (
        "publisher",
        PublisherIndicator("evil-market"),
        AssetView("plugin", origin="evil-market"),
        AssetView("plugin", origin=None),
        "unsanctioned",
    ),
    (
        "signer",
        SignerIndicator(SIGNER_IDENTITY),
        AssetView("skill", signer_identity=SIGNER_IDENTITY),
        AssetView("skill", signer_identity=None),
        "unsanctioned",
    ),
    # A different origin is not the named origin, and a different signer is not the named signer:
    # a check that only asks "has it an origin" or "is it signed at all" would approve (or forbid)
    # every such asset, so each miss must come from someone else, not from no one.
    (
        "publisher_other_origin",
        PublisherIndicator("evil-market"),
        AssetView("plugin", origin="evil-market"),
        AssetView("plugin", origin="good-market"),
        "unsanctioned",
    ),
    (
        "signer_other_identity",
        SignerIndicator(SIGNER_IDENTITY),
        AssetView("skill", signer_identity=SIGNER_IDENTITY),
        AssetView("skill", signer_identity=SIGNER_IDENTITY + "-other"),
        "unsanctioned",
    ),
]
IDS: Final = [case[0] for case in CASES]


@pytest.mark.parametrize(("label", "indicator", "hit", "miss", "_"), CASES, ids=IDS)
def test_a_forbidden_indicator_forbids_what_it_names_and_nothing_else(
    label: str, indicator: Indicator, hit: AssetView, miss: AssetView, _: str
) -> None:
    policy = Policy(forbidden_indicators=(indicator,))
    assert sanction_for(hit, policy) == "forbidden"
    assert sanction_for(miss, policy) == "unknown"


@pytest.mark.parametrize(("label", "indicator", "hit", "miss", "answer"), CASES, ids=IDS)
def test_an_approved_indicator_approves_what_it_names_and_leaves_the_rest_unsanctioned(
    label: str, indicator: Indicator, hit: AssetView, miss: AssetView, answer: str
) -> None:
    policy = Policy(approved_indicators=(indicator,))
    assert sanction_for(hit, policy) == "approved"
    assert sanction_for(miss, policy) == answer


@pytest.mark.parametrize(("label", "indicator", "hit", "miss", "_"), CASES, ids=IDS)
def test_forbidden_beats_approved_for_the_same_indicator(
    label: str, indicator: Indicator, hit: AssetView, miss: AssetView, _: str
) -> None:
    policy = Policy(approved_indicators=(indicator,), forbidden_indicators=(indicator,))
    assert sanction_for(hit, policy) == "forbidden"


def test_forbidden_beats_approved_for_the_same_hash_and_across_ids_and_indicators() -> None:
    asset = AssetView("skill", catalog_id="x@acme", skill_sha256s=(SHA_A,))
    by_hash = (SkillSha256Indicator(SHA_A),)
    assert sanction_for(asset, Policy(approved=("x@acme",), forbidden_indicators=by_hash)) == (
        "forbidden"
    )
    assert sanction_for(asset, Policy(forbidden=("x@acme",), approved_indicators=by_hash)) == (
        "forbidden"
    )
    assert sanction_for(asset, Policy(approved=("x@acme",), forbidden=("x@acme",))) == "forbidden"
    assert sanction_for(asset, Policy(approved=("x@acme",))) == "approved"
    assert sanction_for(asset, Policy(forbidden=("x@acme",))) == "forbidden"


def test_a_catalog_id_that_is_listed_decides_without_any_indicator() -> None:
    asset = AssetView("plugin", catalog_id="data-analyst@acme")
    assert sanction_for(asset, Policy(approved=("data-analyst@acme",))) == "approved"
    assert sanction_for(asset, Policy(forbidden=("data-analyst@acme",))) == "forbidden"
    assert sanction_for(asset, Policy(approved=("data-analyst@other",))) == "unsanctioned"
    assert sanction_for(asset, Policy(forbidden=("data-analyst@other",))) == "unknown"


def test_without_a_catalog_id_nothing_is_matched_by_id() -> None:
    asset = AssetView("skill", skill_sha256s=(SHA_C,))
    listed = Policy(approved=("x@acme", ""), forbidden=("x@acme", ""))
    assert sanction_for(asset, listed) == "unknown"
    assert sanction_for(asset, Policy(approved=("x@acme",))) == "unknown"


def test_with_a_catalog_id_but_no_approved_id_the_answer_is_unknown() -> None:
    asset = AssetView("skill", catalog_id="x@acme")
    assert sanction_for(asset, Policy()) == "unknown"
    assert sanction_for(asset, Policy(forbidden=("y@acme",))) == "unknown"


def test_an_empty_policy_knows_nothing_about_any_asset() -> None:
    assets = [AssetView("skill"), AssetView("plugin", name="n", origin="o", catalog_id="n@o")]
    assert [sanction_for(each, Policy()) for each in assets] == ["unknown", "unknown"]


def test_a_name_indicator_needs_the_same_asset_kind_and_the_same_name() -> None:
    policy = Policy(forbidden_indicators=(NameIndicator("plugin", "tool"),))
    assert sanction_for(AssetView("plugin", name="tool"), policy) == "forbidden"
    assert sanction_for(AssetView("skill", name="tool"), policy) == "unknown"
    assert sanction_for(AssetView("plugin", name="Tool"), policy) == "unknown"
    assert sanction_for(AssetView("plugin", name=None), policy) == "unknown"


def test_a_hash_indicator_matches_any_hash_the_asset_is_known_by() -> None:
    policy = Policy(forbidden_indicators=(SkillSha256Indicator(SHA_B),))
    on_disk_then_published = AssetView("skill", skill_sha256s=(SHA_A, SHA_B))
    assert sanction_for(on_disk_then_published, policy) == "forbidden"
    assert sanction_for(AssetView("skill", skill_sha256s=(SHA_A,)), policy) == "unknown"
    assert sanction_for(AssetView("skill", file_sha256s=(SHA_B,)), policy) == "unknown"


def test_an_unlisted_asset_is_unsanctioned_by_an_approved_indicator_that_addresses_it() -> None:
    other_kind = Policy(approved_indicators=(NameIndicator("plugin", "x"),))
    assert sanction_for(AssetView("skill", name="y"), other_kind) == "unknown"
    assert sanction_for(AssetView("plugin", name="y"), other_kind) == "unsanctioned"
    hashes = Policy(approved_indicators=(SkillSha256Indicator(SHA_A),))
    assert sanction_for(AssetView("skill"), hashes) == "unsanctioned"
    assert sanction_for(AssetView("plugin"), hashes) == "unsanctioned"


def test_the_answer_is_one_of_the_four_words() -> None:
    policy = Policy(approved=("a@x",), approved_indicators=(SkillSha256Indicator(SHA_A),))
    assets = [
        AssetView("skill", catalog_id="a@x"),
        AssetView("skill", catalog_id="b@x"),
        AssetView("skill"),
    ]
    answers = {sanction_for(each, policy) for each in assets}
    assert answers <= {"forbidden", "approved", "unsanctioned", "unknown"}
    assert answers == {"approved", "unsanctioned"}
