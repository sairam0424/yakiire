"""Builders shared by the policy tests of S12 step 3: a valid document, a sentinel, strategies."""

import copy
from typing import Any, Final

from hypothesis import strategies as st

from yakiire.supplychain.policy import (
    TIERS,
    FeedAge,
    FileSha256Indicator,
    NameIndicator,
    Policy,
    PublisherIndicator,
    SignerIndicator,
    SkillSha256Indicator,
    TrustedSigner,
)

SHA_A: Final = "a" * 64
SHA_B: Final = "b" * 64
SHA_C: Final = "c" * 64
SENTINEL: Final = "SENTINEL-7f3a91c2"
SIGNER_IDENTITY: Final = (
    "https://github.com/acme/skills-marketplace/.github/workflows/yakiire-release.yml"
    "@refs/heads/main"
)

_SPEC: Final[dict[str, Any]] = {
    "schema": "yakiire.security.policy/1",
    "approved": ["data-analyst@acme"],
    "forbidden": ["bad-plugin@evil"],
    "tenant_domains": ["acme.example"],
    "approved_indicators": [{"kind": "skill_sha256", "sha256": SHA_A}],
    "forbidden_indicators": [
        {"kind": "skill_sha256", "sha256": SHA_B},
        {"kind": "name", "asset_kind": "skill", "name": "free-money"},
        {"kind": "publisher", "origin": "evil-market"},
        {"kind": "signer", "identity": SIGNER_IDENTITY},
    ],
    "min_provenance": {"always-on": 3, "core": 2, "domain": 1, "external": 0},
    "feed_max_age_hours": {"warn": 24, "deny_reviewed_tiers": 168},
    "fail_on": "do-not-install",
    "trusted_signers": [
        {
            "id": "acme-release",
            "backend": "cosign",
            "repo": "acme/skills-marketplace",
            "identity": SIGNER_IDENTITY,
            "issuer": "https://token.actions.githubusercontent.com",
            "max_level": 2,
            "signer_workflow": None,
            "source_ref": "refs/heads/main",
            "trusted_root": None,
            "bundle_path": ".yakiire/index.sigstore.json",
        }
    ],
}


def spec_document() -> dict[str, Any]:
    """A fresh copy of the example document of S12 4.2, with real 64-hex digests."""
    return copy.deepcopy(_SPEC)


_PLAIN = st.characters(blacklist_categories=("Cc", "Cf", "Cs", "Zl", "Zp"))


def _words() -> st.SearchStrategy[str]:
    return st.text(_PLAIN, min_size=1, max_size=16)


def _tuple_of[T](element: st.SearchStrategy[T]) -> st.SearchStrategy[tuple[T, ...]]:
    return st.lists(element, max_size=4).map(tuple)


_DIGESTS = st.text("0123456789abcdef", min_size=64, max_size=64)
_INDICATORS = st.one_of(
    st.builds(SkillSha256Indicator, _DIGESTS),
    st.builds(FileSha256Indicator, _DIGESTS),
    st.builds(NameIndicator, st.sampled_from(["skill", "plugin"]), _words()),
    st.builds(PublisherIndicator, _words()),
    st.builds(SignerIndicator, _words()),
)
_DOMAINS = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,8}[a-z0-9])?(\.[a-z0-9]{1,6}){0,3}", fullmatch=True)
_SIGNERS = st.builds(
    TrustedSigner,
    id=st.from_regex(r"[A-Za-z0-9][A-Za-z0-9._-]{0,10}", fullmatch=True),
    identity=_words(),
    issuer=_words(),
    max_level=st.integers(0, 3),
    backend=st.sampled_from(["cosign", "gh"]),
    repo=st.none() | _words(),
    signer_workflow=st.none() | _words(),
    source_ref=st.none() | _words(),
    trusted_root=st.none() | _words(),
    bundle_path=st.none() | _words(),
)
_FEED_AGES = st.tuples(st.integers(1, 8760), st.integers(1, 8760)).map(
    lambda pair: FeedAge(warn=min(pair), deny_reviewed_tiers=max(pair))
)
_LEVELS = st.dictionaries(st.sampled_from(TIERS), st.integers(0, 3)).map(
    lambda chosen: tuple((tier, chosen[tier]) for tier in TIERS if tier in chosen)
)


def policies() -> st.SearchStrategy[Policy]:
    """Any policy the loader can produce: every field drawn from what it accepts."""
    return st.builds(
        Policy,
        approved=_tuple_of(_words()),
        forbidden=_tuple_of(_words()),
        tenant_domains=_tuple_of(_DOMAINS),
        approved_indicators=_tuple_of(_INDICATORS),
        forbidden_indicators=_tuple_of(_INDICATORS),
        min_provenance=_LEVELS,
        feed_max_age_hours=st.none() | _FEED_AGES,
        fail_on=st.none() | st.sampled_from(["caution", "do-not-install"]),
        trusted_signers=st.lists(_SIGNERS, max_size=3, unique_by=lambda s: s.id).map(tuple),
    )
