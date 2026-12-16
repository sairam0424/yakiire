"""S12 step 3: the edges of the policy loader that the parse tests do not reach (fix round).

What is pinned, each at both sides of its edge:

- a tenant domain is a host name of letters, digits, hyphens and dots (S12 4.2): an underscore is
  refused at the start, in the middle and at the end of the first label and of a later label; a
  label of 63 characters is accepted and one of 64 is refused, in the first label and in a later
  one;
- a trusted signer id of exactly 64 characters is accepted and one of 65 is refused;
- an unexpected OSError from the untrusted-file reader (one that safeio does not wrap in
  UnsafeFile) is still a PolicyError that says "cannot be read" and repeats nothing of the error.
"""

import json
from pathlib import Path
from typing import Any, Final

import pytest

from tests.supplychain.policy_support import SENTINEL, spec_document
from yakiire.supplychain import policy as policy_module
from yakiire.supplychain.errors import PolicyError
from yakiire.supplychain.policy import Policy, load_policy, parse_policy

LABEL_63: Final = "a" * 63
LABEL_64: Final = "a" * 64


def parse(document: object) -> Policy:
    return parse_policy(json.dumps(document), source="test policy")


def refused(document: object) -> PolicyError:
    with pytest.raises(PolicyError) as caught:
        parse(document)
    return caught.value


def _signer(**changes: object) -> dict[str, Any]:
    return {**spec_document()["trusted_signers"][0], **changes}


# --- the host-name rule of a tenant domain ---------------------------------------------------


@pytest.mark.parametrize(
    "domain",
    [
        "a_b.example",
        "_ab.example",
        "ab_.example",
        "ok.a_b",
        "ok._ab",
        "ok.ab_",
        "ok.a_b.example",
        "a_b",
    ],
)
def test_an_underscore_in_any_label_of_a_tenant_domain_is_refused(domain: str) -> None:
    error = refused({"tenant_domains": ["ok.example", domain]})
    assert "policy tenant_domains[1]" in str(error)
    assert "letters, digits, hyphens and dots" in str(error)
    assert domain not in str(error)


@pytest.mark.parametrize(
    "domain",
    [
        "a-b.example",
        "ok.a-b",
        "a0.b1.c2",
        "a",
        "ok.a",
        "ab.example",
        "ok.ab",
        "1.2",
    ],
)
def test_letters_digits_and_inner_hyphens_are_accepted_in_every_label(domain: str) -> None:
    assert parse({"tenant_domains": [domain]}).tenant_domains == (domain,)


def test_a_first_label_of_63_characters_is_accepted_and_64_is_refused() -> None:
    assert parse({"tenant_domains": [f"{LABEL_63}.example"]}).tenant_domains == (
        f"{LABEL_63}.example",
    )
    error = refused({"tenant_domains": ["ok.example", f"{LABEL_64}.example"]})
    assert "policy tenant_domains[1]" in str(error)
    assert "letters, digits, hyphens and dots" in str(error)


def test_a_later_label_of_63_characters_is_accepted_and_64_is_refused() -> None:
    assert parse({"tenant_domains": [f"ok.{LABEL_63}"]}).tenant_domains == (f"ok.{LABEL_63}",)
    assert parse({"tenant_domains": [f"ok.{LABEL_63}.example"]}).tenant_domains == (
        f"ok.{LABEL_63}.example",
    )
    for domain in (f"ok.{LABEL_64}", f"ok.{LABEL_64}.example"):
        error = refused({"tenant_domains": ["ok.example", domain]})
        assert "policy tenant_domains[1]" in str(error)
        assert "letters, digits, hyphens and dots" in str(error)


def test_a_63_character_label_that_ends_in_a_hyphen_is_refused_in_any_position() -> None:
    hyphen_end = "a" * 62 + "-"
    for domain in (f"{hyphen_end}.example", f"ok.{hyphen_end}"):
        error = refused({"tenant_domains": [domain]})
        assert "policy tenant_domains[0]" in str(error)


# --- the length of a trusted signer id --------------------------------------------------------


SIGNER_ID_64: Final = "A" + ("._-9z" * 13)[:63]
SIGNER_ID_65: Final = SIGNER_ID_64 + "z"


def test_a_signer_id_of_exactly_64_characters_is_accepted() -> None:
    assert len(SIGNER_ID_64) == 64
    policy = parse({"trusted_signers": [_signer(id=SIGNER_ID_64)]})
    assert [signer.id for signer in policy.trusted_signers] == [SIGNER_ID_64]


def test_a_signer_id_of_65_characters_is_refused_and_named_by_its_place() -> None:
    assert len(SIGNER_ID_65) == 65
    error = refused({"trusted_signers": [_signer(), _signer(id=SIGNER_ID_65)]})
    assert "policy trusted_signers[1].id" in str(error)
    assert SIGNER_ID_65 not in str(error)


# --- an unexpected read error of the loader ---------------------------------------------------


@pytest.mark.parametrize(
    "failure",
    [
        PermissionError(13, SENTINEL),
        OSError(5, SENTINEL),
        FileNotFoundError(2, SENTINEL),
    ],
    ids=lambda failure: type(failure).__name__,
)
def test_an_oserror_from_the_untrusted_reader_is_a_policy_error_that_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: OSError
) -> None:
    path = tmp_path / "p.json"
    path.write_text("{}", encoding="utf-8")

    def broken(target: Path | str, *, max_bytes: int) -> str:
        raise failure

    monkeypatch.setattr(policy_module, "read_untrusted_text", broken)
    with pytest.raises(PolicyError) as caught:
        load_policy(path, source="user policy")
    assert str(caught.value) == "policy (user policy): cannot be read"
    assert caught.value.__cause__ is failure
    assert SENTINEL not in str(caught.value)
    assert SENTINEL not in repr(caught.value)
