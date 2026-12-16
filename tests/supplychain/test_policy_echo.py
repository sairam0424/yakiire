"""S12 step 3, review fix: the policy loader never repeats an offending value, on any path.

Every case holds SENTINEL inside the one value that makes a refusal path fire, then checks that the
message, the repr, the traceback and the stored arguments of the PolicyError hold none of it (the
loader reports only a length: "value withheld, N characters"). A case also names the place and a
phrase of the problem text, so a case that fails on an earlier check than the one it aims at is
caught here and not by a surviving mutant.

Before this file the sentinel was held by a few values only, and a loader that appended the
offending value to the problem text of the length check, the digest check, the host-name check, the
signer id check, fail_on, asset_kind or backend still passed every test.
"""

import json
from typing import Any, Final

import pytest

from tests.supplychain.policy_support import SENTINEL, SHA_A, spec_document
from tests.supplychain.test_policy_parse import BROKEN_INDICATORS, assert_nothing_echoed, refused
from yakiire.supplychain.policy import MAX_DOMAIN_CHARS, MAX_STRING_CHARS

Case = tuple[str, dict[str, Any], str, str]

TOO_LONG: Final = SENTINEL + "x" * MAX_STRING_CHARS
SIGNER_TEXT_FIELDS: Final = (
    "identity",
    "issuer",
    "repo",
    "signer_workflow",
    "source_ref",
    "trusted_root",
    "bundle_path",
)
# A valid indicator that holds the sentinel: it sits before the broken entry of every document
# below, so a loader that repeats the surrounding list or document would leak it.
SIBLING: Final = {"kind": "name", "asset_kind": "skill", "name": SENTINEL}


def _signer(**changes: object) -> dict[str, Any]:
    return {**spec_document()["trusted_signers"][0], **changes}


def _second_signer(**changes: object) -> dict[str, Any]:
    return {"trusted_signers": [_signer(id="first"), {**_signer(id="second"), **changes}]}


def _approved(entry: object) -> dict[str, Any]:
    return {"approved": ["ok@x", entry]}


def _indicators(indicator: object) -> dict[str, Any]:
    return {"approved_indicators": [SIBLING, indicator]}


def _named(**changes: object) -> dict[str, Any]:
    return _indicators({"kind": "name", "asset_kind": "skill", "name": "x", **changes})


def _digest(value: object, kind: str = "skill_sha256") -> dict[str, Any]:
    return _indicators({"kind": kind, "sha256": value})


def _signer_missing_issuer() -> dict[str, Any]:
    signer = _signer(identity=SENTINEL)
    del signer["issuer"]
    return {"trusted_signers": [signer]}


_LENGTH: Final = "characters long"
_PLACE_SIGNER: Final = "policy trusted_signers[1]"

ECHO_CASES: Final[list[Case]] = [
    # _plain, the length message, in every caller that sets its own cap.
    ("too_long_approved", _approved(TOO_LONG), "policy approved[1]", _LENGTH),
    ("too_long_forbidden", {"forbidden": ["ok@x", TOO_LONG]}, "policy forbidden[1]", _LENGTH),
    ("too_long_name", _named(name=TOO_LONG), "approved_indicators[1].name", _LENGTH),
    (
        "too_long_origin",
        _indicators({"kind": "publisher", "origin": TOO_LONG}),
        "approved_indicators[1].origin",
        _LENGTH,
    ),
    (
        "too_long_signer_indicator",
        _indicators({"kind": "signer", "identity": TOO_LONG}),
        "approved_indicators[1].identity",
        _LENGTH,
    ),
    (
        "too_long_domain",
        {"tenant_domains": ["ok.example", SENTINEL + "a" * MAX_DOMAIN_CHARS]},
        "policy tenant_domains[1]",
        _LENGTH,
    ),
    (
        "too_long_signer_id",
        _second_signer(id=SENTINEL + "a" * 64),
        f"{_PLACE_SIGNER}.id",
        _LENGTH,
    ),
    *(
        (
            f"too_long_signer_{field}",
            _second_signer(**{field: TOO_LONG}),
            f"{_PLACE_SIGNER}.{field}",
            _LENGTH,
        )
        for field in SIGNER_TEXT_FIELDS
    ),
    # _plain, the control and format characters.
    ("control_newline", _approved("a\n" + SENTINEL), "policy approved[1]", "control or format"),
    ("control_escape", _approved("\x1b[31m" + SENTINEL), "policy approved[1]", "control or format"),
    ("control_bidi", _approved("\u202e" + SENTINEL), "policy approved[1]", "control or format"),
    ("control_line_sep", _approved("\u2028" + SENTINEL), "policy approved[1]", "control or format"),
    (
        "control_paragraph_sep",
        _approved("\u2029" + SENTINEL),
        "policy approved[1]",
        "control or format",
    ),
    ("not_a_string", _approved([SENTINEL]), "policy approved[1]", "must be a string"),
    # _sha256: a string that is not a digest, and values that are not strings.
    ("digest_text", _digest(SENTINEL), "[1].sha256", "64 lowercase"),
    ("digest_near_miss", _digest("a" * 47 + SENTINEL, "file_sha256"), "[1].sha256", "64 lowercase"),
    ("digest_prefixed", _digest("sha256:" + SENTINEL), "[1].sha256", "64 lowercase"),
    ("digest_newline", _digest(SHA_A[:46] + SENTINEL + "\n"), "[1].sha256", "64 lowercase"),
    ("digest_list", _digest([SENTINEL]), "[1].sha256", "64 lowercase"),
    ("digest_object", _digest({"k": SENTINEL}, "file_sha256"), "[1].sha256", "64 lowercase"),
    # _domain: a text that is not a host name, and a value that is not a string.
    (
        "domain_double_dot",
        {"tenant_domains": [SENTINEL + "..example"]},
        "policy tenant_domains[0]",
        "host name",
    ),
    (
        "domain_leading_hyphen",
        {"tenant_domains": ["-" + SENTINEL + ".example"]},
        "policy tenant_domains[0]",
        "host name",
    ),
    (
        "domain_symbol",
        {"tenant_domains": ["bad_domain!" + SENTINEL]},
        "policy tenant_domains[0]",
        "host name",
    ),
    (
        "domain_list",
        {"tenant_domains": [[SENTINEL]]},
        "policy tenant_domains[0]",
        "must be a string",
    ),
    # the signer id: a string that is not an identifier, and a value that is not a string.
    (
        "signer_id_space",
        _second_signer(id=SENTINEL + " bad!"),
        f"{_PLACE_SIGNER}.id",
        "letters, digits, dots",
    ),
    (
        "signer_id_hyphen_first",
        _second_signer(id="-" + SENTINEL),
        f"{_PLACE_SIGNER}.id",
        "letters, digits, dots",
    ),
    ("signer_id_list", _second_signer(id=[SENTINEL]), f"{_PLACE_SIGNER}.id", "must be a string"),
    (
        "signer_id_twice",
        {"trusted_signers": [_signer(id=SENTINEL), _signer(id=SENTINEL)]},
        "policy trusted_signers[1].id",
        "earlier signer",
    ),
    (
        "signer_missing_field",
        _signer_missing_issuer(),
        "policy trusted_signers[0]",
        "is missing issuer",
    ),
    # fail_on.
    ("fail_on_text", {"fail_on": SENTINEL}, "policy fail_on", "must be one of"),
    ("fail_on_near_miss", {"fail_on": "caution " + SENTINEL}, "policy fail_on", "must be one of"),
    ("fail_on_list", {"fail_on": [SENTINEL]}, "policy fail_on", "must be one of"),
    ("fail_on_object", {"fail_on": {SENTINEL: SENTINEL}}, "policy fail_on", "must be one of"),
    # asset_kind of a name indicator.
    ("asset_kind_text", _named(asset_kind=SENTINEL), "[1].asset_kind", "skill or plugin"),
    (
        "asset_kind_near_miss",
        _named(asset_kind="skill" + SENTINEL),
        "[1].asset_kind",
        "skill or plugin",
    ),
    ("asset_kind_list", _named(asset_kind=[SENTINEL]), "[1].asset_kind", "must be a string"),
    # the backend of a signer.
    (
        "backend_text",
        _second_signer(backend=SENTINEL),
        f"{_PLACE_SIGNER}.backend",
        "must be one of",
    ),
    (
        "backend_near_miss",
        _second_signer(backend="cosign" + SENTINEL),
        f"{_PLACE_SIGNER}.backend",
        "must be one of",
    ),
    (
        "backend_list",
        _second_signer(backend=[SENTINEL]),
        f"{_PLACE_SIGNER}.backend",
        "must be one of",
    ),
    # the other shape checks: a value of the wrong shape or number, a schema, an extra key.
    ("schema_text", {"schema": SENTINEL}, "policy schema", "is not the schema"),
    ("schema_list", {"schema": [SENTINEL]}, "policy schema", "is not the schema"),
    ("array_text", {"approved": SENTINEL}, "policy approved", "must be an array"),
    (
        "array_object",
        {"tenant_domains": {SENTINEL: SENTINEL}},
        "policy tenant_domains",
        "must be an array",
    ),
    ("object_text", {"min_provenance": SENTINEL}, "policy min_provenance", "must be an object"),
    (
        "object_list",
        {"feed_max_age_hours": [SENTINEL]},
        "policy feed_max_age_hours",
        "must be an object",
    ),
    (
        "object_signer",
        {"trusted_signers": [SENTINEL]},
        "policy trusted_signers[0]",
        "must be an object",
    ),
    (
        "number_text",
        {"min_provenance": {"core": SENTINEL}},
        "policy min_provenance.core",
        "whole number",
    ),
    (
        "number_list",
        {"min_provenance": {"core": [SENTINEL]}},
        "policy min_provenance.core",
        "whole number",
    ),
    (
        "number_feed_age",
        {"feed_max_age_hours": {"warn": SENTINEL, "deny_reviewed_tiers": 168}},
        "policy feed_max_age_hours.warn",
        "whole number",
    ),
    (
        "number_signer_level",
        _second_signer(max_level=SENTINEL),
        f"{_PLACE_SIGNER}.max_level",
        "whole number",
    ),
    (
        "extra_key_feed_age",
        {"feed_max_age_hours": {"warn": 24, "deny_reviewed_tiers": 168, SENTINEL: SENTINEL}},
        "policy feed_max_age_hours",
        "not allowed",
    ),
    ("extra_key_signer", _second_signer(**{SENTINEL: SENTINEL}), _PLACE_SIGNER, "not allowed"),
]


@pytest.mark.parametrize("case", ECHO_CASES, ids=[case[0] for case in ECHO_CASES])
def test_a_refused_value_is_never_repeated(case: Case) -> None:
    _, document, place, phrase = case
    assert SENTINEL in json.dumps(document)
    error = refused(document)
    assert place in str(error)
    assert phrase in str(error)
    assert_nothing_echoed(error)


# --- every broken indicator of the parse tests, again with the sentinel inside ----------------

ECHO_PROBES: Final[dict[str, object]] = {
    "adr_mcp_endpoint": {"kind": "mcp_endpoint", "url": SENTINEL},
    "adr_package": {"kind": "package", "name": SENTINEL},
    "unknown_kind": {"kind": "nonsense-" + SENTINEL, "sha256": SHA_A},
    "kind_not_a_string": {"kind": [SENTINEL], "sha256": SHA_A},
    "no_kind": {"sha256": SENTINEL},
    "extra_field_skill": {"kind": "skill_sha256", "sha256": SHA_A, SENTINEL: SENTINEL},
    "extra_field_file": {"kind": "file_sha256", "sha256": SHA_A, "note": SENTINEL},
    "extra_field_name": {
        "kind": "name",
        "asset_kind": "skill",
        "name": SENTINEL,
        "sha256": SENTINEL,
    },
    "extra_field_publisher": {"kind": "publisher", "origin": SENTINEL, "name": SENTINEL},
    "extra_field_signer": {"kind": "signer", "identity": SENTINEL, "issuer": SENTINEL},
    "missing_sha256": {"kind": "skill_sha256"},
    "missing_name": {"kind": "name", "asset_kind": SENTINEL},
    "missing_origin": {"kind": "publisher"},
    "sha256_63": {"kind": "skill_sha256", "sha256": SENTINEL + "a" * 46},
    "sha256_65": {"kind": "skill_sha256", "sha256": SENTINEL + "a" * 48},
    "sha256_uppercase": {"kind": "skill_sha256", "sha256": "A" * 47 + SENTINEL},
    "sha256_prefixed": {"kind": "skill_sha256", "sha256": "sha256:" + SENTINEL},
    "sha256_not_hex": {"kind": "file_sha256", "sha256": "g" * 47 + SENTINEL},
    "sha256_newline": {"kind": "skill_sha256", "sha256": SENTINEL + "a" * 46 + "\n"},
    "sha256_padded": {"kind": "skill_sha256", "sha256": SHA_A + SENTINEL + "\n"},
    "sha256_integer": {"kind": "skill_sha256", "sha256": [SENTINEL, 5]},
    "sha256_null": {"kind": "file_sha256", "sha256": None},
    "name_asset_kind": {"kind": "name", "asset_kind": "mcp-" + SENTINEL, "name": "x"},
    "name_empty": {"kind": "name", "asset_kind": "skill", "name": ""},
    "name_control": {"kind": "name", "asset_kind": "skill", "name": "a\nb" + SENTINEL},
    "name_too_long": {"kind": "name", "asset_kind": "skill", "name": TOO_LONG},
    "publisher_empty": {"kind": "publisher", "origin": ""},
    "signer_not_a_string": {"kind": "signer", "identity": [SENTINEL]},
    "not_an_object": "free-money-" + SENTINEL,
    "an_array": ["skill_sha256", SENTINEL],
    "null": None,
}
# A probe that has no place for the sentinel (an empty text, a null, a missing field): the sibling
# entry in front of it is the only thing that holds it.
NOTHING_TO_HOLD: Final = frozenset(
    {"missing_sha256", "missing_origin", "sha256_null", "name_empty", "publisher_empty", "null"}
)


def test_every_broken_indicator_has_a_probe_that_holds_the_sentinel() -> None:
    assert set(ECHO_PROBES) == {name for name, _ in BROKEN_INDICATORS}
    holding = {name for name, probe in ECHO_PROBES.items() if SENTINEL in json.dumps(probe)}
    assert set(ECHO_PROBES) - holding == NOTHING_TO_HOLD


@pytest.mark.parametrize("list_key", ["approved_indicators", "forbidden_indicators"])
@pytest.mark.parametrize("name", sorted(ECHO_PROBES))
def test_a_broken_indicator_with_the_sentinel_inside_is_not_repeated(
    list_key: str, name: str
) -> None:
    error = refused({list_key: [SIBLING, ECHO_PROBES[name]]})
    assert f"policy {list_key}[1]" in str(error)
    assert_nothing_echoed(error)
