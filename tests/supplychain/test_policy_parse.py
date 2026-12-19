"""S12 step 3: the strict policy loader (yakiire.supplychain.policy, S12 4.2 Policy, D-S12-25).

What is pinned:

- the example document of S12 4.2 loads into the frozen model; an empty document is the default
  policy, whose requirements are the built-in ones (DEFAULT_MIN_PROVENANCE and
  DEFAULT_FEED_MAX_AGE_HOURS);
- an unknown root key (the scanner switches are not policy keys), an unknown indicator kind (ADR's
  mcp_endpoint and package included), an extra indicator field, a bad sha256 (63 or 65 characters,
  upper case, a prefix, not hex), a wrong JSON type, a min_provenance outside 0..3, an unknown tier,
  a bad feed age, a bad fail_on and a bad trusted signer each raise PolicyError that names
  "policy <list>[i]" and never repeats the offending text;
- sixteen hostile texts (byte order mark, duplicate keys, huge integers, NaN, floats, deep nesting,
  a key or a string with a NUL, trailing garbage, a lone surrogate) all end in PolicyError, from
  text and from a file, with nothing of the content in the message, repr or traceback;
- the size and shape caps: over 1 MiB refused before any parsing, nesting over 8 levels refused,
  10,000 indicators accepted and 10,001 refused, strings over 1,024 characters refused;
- reads go through safeio.read_untrusted_text: a symlink, a pipe, a directory, bad UTF-8, a NUL byte
  and an over-large file are PolicyError;
- parse(dump(p)) == p for any policy the loader can produce, and the dump is canonical.
"""

import dataclasses
import json
import os
import traceback
from pathlib import Path
from typing import Any, Final

import pytest
from hypothesis import given, settings

from tests.contracts.helpers_a_probe import loaded_modules
from tests.supplychain.policy_support import (
    SENTINEL,
    SHA_A,
    SHA_B,
    SIGNER_IDENTITY,
    policies,
    spec_document,
)
from yakiire.supplychain import policy as policy_module
from yakiire.supplychain.errors import PolicyError
from yakiire.supplychain.policy import (
    DEFAULT_FEED_MAX_AGE_HOURS,
    DEFAULT_MIN_PROVENANCE,
    FAIL_ON_VALUES,
    MAX_INDICATORS,
    MAX_POLICY_BYTES,
    POLICY_SCHEMA,
    TIERS,
    FeedAge,
    NameIndicator,
    Policy,
    PublisherIndicator,
    SignerIndicator,
    SkillSha256Indicator,
    TrustedSigner,
    dump_policy,
    load_policy,
    parse_policy,
    policy_to_dict,
)

VALID_INDICATOR: Final = {"kind": "skill_sha256", "sha256": SHA_B}
LIST_KEYS: Final = (
    "approved",
    "forbidden",
    "tenant_domains",
    "approved_indicators",
    "forbidden_indicators",
    "trusted_signers",
)


def parse(document: object) -> Policy:
    text = document if isinstance(document, str) else json.dumps(document)
    return parse_policy(text, source="test policy")


def refused(document: object) -> PolicyError:
    with pytest.raises(PolicyError) as caught:
        parse(document)
    return caught.value


def assert_nothing_echoed(error: PolicyError) -> None:
    held = [str(error), repr(error), "".join(traceback.format_exception(error))]
    held.extend(repr(each) for each in error.args)
    assert all(SENTINEL not in text for text in held)


def _signer(**changes: object) -> dict[str, Any]:
    return {**spec_document()["trusted_signers"][0], **changes}


# --- the model ------------------------------------------------------------------------------


def test_the_example_of_the_spec_loads_into_the_model() -> None:
    policy = parse(spec_document())
    assert policy.approved == ("data-analyst@acme",)
    assert policy.forbidden == ("bad-plugin@evil",)
    assert policy.tenant_domains == ("acme.example",)
    assert policy.approved_indicators == (SkillSha256Indicator(SHA_A),)
    assert policy.forbidden_indicators == (
        SkillSha256Indicator(SHA_B),
        NameIndicator("skill", "free-money"),
        PublisherIndicator("evil-market"),
        SignerIndicator(SIGNER_IDENTITY),
    )
    assert policy.min_provenance == (("always-on", 3), ("core", 2), ("domain", 1), ("external", 0))
    assert policy.feed_max_age_hours == FeedAge(warn=24, deny_reviewed_tiers=168)
    assert policy.fail_on == "do-not-install"
    assert policy.trusted_signers == (
        TrustedSigner(
            id="acme-release",
            identity=SIGNER_IDENTITY,
            issuer="https://token.actions.githubusercontent.com",
            max_level=2,
            backend="cosign",
            repo="acme/skills-marketplace",
            source_ref="refs/heads/main",
            bundle_path=".yakiire/index.sigstore.json",
        ),
    )


def test_an_empty_document_is_the_default_policy() -> None:
    assert parse({}) == Policy()
    assert parse({"schema": POLICY_SCHEMA}) == Policy()
    assert parse({"approved": [], "min_provenance": {}, "trusted_signers": []}) == Policy()


def test_the_default_requirements_are_the_built_in_ones() -> None:
    assert DEFAULT_MIN_PROVENANCE == {"always-on": 3, "core": 2, "domain": 1, "external": 0}
    assert FeedAge(warn=24, deny_reviewed_tiers=168) == DEFAULT_FEED_MAX_AGE_HOURS
    assert TIERS == ("always-on", "core", "domain", "external")
    empty = Policy()
    assert {tier: empty.required_provenance(tier) for tier in TIERS} == dict(DEFAULT_MIN_PROVENANCE)
    assert empty.effective_fail_on == "do-not-install"
    assert empty.effective_feed_age == DEFAULT_FEED_MAX_AGE_HOURS


def test_the_default_table_cannot_be_changed() -> None:
    table: Any = DEFAULT_MIN_PROVENANCE
    with pytest.raises(TypeError):
        table["core"] = 0


def test_an_explicit_requirement_replaces_the_default_of_its_tier_only() -> None:
    policy = parse({"min_provenance": {"core": 3, "external": 1}})
    assert policy.required_provenance("core") == 3
    assert policy.required_provenance("external") == 1
    assert policy.required_provenance("always-on") == 3
    assert policy.required_provenance("domain") == 1


@pytest.mark.parametrize("name", ["approved", "min_provenance", "fail_on", "trusted_signers"])
def test_the_policy_is_frozen(name: str) -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(Policy(), name, ())


def test_the_fail_on_values_are_the_ones_of_the_scan_option() -> None:
    from yakiire.security.exit_policy import FailOn

    assert set(FAIL_ON_VALUES) == {each.value for each in FailOn}


def test_the_module_loads_no_engine_module(tmp_path: Path) -> None:
    loaded = loaded_modules("import yakiire.supplychain.policy", cwd=tmp_path)
    engines = {f"yakiire.supplychain.{name}" for name in ("gate", "ledger", "lockfile", "store")}
    assert sorted(loaded & engines) == []


# --- strict key checking --------------------------------------------------------------------


@pytest.mark.parametrize(
    "key", ["scanner", "scanner.approve_without_tty", "mcp_endpoints", "Approved", SENTINEL]
)
def test_an_unknown_root_key_is_refused_and_not_repeated(key: str) -> None:
    error = refused({key: {"skillspector": True}})
    assert str(error).startswith("policy (test policy)")
    assert key not in str(error)
    assert_nothing_echoed(error)


def test_the_scanner_switches_are_not_policy_keys() -> None:
    error = refused({"scanner": {"approve_without_tty": True}})
    assert "scanner" not in str(error)
    assert error.reason == "policy_invalid"
    assert error.exit_code == 2


@pytest.mark.parametrize("schema", ["yakiire.security.policy/2", "", "policy", 1, None, [], {}])
def test_a_schema_that_is_not_the_one_of_this_version_is_refused(schema: object) -> None:
    assert "schema" in str(refused({"schema": schema}))


BROKEN_INDICATORS: Final[list[tuple[str, object]]] = [
    ("adr_mcp_endpoint", {"kind": "mcp_endpoint", "url": "https://x.example"}),
    ("adr_package", {"kind": "package", "name": "left-pad"}),
    ("unknown_kind", {"kind": "nonsense-" + SENTINEL, "sha256": SHA_A}),
    ("kind_not_a_string", {"kind": 7, "sha256": SHA_A}),
    ("no_kind", {"sha256": SHA_A}),
    ("extra_field_skill", {"kind": "skill_sha256", "sha256": SHA_A, SENTINEL: "x"}),
    ("extra_field_file", {"kind": "file_sha256", "sha256": SHA_A, "note": SENTINEL}),
    ("extra_field_name", {"kind": "name", "asset_kind": "skill", "name": "x", "sha256": SHA_A}),
    ("extra_field_publisher", {"kind": "publisher", "origin": "m", "name": "x"}),
    ("extra_field_signer", {"kind": "signer", "identity": "i", "issuer": "x"}),
    ("missing_sha256", {"kind": "skill_sha256"}),
    ("missing_name", {"kind": "name", "asset_kind": "skill"}),
    ("missing_origin", {"kind": "publisher"}),
    ("sha256_63", {"kind": "skill_sha256", "sha256": SHA_A[:63]}),
    ("sha256_65", {"kind": "skill_sha256", "sha256": SHA_A + "a"}),
    ("sha256_uppercase", {"kind": "skill_sha256", "sha256": "A" * 64}),
    ("sha256_prefixed", {"kind": "skill_sha256", "sha256": "sha256:" + SHA_A}),
    ("sha256_not_hex", {"kind": "file_sha256", "sha256": "g" * 64}),
    ("sha256_newline", {"kind": "skill_sha256", "sha256": "a" * 63 + "\n"}),
    ("sha256_padded", {"kind": "skill_sha256", "sha256": SHA_A + "\n"}),
    ("sha256_integer", {"kind": "skill_sha256", "sha256": 5}),
    ("sha256_null", {"kind": "file_sha256", "sha256": None}),
    ("name_asset_kind", {"kind": "name", "asset_kind": "mcp", "name": "x"}),
    ("name_empty", {"kind": "name", "asset_kind": "skill", "name": ""}),
    ("name_control", {"kind": "name", "asset_kind": "skill", "name": "a\nb" + SENTINEL}),
    ("name_too_long", {"kind": "name", "asset_kind": "skill", "name": "x" * 1025}),
    ("publisher_empty", {"kind": "publisher", "origin": ""}),
    ("signer_not_a_string", {"kind": "signer", "identity": 5}),
    ("not_an_object", "free-money-" + SENTINEL),
    ("an_array", ["skill_sha256", SHA_A]),
    ("null", None),
]


@pytest.mark.parametrize("list_key", ["approved_indicators", "forbidden_indicators"])
@pytest.mark.parametrize(
    "broken", [item for _, item in BROKEN_INDICATORS], ids=[name for name, _ in BROKEN_INDICATORS]
)
def test_a_broken_indicator_is_refused_and_named_by_its_place(
    list_key: str, broken: object
) -> None:
    error = refused({list_key: [VALID_INDICATOR, broken]})
    assert f"policy {list_key}[1]" in str(error)
    assert f"{list_key}[0]" not in str(error)
    assert_nothing_echoed(error)


@pytest.mark.parametrize("kind", ["mcp_endpoint", "package"])
def test_the_adr_kinds_that_yakiire_does_not_support_are_named_as_such(kind: str) -> None:
    error = refused({"forbidden_indicators": [{"kind": kind, "value": "x"}]})
    assert kind in str(error)
    assert "policy forbidden_indicators[0]" in str(error)


@pytest.mark.parametrize(
    "indicator",
    [
        {"kind": "skill_sha256", "sha256": SHA_A},
        {"kind": "file_sha256", "sha256": SHA_B},
        {"kind": "name", "asset_kind": "plugin", "name": "x@y"},
        {"kind": "publisher", "origin": "git:github.com/acme/skills"},
        {"kind": "signer", "identity": SIGNER_IDENTITY},
    ],
)
def test_every_indicator_kind_loads(indicator: dict[str, str]) -> None:
    policy = parse({"approved_indicators": [indicator], "forbidden_indicators": [indicator]})
    assert len(policy.approved_indicators) == len(policy.forbidden_indicators) == 1
    assert policy_to_dict(policy)["forbidden_indicators"] == [indicator]


_BAD_TYPES: Final[tuple[object, ...]] = (5, "x", None, True, [], {})
_BAD_FAIL_ON: Final = (*_BAD_TYPES, "SAFE", "CAUTION", "", "caution ", "do_not_install")
WRONG_TYPES: Final[list[tuple[str, object]]] = [
    *((key, bad) for key in LIST_KEYS for bad in _BAD_TYPES if bad != []),
    *(("min_provenance", bad) for bad in _BAD_TYPES if bad != {}),
    *(("feed_max_age_hours", bad) for bad in _BAD_TYPES),
    *(("fail_on", bad) for bad in _BAD_FAIL_ON),
]


@pytest.mark.parametrize(("key", "bad"), WRONG_TYPES)
def test_a_value_of_the_wrong_type_is_refused(key: str, bad: object) -> None:
    error = refused({key: bad})
    assert key in str(error)
    assert_nothing_echoed(error)


@pytest.mark.parametrize(
    ("key", "bad_entry"),
    [
        ("approved", 5),
        ("approved", None),
        ("approved", ""),
        ("approved", "a\nb"),
        ("approved", "a\x1b[31m"),
        ("approved", "a\u202eb"),
        ("approved", "a\u2028b"),
        ("approved", "a\u2029b"),
        ("approved", "a" * 1025),
        ("forbidden", ["x"]),
        ("forbidden", {"id": "x"}),
        ("tenant_domains", "bad_domain!"),
        ("tenant_domains", "-x.example"),
        ("tenant_domains", "x..example"),
        ("tenant_domains", "é.example"),
        ("tenant_domains", "K.example"),
        ("tenant_domains", "a" * 64 + ".example"),
        ("tenant_domains", 5),
    ],
)
def test_a_list_entry_that_is_not_a_plain_string_is_refused(key: str, bad_entry: object) -> None:
    good = "ok.example" if key == "tenant_domains" else "ok@x"
    error = refused({key: [good, bad_entry]})
    assert f"policy {key}[1]" in str(error)


def test_a_domain_is_stored_in_lower_case() -> None:
    assert parse({"tenant_domains": ["Acme.Example"]}).tenant_domains == ("acme.example",)


# --- the numbers ----------------------------------------------------------------------------


@pytest.mark.parametrize("level", [0, 1, 2, 3])
def test_a_level_from_0_to_3_is_accepted(level: int) -> None:
    assert parse({"min_provenance": {"core": level}}).required_provenance("core") == level


@pytest.mark.parametrize("bad", [4, -1, 10**8, True, False, "2", None, [], {}, "3"], ids=repr)
def test_a_level_outside_0_to_3_or_not_a_whole_number_is_refused(bad: object) -> None:
    error = refused({"min_provenance": {"always-on": 3, "core": bad}})
    assert "policy min_provenance.core" in str(error)


@pytest.mark.parametrize("tier", ["extra", "CORE", "core ", "", "always_on", SENTINEL])
def test_an_unknown_tier_is_refused_and_not_repeated(tier: str) -> None:
    error = refused({"min_provenance": {tier: 1}})
    assert "policy min_provenance" in str(error)
    assert_nothing_echoed(error)


@pytest.mark.parametrize(
    "ages",
    [
        {"warn": 24},
        {"deny_reviewed_tiers": 168},
        {},
        {"warn": 0, "deny_reviewed_tiers": 168},
        {"warn": 24, "deny_reviewed_tiers": 0},
        {"warn": -1, "deny_reviewed_tiers": 168},
        {"warn": 169, "deny_reviewed_tiers": 168},
        {"warn": 24, "deny_reviewed_tiers": 10**6},
        {"warn": True, "deny_reviewed_tiers": 168},
        {"warn": "24", "deny_reviewed_tiers": 168},
        {"warn": None, "deny_reviewed_tiers": 168},
        {"warn": 24, "deny_reviewed_tiers": 168, "extra": 1},
    ],
    ids=repr,
)
def test_a_bad_feed_age_is_refused(ages: dict[str, object]) -> None:
    assert "policy feed_max_age_hours" in str(refused({"feed_max_age_hours": ages}))


@pytest.mark.parametrize(
    "ages", [{"warn": 1, "deny_reviewed_tiers": 1}, {"warn": 24, "deny_reviewed_tiers": 8760}]
)
def test_a_feed_age_at_its_limits_is_accepted(ages: dict[str, int]) -> None:
    assert parse({"feed_max_age_hours": ages}).feed_max_age_hours == FeedAge(
        warn=ages["warn"], deny_reviewed_tiers=ages["deny_reviewed_tiers"]
    )


@pytest.mark.parametrize("value", ["caution", "do-not-install"])
def test_fail_on_takes_the_two_values_of_the_scan_option(value: str) -> None:
    assert parse({"fail_on": value}).fail_on == value


# --- trusted signers ------------------------------------------------------------------------


@pytest.mark.parametrize("missing", ["id", "identity", "issuer", "max_level"])
def test_a_signer_without_a_required_field_is_refused(missing: str) -> None:
    signer = _signer()
    del signer[missing]
    assert "policy trusted_signers[0]" in str(refused({"trusted_signers": [signer]}))


@pytest.mark.parametrize(
    "changes",
    [
        {"extra": 1},
        {SENTINEL: 1},
        {"id": "bad id!"},
        {"id": ""},
        {"id": 5},
        {"max_level": 4},
        {"max_level": -1},
        {"max_level": "2"},
        {"max_level": True},
        {"backend": "none"},
        {"backend": "gitsign"},
        {"backend": None},
        {"identity": ""},
        {"identity": 5},
        {"issuer": None},
        {"repo": 5},
        {"signer_workflow": ["x"]},
        {"trusted_root": "a\nb"},
        {"bundle_path": "x" * 1025},
    ],
    ids=repr,
)
def test_a_bad_signer_is_refused_and_named_by_its_place(changes: dict[str, object]) -> None:
    second = {**_signer(id="second"), **changes}
    error = refused({"trusted_signers": [_signer(), second]})
    assert "policy trusted_signers[1]" in str(error)
    assert_nothing_echoed(error)


def test_two_signers_with_the_same_id_are_refused() -> None:
    error = refused({"trusted_signers": [_signer(), _signer()]})
    assert "policy trusted_signers[1].id" in str(error)


def test_a_signer_with_only_the_required_fields_gets_the_defaults() -> None:
    policy = parse(
        {"trusted_signers": [{"id": "s", "identity": "i", "issuer": "u", "max_level": 0}]}
    )
    assert policy.trusted_signers == (
        TrustedSigner(id="s", identity="i", issuer="u", max_level=0, backend="cosign"),
    )


# --- hostile text ---------------------------------------------------------------------------

HOSTILE: Final[dict[str, str]] = {
    "byte_order_mark": "\ufeff" + json.dumps({"approved": [SENTINEL]}),
    "duplicate_root_key": '{"approved": ["' + SENTINEL + '"], "approved": []}',
    "duplicate_nested_key": '{"min_provenance": {"core": 1, "core": 2}, "x": "' + SENTINEL + '"}',
    "huge_int": '{"min_provenance": {"core": ' + "9" * 5000 + '}, "x": "' + SENTINEL + '"}',
    "not_a_number": '{"min_provenance": {"core": NaN}, "x": "' + SENTINEL + '"}',
    "infinity": '{"min_provenance": {"core": -Infinity}}',
    "float": '{"feed_max_age_hours": {"warn": 1.5e3, "deny_reviewed_tiers": 168}}',
    "deep_nesting": "[" * 100_000 + "]" * 100_000,
    "key_with_nul": '{"x\\u0000' + SENTINEL + '": 1}',
    "raw_nul": '{"approved": ["a\x00' + SENTINEL + '"]}',
    "trailing_garbage": "{} " + SENTINEL,
    "lone_surrogate": '{"approved": ["\\ud800' + SENTINEL + '"]}',
    "root_array": json.dumps([SENTINEL]),
    "root_null": "null",
    "empty": "",
    "unterminated": '{"approved": ["' + SENTINEL,
}


def test_there_are_at_least_ten_hostile_files() -> None:
    assert len(HOSTILE) >= 10


@pytest.mark.parametrize("label", sorted(HOSTILE))
def test_a_hostile_text_ends_in_a_policy_error_with_no_content_echoed(label: str) -> None:
    error = refused(HOSTILE[label])
    assert type(error) is PolicyError
    assert_nothing_echoed(error)


@pytest.mark.parametrize("label", sorted(HOSTILE))
def test_a_hostile_file_ends_in_a_policy_error_with_no_content_echoed(
    tmp_path: Path, label: str
) -> None:
    path = tmp_path / "policy.json"
    path.write_bytes(HOSTILE[label].encode("utf-8"))
    with pytest.raises(PolicyError) as caught:
        load_policy(path)
    assert_nothing_echoed(caught.value)


# --- size and shape caps --------------------------------------------------------------------


def test_a_text_over_one_mebibyte_is_refused_before_it_is_parsed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("the text was parsed")

    monkeypatch.setattr(json, "loads", boom)
    assert MAX_POLICY_BYTES == 1 << 20
    for text in ("{}" + " " * MAX_POLICY_BYTES, "é" * (MAX_POLICY_BYTES // 2 + 1)):
        with pytest.raises(PolicyError) as caught:
            parse_policy(text, source="big")
        assert "larger than" in str(caught.value)


def test_a_text_of_exactly_one_mebibyte_is_accepted() -> None:
    text = "{}" + " " * (MAX_POLICY_BYTES - 2)
    assert len(text.encode("utf-8")) == MAX_POLICY_BYTES
    assert parse_policy(text, source="edge") == Policy()


def _nested(levels: int) -> str:
    return '{"approved": ' + "[" * (levels - 1) + "]" * (levels - 1) + "}"


def test_nesting_over_eight_levels_is_refused() -> None:
    assert "nested" in str(refused(_nested(9)))
    assert "nested" not in str(refused(_nested(8)))


def test_ten_thousand_indicators_are_accepted() -> None:
    entries = [{"kind": "skill_sha256", "sha256": f"{n:064x}"} for n in range(MAX_INDICATORS)]
    text = json.dumps({"forbidden_indicators": entries}, separators=(",", ":"))
    assert len(text) < MAX_POLICY_BYTES
    assert len(parse_policy(text, source="many").forbidden_indicators) == MAX_INDICATORS


def test_ten_thousand_and_one_indicators_are_refused_in_total() -> None:
    entries = [{"kind": "skill_sha256", "sha256": f"{n:064x}"} for n in range(MAX_INDICATORS + 1)]
    for document in (
        {"forbidden_indicators": entries},
        {"approved_indicators": entries[:5000], "forbidden_indicators": entries[5000:]},
    ):
        text = json.dumps(document, separators=(",", ":"))
        assert len(text) < MAX_POLICY_BYTES
        with pytest.raises(PolicyError) as caught:
            parse_policy(text, source="many")
        assert "more than" in str(caught.value)


def _indicators_of(count: int) -> str:
    entries = [{"kind": "skill_sha256", "sha256": f"{n:064x}"} for n in range(count)]
    return json.dumps({"forbidden_indicators": entries}, separators=(",", ":"))


def test_the_indicator_cap_is_the_literal_ten_thousand() -> None:
    assert MAX_INDICATORS == 10_000
    assert (
        len(parse_policy(_indicators_of(10_000), source="literal").forbidden_indicators) == 10_000
    )
    with pytest.raises(PolicyError) as caught:
        parse_policy(_indicators_of(10_001), source="literal")
    assert "more than" in str(caught.value)


def _tenant_domain(length: int) -> str:
    labels = ["a" * 63, "b" * 63, "c" * 63, "d" * (length - 3 * 64)]
    domain = ".".join(labels)
    assert len(domain) == length
    return domain


def test_a_tenant_domain_of_253_characters_is_accepted_and_254_is_refused() -> None:
    assert policy_module.MAX_DOMAIN_CHARS == 253
    accepted = _tenant_domain(253)
    assert parse({"tenant_domains": [accepted]}).tenant_domains == (accepted,)
    error = refused({"tenant_domains": ["ok.example", _tenant_domain(254)]})
    assert "policy tenant_domains[1]" in str(error)
    assert "must be 1 to 253 characters long" in str(error)


def test_a_feed_age_of_8760_hours_is_accepted_and_8761_is_refused() -> None:
    assert policy_module.MAX_FEED_HOURS == 8760
    at_limit = {"warn": 8760, "deny_reviewed_tiers": 8760}
    assert parse({"feed_max_age_hours": at_limit}).feed_max_age_hours == FeedAge(
        warn=8760, deny_reviewed_tiers=8760
    )
    for ages, place in (
        ({"warn": 24, "deny_reviewed_tiers": 8761}, "feed_max_age_hours.deny_reviewed_tiers"),
        ({"warn": 8761, "deny_reviewed_tiers": 8761}, "feed_max_age_hours.warn"),
    ):
        error = refused({"feed_max_age_hours": ages})
        assert f"policy {place}" in str(error)
        assert "from 1 to 8760" in str(error)


@pytest.mark.parametrize(
    ("key", "count"), [("approved", 10_001), ("forbidden", 10_001), ("tenant_domains", 1001)]
)
def test_a_list_over_its_cap_is_refused(key: str, count: int) -> None:
    value = [f"a{n}.example" if key == "tenant_domains" else f"a{n}@x" for n in range(count)]
    assert "more than" in str(refused({key: value}))


def test_more_than_sixty_four_signers_are_refused() -> None:
    signers = [_signer(id=f"s{n}") for n in range(65)]
    assert "more than" in str(refused({"trusted_signers": signers}))


def test_the_id_lists_accept_exactly_ten_thousand_entries_and_refuse_one_more() -> None:
    assert policy_module.MAX_CATALOG_IDS == 10_000
    for key in ("approved", "forbidden"):
        ids = [f"a{n}@x" for n in range(10_000)]
        assert getattr(parse({key: ids}), key) == tuple(ids)
        error = refused({key: [*ids, "one-more@x"]})
        assert f"policy {key} " in str(error)
        assert "has more than 10000 entries" in str(error)


def test_tenant_domains_accept_exactly_a_thousand_entries_and_refuse_one_more() -> None:
    assert policy_module.MAX_TENANT_DOMAINS == 1_000
    domains = [f"a{n}.example" for n in range(1_000)]
    assert parse({"tenant_domains": domains}).tenant_domains == tuple(domains)
    error = refused({"tenant_domains": [*domains, "one-more.example"]})
    assert "policy tenant_domains " in str(error)
    assert "has more than 1000 entries" in str(error)


def test_trusted_signers_accept_exactly_sixty_four_entries_and_refuse_one_more() -> None:
    assert policy_module.MAX_TRUSTED_SIGNERS == 64
    signers = [_signer(id=f"s{n}") for n in range(64)]
    assert len(parse({"trusted_signers": signers}).trusted_signers) == 64
    error = refused({"trusted_signers": [*signers, _signer(id="s64")]})
    assert "policy trusted_signers " in str(error)
    assert "has more than 64 entries" in str(error)


def _documents_holding(text: str) -> list[tuple[str, dict[str, Any]]]:
    name_indicator = {"kind": "name", "asset_kind": "skill", "name": text}
    return [
        ("approved[0]", {"approved": [text]}),
        ("forbidden_indicators[0].name", {"forbidden_indicators": [name_indicator]}),
        ("trusted_signers[0].bundle_path", {"trusted_signers": [_signer(bundle_path=text)]}),
    ]


def test_a_string_of_1024_characters_is_accepted_and_1025_is_refused() -> None:
    assert policy_module.MAX_STRING_CHARS == 1_024
    for _place, document in _documents_holding("x" * 1_024):
        assert "x" * 1_024 in dump_policy(parse(document))
    for place, document in _documents_holding("x" * 1_025):
        error = refused(document)
        assert f"policy {place} " in str(error)
        assert "must be 1 to 1024 characters long" in str(error)


# --- a fraction is never read as a whole number ---------------------------------------------
# Where 0 is a valid value, a hook that answered 0 for a float would load a hostile file as a
# silent loosening (the lowest level); the places below accept 0, so only the float hook refuses.

NUMBER_PLACES: Final = ("min_provenance.core", "trusted_signers[0].max_level")
FRACTIONS: Final = ("1.5", "1e400", "0.0", "2.0", "-0.0", "1E2")


def _number_text(place: str, token: str) -> str:
    if place == "min_provenance.core":
        document: dict[str, Any] = {"min_provenance": {"core": "@@"}}
    else:
        document = {"trusted_signers": [_signer(max_level="@@")]}
    return json.dumps(document).replace('"@@"', token)


def test_a_whole_zero_is_valid_in_the_places_the_fraction_tests_aim_at() -> None:
    assert parse(_number_text("min_provenance.core", "0")).min_provenance == (("core", 0),)
    assert (
        parse(_number_text("trusted_signers[0].max_level", "0")).trusted_signers[0].max_level == 0
    )


@pytest.mark.parametrize("token", FRACTIONS)
@pytest.mark.parametrize("place", NUMBER_PLACES)
def test_a_fraction_or_exponent_is_refused_where_zero_would_be_valid(
    place: str, token: str
) -> None:
    error = refused(_number_text(place, token))
    assert type(error) is PolicyError
    assert "only whole numbers are allowed" in str(error)
    assert_nothing_echoed(error)


# --- the file reader ------------------------------------------------------------------------


def test_a_valid_file_loads_like_its_text(tmp_path: Path) -> None:
    path = tmp_path / "security-policy.json"
    path.write_text(json.dumps(spec_document()), encoding="utf-8")
    assert load_policy(path) == parse(spec_document())
    assert load_policy(str(path), source="user policy") == parse(spec_document())


def test_the_file_is_read_through_the_untrusted_reader(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "p.json"
    path.write_text("{}", encoding="utf-8")
    calls: list[int] = []
    real = vars(policy_module)["read_untrusted_text"]

    def spy(target: Path | str, *, max_bytes: int) -> str:
        calls.append(max_bytes)
        text: str = real(target, max_bytes=max_bytes)
        return text

    monkeypatch.setattr(policy_module, "read_untrusted_text", spy)
    load_policy(path)
    assert calls == [MAX_POLICY_BYTES]


def test_a_symlink_a_directory_and_a_missing_file_are_refused(tmp_path: Path) -> None:
    target = tmp_path / "real.json"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    for path in (link, tmp_path, tmp_path / "missing.json"):
        with pytest.raises(PolicyError):
            load_policy(path)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_named_pipe_is_refused_and_does_not_block(tmp_path: Path) -> None:
    pipe = tmp_path / "pipe.json"
    os.mkfifo(pipe)
    with pytest.raises(PolicyError):
        load_policy(pipe)


@pytest.mark.parametrize("data", [b"{}\x00", b"\xff\xfe{}", b"\xc3\x28"])
def test_bad_bytes_are_refused(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "p.json"
    path.write_bytes(data)
    with pytest.raises(PolicyError):
        load_policy(path)


def test_a_file_over_one_mebibyte_is_refused_and_one_of_that_size_is_read(tmp_path: Path) -> None:
    path = tmp_path / "p.json"
    path.write_bytes(b"{}" + b" " * (MAX_POLICY_BYTES - 2))
    assert load_policy(path) == Policy()
    path.write_bytes(b"{}" + b" " * (MAX_POLICY_BYTES - 1))
    with pytest.raises(PolicyError) as caught:
        load_policy(path)
    assert "larger than" in str(caught.value)


# --- the dump -------------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(policies())
def test_parse_of_dump_is_the_policy(policy: Policy) -> None:
    assert parse_policy(dump_policy(policy), source="round trip") == policy


@settings(max_examples=100, deadline=None)
@given(policies())
def test_the_dump_is_canonical(policy: Policy) -> None:
    text = dump_policy(policy)
    assert dump_policy(parse_policy(text, source="round trip")) == text
    assert json.loads(text) == policy_to_dict(policy)
    assert text == json.dumps(
        json.loads(text), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def test_the_dump_leaves_out_what_the_policy_does_not_set() -> None:
    assert policy_to_dict(Policy()) == {"schema": POLICY_SCHEMA}
    assert set(policy_to_dict(parse(spec_document()))) == set(spec_document())
