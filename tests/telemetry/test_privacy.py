"""The name guard and the allowlist and denylist of the emitter."""

import hashlib

import pytest

from yakiire.telemetry import privacy


@pytest.mark.parametrize(
    "name",
    ["probe-skill", "a", "A1", "my.skill_v2", "plugin:skill", "probe-plug:plug-skill", "x" * 64],
)
def test_valid_names_pass_through(name: str) -> None:
    assert privacy.safe_name(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "",
        "x y; rm",  # whitespace and shell metacharacters
        "-leading-dash",
        ".hidden",
        "a:b:c",  # one colon at most
        ":skill",
        "plugin:",
        "x" * 65,  # one character over the part cap
        "abc\n",  # a trailing newline must not slip through
        "naïve",
        "a/b",
    ],
)
def test_invalid_names_become_a_short_hash(name: str) -> None:
    out = privacy.safe_name(name)
    assert out == "invalid:" + hashlib.sha256(name.encode()).hexdigest()[:12]
    assert len(out) == len("invalid:") + 12
    # Note: the spec's placeholder is itself a valid `plugin:skill` name, so a real skill called
    # `invalid:<12 hex>` cannot be told apart from a hashed one (KNOWN-SPEC-DEFECTS item 11).


@pytest.mark.parametrize("value", [None, 5, 3.2, ["a"], {"a": 1}, True])
def test_non_strings_are_hashed_never_stored(value: object) -> None:
    out = privacy.safe_name(value)
    assert out.startswith("invalid:")
    assert len(out) == len("invalid:") + 12


def test_the_hash_is_stable_so_the_same_bad_name_groups_together() -> None:
    assert privacy.safe_name("x y; rm") == privacy.safe_name("x y; rm")
    assert privacy.safe_name("x y; rm") != privacy.safe_name("x y; rm -rf")


def test_allowlist_and_denylist_are_disjoint() -> None:
    assert not privacy.DENYLIST & set(privacy.ENVELOPE_FIELDS)


def test_the_allowlist_has_no_duplicates() -> None:
    assert len(privacy.ENVELOPE_FIELDS) == len(set(privacy.ENVELOPE_FIELDS))


def test_every_text_bearing_hook_field_is_denied() -> None:
    """S05 2.1 lists the fields that carry user text; each must be on the denylist."""
    for field in (
        "prompt",
        "command_args",
        "tool_input",
        "tool_response",
        "last_assistant_message",
    ):
        assert field in privacy.DENYLIST
    for field in ("compact_summary", "transcript_path", "cwd"):
        assert field in privacy.DENYLIST


@pytest.mark.parametrize(
    "value", ["toolu_bdrk_01YWvH4N", "391f3fdd-ec91-41a6", "claude-code", "a:b/c[1m]"]
)
def test_clean_token_accepts_identifier_like_strings(value: str) -> None:
    assert privacy.clean_token(value) == value


@pytest.mark.parametrize(
    "value", ["", "has space", "semi;colon", "new\nline", "x" * 200, None, 7, "quote'"]
)
def test_clean_token_rejects_everything_else(value: object) -> None:
    assert privacy.clean_token(value) is None


def test_clean_token_honours_its_length_cap() -> None:
    assert privacy.clean_token("x" * 10, max_len=10) == "x" * 10
    assert privacy.clean_token("x" * 11, max_len=10) is None


def test_sha256_hex_check() -> None:
    assert privacy.is_sha256_hex("a" * 64)
    assert not privacy.is_sha256_hex("A" * 64)  # lowercase only
    assert not privacy.is_sha256_hex("a" * 63)
    assert not privacy.is_sha256_hex("g" * 64)
    assert not privacy.is_sha256_hex(None)


@pytest.mark.parametrize(
    ("environ", "reason"),
    [
        ({"DO_NOT_TRACK": "1"}, "DO_NOT_TRACK=1"),
        ({"YAKIIRE_TELEMETRY": "off"}, "YAKIIRE_TELEMETRY=off"),
        ({"DO_NOT_TRACK": "1", "YAKIIRE_TELEMETRY": "off"}, "DO_NOT_TRACK=1"),
        ({}, None),
        ({"DO_NOT_TRACK": "0"}, None),
        ({"DO_NOT_TRACK": "true"}, None),
        ({"YAKIIRE_TELEMETRY": "on"}, None),
    ],
)
def test_opt_out_reason_names_the_variable_that_silences_collection(
    environ: dict[str, str], reason: str | None
) -> None:
    """One definition, used by the emitter to stay silent and by `status` to say so."""
    assert privacy.opt_out_reason(environ) == reason


@pytest.mark.parametrize(
    ("sent", "expected"),
    [
        ("loop", "loop"),
        ("/loop", "loop"),
        (" loop ", "loop"),
        (" /loop\n", "loop"),
        ("plug:thing", "plug:thing"),
    ],
)
def test_a_skill_name_sent_by_the_model_is_read_the_way_a_user_types_it(
    sent: str, expected: str
) -> None:
    assert privacy.skill_name_from_input(sent) == expected


@pytest.mark.parametrize("sent", ["//loop", "/", "", "a b", "x" * 200, None, 5, ["loop"]])
def test_other_skill_names_from_the_model_are_still_hashed(sent: object) -> None:
    assert privacy.skill_name_from_input(sent).startswith("invalid:")
