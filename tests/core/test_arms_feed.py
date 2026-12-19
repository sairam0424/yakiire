"""core.arms.parse_feed: the whole-file checks of the experiment feed (S03 5.8a, AT-S03-31 parse).

The per-experiment checks (hash mismatch, stale control, unknown skill, the install gate) belong to
step 14 and are not tested here. The size cap is written as 256 * 1024 on purpose, not read from
the module.
"""

import dataclasses
from collections.abc import Callable
from typing import Final

import pytest

from tests.install.support import pure_arms as feed
from yakiire.core.arms import ExperimentFeed, FeedExperiment, FeedRejected, parse_feed
from yakiire.core.errors import YakiireError

LOOSE_PARSE: Final[Callable[..., object]] = parse_feed
MAX_BYTES: Final = 256 * 1024
TOP_KEYS: Final = ("schema", "marketplace", "serial", "generated_at", "experiments")
ENTRY_KEYS: Final = (
    "exp_id", "skill_key", "kind", "state", "step_idx", "weight_bp",
    "control_hash", "candidate_hash", "path",
)  # fmt: skip


def parse(raw: bytes, *, marketplace: str = "acme", min_serial: int = 6) -> ExperimentFeed:
    return parse_feed(raw, marketplace=marketplace, min_serial=min_serial)


def reject(raw: bytes, *, marketplace: str = "acme", min_serial: int = 6) -> FeedRejected:
    with pytest.raises(FeedRejected) as caught:
        parse(raw, marketplace=marketplace, min_serial=min_serial)
    return caught.value


def entry_feed(**changes: object) -> bytes:
    return feed.render(feed.doc(experiments=[feed.entry(**changes)]))


def padded(size: int) -> bytes:
    body = feed.t28_feed()
    return body + b" " * (size - len(body))


# --- AT-S03-31, parse side: (a) (b) (c) (g) ------------------------------------------------------


def test_at_s03_31_parse_a_the_t28_feed_is_accepted_with_both_experiments_and_bare_hashes() -> None:
    parsed = parse(feed.t28_feed())
    assert (parsed.marketplace, parsed.serial) == ("acme", 7)
    assert parsed.experiments == (
        FeedExperiment(
            exp_id="01JEXP", skill_key="slugify", kind="ab", state="running", step_idx=0,
            weight_bp=5000, control_hash=feed.CONTROL, candidate_hash=feed.CANDIDATE,
            path="trees/01JEXP/slugify",
        ),
        FeedExperiment(
            exp_id="01JEXQ", skill_key="pr-review", kind="canary", state="held", step_idx=1,
            weight_bp=2500, control_hash=feed.PR_CONTROL, candidate_hash=feed.PR_CANDIDATE,
            path="trees/01JEXQ/pr-review",
        ),
    )  # fmt: skip


def test_at_s03_31_parse_b_serial_5_against_a_stored_serial_7_is_a_serial_rollback() -> None:
    error = reject(feed.t28_feed(serial=5), min_serial=7)
    assert error.reason == "serial_rollback"


@pytest.mark.parametrize(("serial", "stored"), [(6, 7), (0, 1), (99, 100)])
def test_at_s03_31_parse_b_a_serial_one_below_the_stored_one_is_a_rollback_too(
    serial: int, stored: int
) -> None:
    assert reject(feed.t28_feed(serial=serial), min_serial=stored).reason == "serial_rollback"


@pytest.mark.parametrize(("serial", "stored"), [(7, 7), (8, 7), (7, 0), (0, 0), (10**9, 7)])
def test_at_s03_31_parse_c_an_equal_or_greater_serial_is_accepted(serial: int, stored: int) -> None:
    assert parse(feed.t28_feed(serial=serial), min_serial=stored).serial == serial


G_CASES: Final[dict[str, tuple[bytes, str]]] = {
    "an extra top-level key": (
        feed.render({**feed.doc(), "extra": 1}),
        "schema_invalid:unknown_or_missing_key",
    ),
    "weight_bp 10001": (entry_feed(weight_bp=10_001), "schema_invalid:weight"),
    "marketplace evil": (
        feed.render(feed.doc(marketplace="evil")),
        "schema_invalid:schema_or_marketplace",
    ),
    "path ../release/slugify": (entry_feed(path="../release/slugify"), "schema_invalid:path"),
    "two entries for slugify": (
        feed.render(feed.doc(experiments=[feed.entry(), feed.entry(exp_id="01JEXZ")])),
        "schema_invalid:duplicate_skill",
    ),
}


@pytest.mark.parametrize(("raw", "reason"), list(G_CASES.values()), ids=list(G_CASES))
def test_at_s03_31_parse_g_each_hostile_feed_is_rejected_whole_with_its_reason(
    raw: bytes, reason: str
) -> None:
    assert reject(raw).reason == reason


# --- size and syntax -----------------------------------------------------------------------------


def test_a_feed_of_exactly_256_kib_is_read_and_one_byte_more_is_too_large() -> None:
    assert parse(padded(MAX_BYTES)).serial == 7
    assert reject(padded(MAX_BYTES + 1)).reason == "too_large"


def test_the_size_check_comes_before_any_parsing() -> None:
    assert reject(b"x" * (MAX_BYTES + 1)).reason == "too_large"


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"{",
        b"not json",
        b"\xff\xfe",
        b"\xef\xbb\xbf" + feed.t28_feed(),
        feed.t28_feed().decode().encode("utf-16"),
        b'{"serial": NaN}',
        b'{"serial": Infinity}',
        b'{"serial": -Infinity}',
        b"[" * 50_000,
        b"9" * 5_000,
    ],
    ids=[
        "empty",
        "open",
        "text",
        "bad-utf8",
        "bom",
        "utf-16",
        "NaN",
        "Inf",
        "-Inf",
        "deep",
        "bigint",
    ],
)
def test_text_that_is_not_one_utf8_json_document_is_invalid_json(raw: bytes) -> None:
    assert reject(raw).reason == "schema_invalid:invalid_json"


@pytest.mark.parametrize("hostile", [b"\xff", b"\xc3(", b"\xc0\x80", b"\xe2\x82"])
@pytest.mark.parametrize("where", ["value", "key"])
def test_a_byte_that_is_not_utf8_inside_a_string_of_valid_json_is_invalid_json(
    where: str, hostile: bytes
) -> None:
    """The bytes are broken only inside a string, so the JSON text around them stays well formed.

    A decoder that replaced the bad byte would read a valid document: the value case would give an
    accepted feed and the key case would give `unknown_or_missing_key` instead of `invalid_json`.
    """
    body = feed.t28_feed()
    stamp, key = feed.GENERATED_AT.encode(), b'"serial"'
    broken = (
        body.replace(stamp, stamp[:10] + hostile + stamp[10:])
        if where == "value"
        else body.replace(key, key[:4] + hostile + key[4:])
    )
    assert broken != body
    assert reject(broken).reason == "schema_invalid:invalid_json"


def test_a_key_given_twice_in_one_object_is_refused_in_the_top_level_and_in_an_entry() -> None:
    top = feed.t28_feed().decode().replace('"serial": 7\n', '"serial": 7,\n  "serial": 9\n')
    inner = (
        feed.t28_feed()
        .decode()
        .replace('"state": "running",', '"state": "running", "state": "held",', 1)
    )
    assert reject(top.encode()).reason == "schema_invalid:duplicate_key"
    assert reject(inner.encode()).reason == "schema_invalid:duplicate_key"


@pytest.mark.parametrize("raw", [b"[]", b"null", b'"x"', b"1", b"true"])
def test_a_document_that_is_not_an_object_is_a_type_error(raw: bytes) -> None:
    assert reject(raw).reason == "schema_invalid:type"


# --- keys at every level -------------------------------------------------------------------------


def test_an_empty_object_misses_every_key() -> None:
    assert reject(b"{}").reason == "schema_invalid:unknown_or_missing_key"


@pytest.mark.parametrize("key", TOP_KEYS)
def test_a_missing_top_level_key_rejects_the_file(key: str) -> None:
    document = feed.doc()
    del document[key]
    assert reject(feed.render(document)).reason == "schema_invalid:unknown_or_missing_key"


@pytest.mark.parametrize("key", ENTRY_KEYS)
def test_a_missing_key_of_an_entry_rejects_the_file(key: str) -> None:
    broken = feed.entry()
    del broken[key]
    error = reject(feed.render(feed.doc(experiments=[broken])))
    assert error.reason == "schema_invalid:unknown_or_missing_key"


@pytest.mark.parametrize("extra", ["variants", "weight", "Path", "", "user_ref"])
def test_an_unknown_key_of_an_entry_rejects_the_file(extra: str) -> None:
    error = reject(entry_feed(**{extra: []}))
    assert error.reason == "schema_invalid:unknown_or_missing_key"


def test_the_second_entry_is_named_by_its_index_in_the_error() -> None:
    raw = feed.render(feed.doc(experiments=[feed.entry(), feed.pr_entry(weight_bp=-1)]))
    error = reject(raw)
    assert (error.reason, error.where) == ("schema_invalid:weight", "experiments[1]")


@pytest.mark.parametrize("entries", [{}, None, "x", 3])
def test_experiments_that_is_not_a_list_is_a_type_error(entries: object) -> None:
    assert (
        reject(feed.render({**feed.doc(), "experiments": entries})).reason == "schema_invalid:type"
    )


@pytest.mark.parametrize("item", [1, [], None, "x"])
def test_an_entry_that_is_not_an_object_is_a_type_error(item: object) -> None:
    raw = feed.render({**feed.doc(), "experiments": [item]})
    assert reject(raw).reason == "schema_invalid:type"


# --- schema, marketplace, serial -----------------------------------------------------------------


@pytest.mark.parametrize(
    "schema", ["yakiire.market.experiments/2", "", "yakiire.market.experiments", None, 1]
)
def test_a_schema_other_than_the_one_this_reader_knows_is_refused(schema: object) -> None:
    assert (
        reject(feed.render(feed.doc(schema=schema))).reason
        == "schema_invalid:schema_or_marketplace"
    )


@pytest.mark.parametrize("name", ["evil", "ACME", "acme ", "", None, ["acme"]])
def test_a_marketplace_that_differs_from_the_configured_one_is_refused(name: object) -> None:
    assert (
        reject(feed.render(feed.doc(marketplace=name))).reason
        == "schema_invalid:schema_or_marketplace"
    )


def test_the_configured_marketplace_is_the_one_asked_for_not_a_fixed_name() -> None:
    assert (
        parse(feed.render(feed.doc(marketplace="labs")), marketplace="labs").marketplace == "labs"
    )
    assert (
        reject(feed.t28_feed(), marketplace="labs").reason == "schema_invalid:schema_or_marketplace"
    )


@pytest.mark.parametrize("serial", [-1, 2**53, 7.0, "7", True, None, [7]])
def test_a_serial_that_is_not_a_small_non_negative_integer_is_refused(serial: object) -> None:
    assert (
        reject(feed.render(feed.doc(serial=serial)), min_serial=0).reason == "schema_invalid:serial"
    )


@pytest.mark.parametrize("serial", [0, 2**53 - 1])
def test_the_smallest_and_the_largest_serial_are_accepted(serial: int) -> None:
    assert parse(feed.render(feed.doc(serial=serial)), min_serial=0).serial == serial


@pytest.mark.parametrize("stamp", [None, 5, "", "x" * 65, ["2026"]])
def test_generated_at_must_be_a_short_text(stamp: object) -> None:
    assert reject(feed.render(feed.doc(generated_at=stamp))).reason == "schema_invalid:generated_at"


# --- values of an entry --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "weight", [-1, 10_001, 5000.5, 5000.0, "5000", True, False, None, [5000], 10**30]
)
def test_a_weight_outside_zero_to_ten_thousand_or_not_an_integer_is_refused(weight: object) -> None:
    assert reject(entry_feed(weight_bp=weight)).reason == "schema_invalid:weight"


@pytest.mark.parametrize("weight", [0, 1, 9999, 10_000])
def test_the_weights_zero_and_ten_thousand_and_those_between_are_accepted(weight: int) -> None:
    assert parse(entry_feed(weight_bp=weight)).experiments[0].weight_bp == weight


@pytest.mark.parametrize("step", [-1, 1_000_001, 1.0, "0", True, None])
def test_a_step_index_that_is_not_a_small_non_negative_integer_is_refused(step: object) -> None:
    assert reject(entry_feed(step_idx=step)).reason == "schema_invalid:step_idx"


@pytest.mark.parametrize("step", [0, 1_000_000])
def test_the_smallest_and_the_largest_step_index_are_accepted(step: int) -> None:
    assert parse(entry_feed(step_idx=step)).experiments[0].step_idx == step


@pytest.mark.parametrize("kind", ["AB", "ab ", "", "canary2", None, 1, ["ab"], "rolled_back"])
def test_a_kind_outside_canary_and_ab_is_refused(kind: object) -> None:
    assert reject(entry_feed(kind=kind)).reason == "schema_invalid:enum"


@pytest.mark.parametrize(
    "state", ["rolled_back", "draft", "concluded", "Running", "", None, 3, ["running"]]
)
def test_a_state_outside_the_four_published_ones_is_refused(state: object) -> None:
    assert reject(entry_feed(state=state)).reason == "schema_invalid:enum"


@pytest.mark.parametrize("kind", ["canary", "ab"])
@pytest.mark.parametrize("state", ["running", "held", "invalid_srm", "promoted"])
def test_every_published_kind_and_state_is_accepted(kind: str, state: str) -> None:
    parsed = parse(entry_feed(kind=kind, state=state)).experiments[0]
    assert (parsed.kind, parsed.state) == (kind, state)


HEX: Final = feed.CONTROL
BAD_HASHES: Final = [
    HEX,
    "sha256:" + HEX.upper(),
    "sha256:" + HEX[:63],
    "sha256:" + HEX + "0",
    "SHA256:" + HEX,
    "sha256: " + HEX,
    "sha256:" + HEX + "\n",
    "sha256:g" + HEX[1:],
    "sha256:",
    "",
    None,
    5,
    "sha512:" + HEX,
    " sha256:" + HEX,
    "sha256:sha256:" + HEX,
]


@pytest.mark.parametrize("field", ["control_hash", "candidate_hash"])
@pytest.mark.parametrize("value", BAD_HASHES)
def test_a_hash_that_is_not_sha256_colon_and_64_lowercase_hex_is_refused(
    field: str, value: object
) -> None:
    assert reject(entry_feed(**{field: value})).reason == "schema_invalid:hash"


def test_the_sha256_prefix_is_stripped_from_both_hashes() -> None:
    parsed = parse(entry_feed()).experiments[0]
    assert (parsed.control_hash, parsed.candidate_hash) == (feed.CONTROL, feed.CANDIDATE)
    assert "sha256:" not in parsed.control_hash + parsed.candidate_hash


BAD_PATHS: Final = [
    "/etc/passwd", "../release/slugify", "trees/../x", "trees/x/..", "a..b", "trees//x",
    "trees/x/", "./x", "trees/./x", "trees\\x", "C:/x", "", None, 5, "trees/ x", "trees/é",
    "trees/x\n", "trees/x\x00", "x" * 300, "/", ".", "..",
]  # fmt: skip


@pytest.mark.parametrize("path", BAD_PATHS)
def test_a_path_that_is_absolute_holds_dots_dots_or_odd_characters_is_refused(path: object) -> None:
    assert reject(entry_feed(path=path)).reason == "schema_invalid:path"


@pytest.mark.parametrize("path", ["trees/01JEXP/slugify", "trees/a/b.c_d-e", "x", "a.b/c"])
def test_a_relative_path_of_plain_names_is_accepted(path: str) -> None:
    assert parse(entry_feed(path=path)).experiments[0].path == path


MAX_PATH: Final = 256  # written as a number on purpose, not read from the module


@pytest.mark.parametrize("path", ["a" * MAX_PATH, "a" * 127 + "/" + "a" * 128])
def test_a_path_of_exactly_256_characters_is_accepted(path: str) -> None:
    assert len(path) == MAX_PATH
    assert parse(entry_feed(path=path)).experiments[0].path == path


@pytest.mark.parametrize("path", ["a" * (MAX_PATH + 1), "a" * 128 + "/" + "a" * 128])
def test_a_path_of_one_character_more_than_256_is_refused(path: str) -> None:
    assert len(path) == MAX_PATH + 1
    assert reject(entry_feed(path=path)).reason == "schema_invalid:path"


@pytest.mark.parametrize("value", ["", "a b", "a:b", "../x", "x\n", "x" * 65, None, 5, "-x", ".x"])
def test_an_experiment_id_outside_the_safe_pattern_is_refused(value: object) -> None:
    assert reject(entry_feed(exp_id=value)).reason == "schema_invalid:exp_id"


@pytest.mark.parametrize("value", ["01JEXP", "A", "a.b_c-d", "x" * 64])
def test_an_experiment_id_of_the_safe_pattern_is_accepted(value: str) -> None:
    assert parse(entry_feed(exp_id=value)).experiments[0].exp_id == value


@pytest.mark.parametrize("value", ["", "a b", "x\n", "x" * 129, None, "-x", "a/b", 7])
def test_a_skill_key_outside_the_safe_pattern_is_refused(value: object) -> None:
    assert reject(entry_feed(skill_key=value)).reason == "schema_invalid:skill_key"


@pytest.mark.parametrize("value", ["slugify", "plugin:skill", "Pr-Review", "a.b"])
def test_a_skill_key_of_the_safe_pattern_is_accepted(value: str) -> None:
    assert parse(entry_feed(skill_key=value)).experiments[0].skill_key == value


def test_an_empty_experiment_list_is_a_feed_with_no_experiment() -> None:
    parsed = parse(feed.render(feed.doc(experiments=[])))
    assert parsed == ExperimentFeed(marketplace="acme", serial=7, experiments=())


def test_two_skills_that_differ_only_in_case_are_two_skills() -> None:
    raw = feed.render(
        feed.doc(experiments=[feed.entry(), feed.entry(exp_id="01JEXZ", skill_key="Slugify")])
    )
    assert len(parse(raw).experiments) == 2


def test_the_same_skill_in_two_entries_is_refused_even_with_two_experiment_ids() -> None:
    raw = feed.render(feed.doc(experiments=[feed.pr_entry(), feed.pr_entry(exp_id="01JEXY")]))
    assert reject(raw).reason == "schema_invalid:duplicate_skill"


# --- the order of the checks (the spec lists them in this order) ---------------------------------


def test_the_syntax_check_comes_before_the_key_check() -> None:
    assert reject(b'{"extra": 1,}').reason == "schema_invalid:invalid_json"


def test_the_key_check_comes_before_the_schema_and_marketplace_check() -> None:
    raw = feed.render({**feed.doc(marketplace="evil"), "extra": 1})
    assert reject(raw).reason == "schema_invalid:unknown_or_missing_key"


def test_the_marketplace_check_comes_before_the_rollback_check() -> None:
    raw = feed.render(feed.doc(marketplace="evil", serial=5))
    assert reject(raw, min_serial=7).reason == "schema_invalid:schema_or_marketplace"


def test_the_rollback_check_comes_before_the_values_of_the_entries() -> None:
    raw = feed.render(feed.doc(serial=5, experiments=[feed.entry(weight_bp=10_001)]))
    assert reject(raw, min_serial=7).reason == "serial_rollback"


def test_the_values_of_the_entries_come_before_the_duplicate_check() -> None:
    raw = feed.render(feed.doc(experiments=[feed.entry(), feed.entry(weight_bp=-1)]))
    assert reject(raw).reason == "schema_invalid:weight"


# One entry with two faults gives the reason of the check that runs first: the order the module
# documents is weight, then the enums, then the hashes, then the path (S03 5.8a lists the same).
BAD_WEIGHT: Final = {"weight_bp": 10_001}
BAD_KIND: Final = {"kind": "zzz"}
BAD_STATE: Final = {"state": "zzz"}
BAD_HASH: Final = {"control_hash": "sha256:nope"}
BAD_PATH: Final = {"path": "/etc/passwd"}
TWO_FAULTS: Final = {
    "weight-before-kind": ({**BAD_KIND, **BAD_WEIGHT}, "weight"),
    "weight-before-state": ({**BAD_STATE, **BAD_WEIGHT}, "weight"),
    "weight-before-hash": ({**BAD_HASH, **BAD_WEIGHT}, "weight"),
    "weight-before-path": ({**BAD_PATH, **BAD_WEIGHT}, "weight"),
    "kind-before-hash": ({**BAD_HASH, **BAD_KIND}, "enum"),
    "state-before-hash": ({**BAD_HASH, **BAD_STATE}, "enum"),
    "kind-before-path": ({**BAD_PATH, **BAD_KIND}, "enum"),
    "state-before-path": ({**BAD_PATH, **BAD_STATE}, "enum"),
    "hash-before-path": ({**BAD_PATH, **BAD_HASH}, "hash"),
}


@pytest.mark.parametrize(("changes", "reason"), list(TWO_FAULTS.values()), ids=list(TWO_FAULTS))
def test_an_entry_with_two_faults_is_refused_for_the_check_that_runs_first(
    changes: dict[str, object], reason: str
) -> None:
    error = reject(entry_feed(**changes))
    assert (error.reason, error.where) == (f"schema_invalid:{reason}", "experiments[0]")


# --- the error and the arguments -----------------------------------------------------------------


def test_the_rejection_is_a_yakiire_error_that_carries_its_reason_in_its_text() -> None:
    error = reject(feed.t28_feed(serial=1), min_serial=2)
    assert isinstance(error, YakiireError)
    assert error.reason == "serial_rollback"
    assert "serial_rollback" in str(error)


def test_the_error_text_never_echoes_what_the_hostile_feed_said() -> None:
    hostile = "evil\x1b[31mred"
    error = reject(feed.render({**feed.doc(), hostile: 1}))
    assert "evil" not in str(error) and "\x1b" not in str(error)
    error = reject(entry_feed(path="../../etc/passwd"))
    assert "etc" not in str(error)


def test_the_parse_does_not_change_its_input_and_gives_the_same_value_twice() -> None:
    raw = feed.t28_feed()
    assert parse(raw) == parse(raw)
    assert raw == feed.t28_feed()


def test_the_parsed_feed_is_a_tuple_of_frozen_experiments() -> None:
    parsed = parse(feed.t28_feed())
    assert isinstance(parsed.experiments, tuple)
    assert all(dataclasses.is_dataclass(e) for e in parsed.experiments)


@pytest.mark.parametrize("raw", ["{}", None, bytearray(b"{}"), 5])
def test_a_feed_that_is_not_bytes_is_a_type_error_not_a_rejection(raw: object) -> None:
    with pytest.raises(TypeError):
        LOOSE_PARSE(raw, marketplace="acme", min_serial=0)


@pytest.mark.parametrize("stored", [-1, True])
def test_a_stored_serial_that_is_negative_or_a_boolean_is_refused(stored: int) -> None:
    with pytest.raises((TypeError, ValueError)):
        parse(feed.t28_feed(), min_serial=stored)
