"""core.arms: properties of the arm formula and of parse_feed over generated feeds and bytes."""

import json
import re
from typing import Final

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.install.support import pure_arms as feed
from yakiire.core.arms import (
    ExperimentFeed,
    FeedExperiment,
    FeedRejected,
    arm_subject,
    assign_arm,
    parse_feed,
    resolve_arm,
)

PROPERTY: Final = settings(
    max_examples=200,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
STATES: Final = ("running", "held", "invalid_srm", "promoted")
KINDS: Final = ("canary", "ab")
TOP_KEYS: Final = ("schema", "marketplace", "serial", "generated_at", "experiments")
ENTRY_KEYS: Final = (
    "exp_id", "skill_key", "kind", "state", "step_idx", "weight_bp",
    "control_hash", "candidate_hash", "path",
)  # fmt: skip

EXP_IDS: Final = st.from_regex(r"[A-Z0-9]{6,26}", fullmatch=True)
USER_REFS: Final = st.text(min_size=1, max_size=40)
WEIGHTS: Final = st.integers(0, 10_000)
SKILLS: Final = st.from_regex(r"[a-z][a-z0-9-]{0,20}", fullmatch=True)
HEX64: Final = st.text(alphabet="0123456789abcdef", min_size=64, max_size=64)
JSON_VALUES: Final = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(-(10**6), 10**6)
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=20),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=12), children, max_size=4)
    ),
    max_leaves=12,
)


@st.composite
def entries(draw: st.DrawFn) -> list[dict[str, object]]:
    skills = draw(st.lists(SKILLS, max_size=6, unique=True))
    found: list[dict[str, object]] = []
    for skill in skills:
        exp_id = draw(EXP_IDS)
        found.append(
            feed.entry(
                exp_id=exp_id,
                skill_key=skill,
                kind=draw(st.sampled_from(KINDS)),
                state=draw(st.sampled_from(STATES)),
                step_idx=draw(st.integers(0, 50)),
                weight_bp=draw(WEIGHTS),
                control_hash=feed.PREFIX + draw(HEX64),
                candidate_hash=feed.PREFIX + draw(HEX64),
                path=f"trees/{exp_id}/{skill}",
            )
        )
    return found


def expected(entry: dict[str, object]) -> FeedExperiment:
    control, candidate = str(entry["control_hash"]), str(entry["candidate_hash"])
    return FeedExperiment(
        exp_id=str(entry["exp_id"]),
        skill_key=str(entry["skill_key"]),
        kind="ab" if entry["kind"] == "ab" else "canary",
        state=next(s for s in STATES if s == entry["state"]),
        step_idx=int(str(entry["step_idx"])),
        weight_bp=int(str(entry["weight_bp"])),
        control_hash=control.removeprefix(feed.PREFIX),
        candidate_hash=candidate.removeprefix(feed.PREFIX),
        path=str(entry["path"]),
    )


def assert_well_formed(parsed: ExperimentFeed) -> None:
    skills = [e.skill_key for e in parsed.experiments]
    assert len(skills) == len(set(skills))
    for e in parsed.experiments:
        assert 0 <= e.weight_bp <= 10_000
        assert re.fullmatch(r"[0-9a-f]{64}", e.control_hash)
        assert re.fullmatch(r"[0-9a-f]{64}", e.candidate_hash)
        assert ".." not in e.path and not e.path.startswith("/")
        assert e.kind in KINDS and e.state in STATES


# --- the formula ---------------------------------------------------------------------------------


@PROPERTY
@given(exp_id=EXP_IDS, user=USER_REFS, weight=WEIGHTS)
def test_the_arm_is_the_reference_formula_for_any_experiment_user_and_weight(
    exp_id: str, user: str, weight: int
) -> None:
    bucket = feed.reference_bucket(exp_id, user)
    assert assign_arm(exp_id, user, weight) == (
        "candidate" if bucket < weight else "control",
        bucket,
    )
    assert 0 <= bucket < 10_000


@PROPERTY
@given(exp_id=EXP_IDS, user=USER_REFS, low=WEIGHTS, high=WEIGHTS)
def test_a_user_in_the_candidate_at_a_weight_stays_there_at_every_greater_weight(
    exp_id: str, user: str, low: int, high: int
) -> None:
    low, high = min(low, high), max(low, high)
    if assign_arm(exp_id, user, low)[0] == "candidate":
        assert assign_arm(exp_id, user, high)[0] == "candidate"
    assert assign_arm(exp_id, user, low)[1] == assign_arm(exp_id, user, high)[1]


@PROPERTY
@given(exp_id=EXP_IDS, user=USER_REFS, weight=WEIGHTS)
def test_asking_twice_gives_the_same_answer(exp_id: str, user: str, weight: int) -> None:
    assert assign_arm(exp_id, user, weight) == assign_arm(exp_id, user, weight)
    assert arm_subject(exp_id, user) == arm_subject(exp_id, user)


@PROPERTY
@given(exp_id=EXP_IDS, user=USER_REFS)
def test_weight_zero_is_always_control_and_full_weight_is_always_candidate(
    exp_id: str, user: str
) -> None:
    assert assign_arm(exp_id, user, 0)[0] == "control"
    assert assign_arm(exp_id, user, 10_000)[0] == "candidate"


@PROPERTY
@given(exp_id=EXP_IDS, user=USER_REFS)
def test_the_subject_is_32_lowercase_hex_digits_that_do_not_depend_on_any_weight(
    exp_id: str, user: str
) -> None:
    subject = arm_subject(exp_id, user)
    assert re.fullmatch(r"[0-9a-f]{32}", subject)
    assert subject == feed.reference_digest(exp_id, user)[:32]
    assert user not in subject or len(user) < 3


# --- parse_feed over generated feeds -------------------------------------------------------------


@PROPERTY
@given(items=entries(), serial=st.integers(0, 10**6))
def test_a_rendered_feed_parses_back_to_the_same_experiments_with_bare_hashes(
    items: list[dict[str, object]], serial: int
) -> None:
    raw = feed.render(feed.doc(experiments=items, serial=serial))
    parsed = parse_feed(raw, marketplace="acme", min_serial=serial)
    assert parsed == ExperimentFeed("acme", serial, tuple(expected(item) for item in items))
    assert_well_formed(parsed)


@PROPERTY
@given(serial=st.integers(0, 10**6), stored=st.integers(0, 10**6))
def test_the_serial_is_accepted_exactly_when_it_is_not_below_the_stored_one(
    serial: int, stored: int
) -> None:
    raw = feed.render(feed.doc(serial=serial))
    if serial >= stored:
        assert parse_feed(raw, marketplace="acme", min_serial=stored).serial == serial
    else:
        with pytest.raises(FeedRejected) as caught:
            parse_feed(raw, marketplace="acme", min_serial=stored)
        assert caught.value.reason == "serial_rollback"


@PROPERTY
@given(items=entries(), user=USER_REFS)
def test_resolve_arm_over_a_parsed_feed_follows_the_formula_and_ignores_other_skills(
    items: list[dict[str, object]], user: str
) -> None:
    parsed = parse_feed(feed.render(feed.doc(experiments=items)), marketplace="acme", min_serial=0)
    for e in parsed.experiments:
        decision = resolve_arm(parsed, e.skill_key, user)
        assert decision is not None
        arm, bucket = assign_arm(e.exp_id, user, e.weight_bp)
        assert (decision.arm, decision.bucket, decision.step_idx) == (arm, bucket, e.step_idx)
        assert decision.hash == (e.candidate_hash if arm == "candidate" else e.control_hash)
        assert decision.subject == arm_subject(e.exp_id, user)
    assert resolve_arm(parsed, "NOT-A-SKILL", user) is None


# --- parse_feed never fails in any way but FeedRejected ------------------------------------------


def outcome_is_clean(raw: bytes) -> None:
    try:
        parsed = parse_feed(raw, marketplace="acme", min_serial=0)
    except FeedRejected as error:
        assert error.reason in {"too_large", "serial_rollback"} or error.reason.startswith(
            "schema_invalid:"
        )
    else:
        assert_well_formed(parsed)


@PROPERTY
@given(raw=st.binary(max_size=600))
def test_arbitrary_bytes_are_accepted_or_rejected_never_a_crash(raw: bytes) -> None:
    outcome_is_clean(raw)


@PROPERTY
@given(value=JSON_VALUES)
def test_arbitrary_json_documents_are_accepted_or_rejected_never_a_crash(value: object) -> None:
    outcome_is_clean(json.dumps(value).encode())


@PROPERTY
@given(key=st.sampled_from(TOP_KEYS), value=JSON_VALUES)
def test_a_valid_feed_with_one_top_level_value_replaced_is_clean(key: str, value: object) -> None:
    outcome_is_clean(feed.render({**feed.doc(), key: value}))


@PROPERTY
@given(index=st.integers(0, 1), key=st.sampled_from(ENTRY_KEYS), value=JSON_VALUES)
def test_a_valid_feed_with_one_entry_value_replaced_is_clean(
    index: int, key: str, value: object
) -> None:
    items = [feed.entry(), feed.pr_entry()]
    items[index] = {**items[index], key: value}
    outcome_is_clean(feed.render(feed.doc(experiments=items)))


@PROPERTY
@given(key=st.sampled_from(ENTRY_KEYS), extra=st.text(min_size=1, max_size=8))
def test_a_valid_feed_with_a_key_removed_or_added_is_rejected_for_its_keys(
    key: str, extra: str
) -> None:
    broken = feed.entry()
    del broken[key]
    with pytest.raises(FeedRejected):
        parse_feed(feed.render(feed.doc(experiments=[broken])), marketplace="acme", min_serial=0)
    if extra not in ENTRY_KEYS:
        with pytest.raises(FeedRejected):
            parse_feed(
                feed.render(feed.doc(experiments=[{**feed.entry(), extra: 1}])),
                marketplace="acme",
                min_serial=0,
            )
