"""core.arms: the arm formula, the subject token and the decision for one skill (S03 4.4, S07 5.5).

Every expected number was recomputed with hashlib in a script of its own (three buckets, three
subjects, the count of 524), not read back from the module under test.
"""

import ast
import builtins
import dataclasses
import json
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

import pytest

from tests.install.support import pure_arms as feed
from yakiire.core import arms
from yakiire.core.arms import (
    Arm,
    ArmDecision,
    ExperimentFeed,
    FeedExperiment,
    arm_subject,
    assign_arm,
    parse_feed,
    resolve_arm,
)

SRC: Final = Path(__file__).resolve().parent.parent.parent / "src"
USERS: Final = [f"u{i:04d}" for i in range(10_000)]
LOOSE_ASSIGN: Final[Callable[..., object]] = assign_arm
LOOSE_SUBJECT: Final[Callable[..., object]] = arm_subject


def t28() -> ExperimentFeed:
    return parse_feed(feed.t28_feed(), marketplace=feed.MARKETPLACE, min_serial=6)


def with_weight(base: ExperimentFeed, weight_bp: int) -> ExperimentFeed:
    first, *rest = base.experiments
    return dataclasses.replace(
        base, experiments=(dataclasses.replace(first, weight_bp=weight_bp), *rest)
    )


def decide(skill: str, user: str, base: ExperimentFeed | None = None) -> ArmDecision:
    decision = resolve_arm(t28() if base is None else base, skill, user)
    assert decision is not None
    return decision


def poke(target: object, name: str) -> None:
    setattr(target, name, "changed")


# --- AT-S03-30: resolve_arm over the feed of S07 T28 ---------------------------------------------


@pytest.mark.parametrize(("user", "arm", "bucket", "subject"), feed.T28_USERS)
def test_at_s03_30_each_user_of_the_t28_feed_gets_the_arm_bucket_subject_and_hash(
    user: str, arm: Arm, bucket: int, subject: str
) -> None:
    expected_hash = feed.CANDIDATE if arm == "candidate" else feed.CONTROL
    assert decide(feed.SKILL, user) == ArmDecision(
        exp_id=feed.EXP_ID,
        skill_key=feed.SKILL,
        arm=arm,
        bucket=bucket,
        step_idx=0,
        hash=expected_hash,
        subject=subject,
    )


def test_at_s03_30_the_t28_feed_holds_user_1_and_3_on_the_candidate_and_user_2_on_control() -> None:
    arms_by_user = {user: decide(feed.SKILL, user).arm for user, *_ in feed.T28_USERS}
    assert arms_by_user == {"user-1": "candidate", "user-2": "control", "user-3": "candidate"}


def test_at_s03_30_the_second_experiment_of_the_feed_decides_with_its_own_weight_and_hashes() -> (
    None
):
    arm, bucket, subject = feed.PR_USER_1
    assert decide(feed.PR_SKILL, "user-1") == ArmDecision(
        exp_id=feed.PR_EXP_ID,
        skill_key=feed.PR_SKILL,
        arm=arm,
        bucket=bucket,
        step_idx=1,
        hash=feed.PR_CONTROL,
        subject=subject,
    )


@pytest.mark.parametrize(
    ("weight_bp", "arm", "expected_hash"),
    [(0, "control", feed.CONTROL), (10_000, "candidate", feed.CANDIDATE)],
)
def test_at_s03_30_weight_zero_is_all_control_and_weight_ten_thousand_is_all_candidate(
    weight_bp: int, arm: Arm, expected_hash: str
) -> None:
    changed = with_weight(t28(), weight_bp)
    decisions = [
        decide(feed.SKILL, user, changed) for user in [*USERS, "user-1", "user-2", "user-3"]
    ]
    assert {d.arm for d in decisions} == {arm}
    assert {d.hash for d in decisions} == {expected_hash}


@pytest.mark.parametrize(
    "skill", ["unknown", "slugify2", "Slugify", "", "plugin:slugify", " slugify"]
)
def test_at_s03_30_a_skill_that_is_not_in_the_feed_has_no_decision(skill: str) -> None:
    assert resolve_arm(t28(), skill, "user-1") is None


def test_at_s03_30_an_empty_feed_has_no_decision_for_any_skill() -> None:
    empty = ExperimentFeed(marketplace="acme", serial=1, experiments=())
    assert resolve_arm(empty, feed.SKILL, "user-1") is None


def test_at_s03_30_a_feed_that_names_a_skill_twice_decides_nothing_rather_than_guess() -> None:
    first, second = t28().experiments
    twice = ExperimentFeed(
        "acme", 7, (first, dataclasses.replace(second, skill_key=first.skill_key))
    )
    assert resolve_arm(twice, feed.SKILL, "user-1") is None


@pytest.mark.parametrize("state", ["running", "held", "invalid_srm", "promoted"])
def test_at_s03_30_every_published_state_decides_with_the_weight_the_feed_carries(
    state: str,
) -> None:
    raw = feed.render(feed.doc(experiments=[feed.entry(state=state, weight_bp=2559)]))
    decision = decide(feed.SKILL, "user-1", parse_feed(raw, marketplace="acme", min_serial=0))
    assert (decision.arm, decision.bucket) == ("candidate", 2558)


def impurities(source: str) -> list[str]:
    """What a pure module must not do: file, clock, OS, database, process or network access."""
    forbidden_modules = {
        "os", "sys", "io", "time", "datetime", "sqlite3", "pathlib", "subprocess", "socket",
        "random", "secrets", "tempfile", "shutil", "threading", "asyncio", "logging", "urllib",
        "http", "glob", "fcntl", "signal",
    }  # fmt: skip
    forbidden_calls = {"open", "print", "input", "exec", "eval", "compile", "__import__"}
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [
                f"import {a.name}" for a in node.names if a.name.split(".")[0] in forbidden_modules
            ]
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.split(".")[0] in forbidden_modules:
                found.append(f"from {node.module} import ...")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in forbidden_calls:
                found.append(f"call {node.func.id}()")
        elif (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id in forbidden_modules
        ):
            found.append(f"use {node.value.id}.{node.attr}")
    return found


def imported_modules(source: str) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


ARMS_SOURCE: Final = Path(arms.__file__).read_text(encoding="utf-8")


def test_at_s03_30_the_module_has_no_open_clock_os_or_sqlite3_in_its_syntax_tree() -> None:
    assert impurities(ARMS_SOURCE) == []


def test_at_s03_30_the_module_imports_only_hashlib_json_re_dataclasses_typing_and_the_errors() -> (
    None
):
    allowed = {"hashlib", "json", "re", "dataclasses", "typing", "yakiire.core.errors"}
    assert imported_modules(ARMS_SOURCE) <= allowed


@pytest.mark.parametrize(
    "source",
    [
        "import os",
        "import sqlite3",
        "from time import time",
        "import datetime",
        "x = open('f')",
        "from os import path",
        "import pathlib",
        "y = time.time()",
        "import subprocess",
    ],
)
def test_the_purity_checker_flags_each_forbidden_construct(source: str) -> None:
    assert impurities(source) != []


def test_the_purity_checker_passes_a_pure_module() -> None:
    assert impurities("import hashlib\nx = hashlib.sha256(b'a').hexdigest()\n") == []


def test_at_s03_30_the_functions_do_not_touch_file_clock_or_database_when_called(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw, base = feed.t28_feed(), t28()

    def refuse(*args: object, **kwargs: object) -> object:
        raise AssertionError("a pure function reached the outside world")

    monkeypatch.setattr(builtins, "open", refuse)
    monkeypatch.setattr(time, "time", refuse)
    monkeypatch.setattr(time, "monotonic", refuse)
    monkeypatch.setattr(sqlite3, "connect", refuse)
    assert assign_arm("01JEXP", "user-1", 5000) == ("candidate", 2558)
    assert arm_subject("01JEXP", "user-1") == "723eb66eab9a9415c159ca1f0c530caf"
    assert parse_feed(raw, marketplace="acme", min_serial=7).serial == 7
    assert resolve_arm(base, "slugify", "user-1") is not None


def test_the_module_imports_in_an_interpreter_that_hides_site_packages() -> None:
    result = subprocess.run(
        [sys.executable, "-S", "-c", "import yakiire.core.arms"],
        capture_output=True,
        text=True,
        cwd=SRC,
    )
    assert result.returncode == 0, result.stderr


# --- T11 of S07: the formula ---------------------------------------------------------------------


@pytest.mark.parametrize(("user", "_arm", "bucket", "_subject"), feed.T28_USERS)
def test_t11_the_buckets_of_the_three_users_are_2558_6713_and_4717(
    user: str, _arm: Arm, bucket: int, _subject: str
) -> None:
    assert assign_arm("01JEXP", user, 500)[1] == bucket
    assert assign_arm("01JEXP", user, 10_000)[1] == bucket


def test_t11_exactly_524_of_the_ten_thousand_users_are_below_weight_500() -> None:
    assert sum(1 for user in USERS if assign_arm("01JEXP", user, 500)[0] == "candidate") == 524
    assert sum(1 for user in USERS if feed.reference_bucket("01JEXP", user) < 500) == 524


def test_t11_a_user_in_the_candidate_at_500_stays_there_at_2500_and_10000() -> None:
    at_500 = [u for u in USERS if assign_arm("01JEXP", u, 500)[0] == "candidate"]
    assert len(at_500) == 524
    for weight in (2500, 10_000):
        assert all(assign_arm("01JEXP", u, weight)[0] == "candidate" for u in at_500)


@pytest.mark.parametrize(("weight", "arm"), [(2558, "control"), (2559, "candidate")])
def test_the_arm_is_the_candidate_only_when_the_bucket_is_below_the_weight(
    weight: int, arm: Arm
) -> None:
    assert assign_arm("01JEXP", "user-1", weight) == (arm, 2558)


def first_user_with_bucket(bucket: int) -> str:
    return next(
        user
        for user in (f"w{i}" for i in range(500_000))
        if feed.reference_bucket("01JEXP", user) == bucket
    )


@pytest.mark.parametrize(("bucket", "weight", "arm"), [(0, 0, "control"), (0, 1, "candidate")])
def test_bucket_zero_is_control_at_weight_zero_and_candidate_at_weight_one(
    bucket: int, weight: int, arm: Arm
) -> None:
    assert assign_arm("01JEXP", first_user_with_bucket(bucket), weight) == (arm, bucket)


@pytest.mark.parametrize(("weight", "arm"), [(9999, "control"), (10_000, "candidate")])
def test_the_last_bucket_is_candidate_only_at_full_weight(weight: int, arm: Arm) -> None:
    assert assign_arm("01JEXP", first_user_with_bucket(9999), weight) == (arm, 9999)


def test_the_bucket_uses_the_first_eight_hex_digits_of_the_digest() -> None:
    for user in USERS[:300]:
        assert assign_arm("01JEXP", user, 0)[1] == feed.reference_bucket("01JEXP", user)


def test_the_experiment_id_is_part_of_the_hash_so_two_experiments_bucket_apart() -> None:
    assert assign_arm("01JEXP", "user-1", 5000)[1] != assign_arm("01JEXQ", "user-1", 5000)[1]


@pytest.mark.parametrize(("user", "_arm", "_bucket", "subject"), feed.T28_USERS)
def test_the_subject_is_the_first_32_hex_digits_of_the_experiment_scoped_digest(
    user: str, _arm: Arm, _bucket: int, subject: str
) -> None:
    assert arm_subject("01JEXP", user) == subject
    assert len(subject) == 32


def test_the_subject_of_one_user_differs_between_two_experiments() -> None:
    assert arm_subject("01JEXP", "user-1") != arm_subject("01JEXQ", "user-1")
    assert arm_subject("01JEXQ", "user-1") == "fc1423eb638ec82029c46dcb9df8660f"


@pytest.mark.parametrize("weight", [-1, 10_001, 2**40])
def test_a_weight_outside_zero_to_ten_thousand_is_refused(weight: int) -> None:
    with pytest.raises(ValueError, match="weight_bp"):
        assign_arm("01JEXP", "user-1", weight)


@pytest.mark.parametrize("weight", [5000.0, "5000", None, True])
def test_a_weight_that_is_not_an_integer_is_refused(weight: object) -> None:
    with pytest.raises(TypeError, match="weight_bp"):
        LOOSE_ASSIGN("01JEXP", "user-1", weight)


@pytest.mark.parametrize(("exp_id", "user"), [("", "u"), ("e", ""), ("a:b", "u")])
def test_an_empty_or_ambiguous_experiment_or_user_is_refused(exp_id: str, user: str) -> None:
    with pytest.raises(ValueError):
        assign_arm(exp_id, user, 5000)
    with pytest.raises(ValueError):
        arm_subject(exp_id, user)


@pytest.mark.parametrize("bad", [None, 5, b"user"])
def test_a_user_or_experiment_that_is_not_text_is_refused(bad: object) -> None:
    with pytest.raises(TypeError):
        LOOSE_ASSIGN("01JEXP", bad, 5000)
    with pytest.raises(TypeError):
        LOOSE_SUBJECT(bad, "user-1")


# --- the values: frozen, hashable, JSON round trip, no raw user ref ------------------------------


def revive(data: dict[str, Any]) -> ExperimentFeed:
    return ExperimentFeed(
        marketplace=data["marketplace"],
        serial=data["serial"],
        experiments=tuple(FeedExperiment(**item) for item in data["experiments"]),
    )


@pytest.mark.parametrize("value", [t28(), t28().experiments[0], decide("slugify", "user-1")])
def test_the_three_value_types_are_frozen_dataclasses(value: object) -> None:
    assert dataclasses.is_dataclass(value)
    with pytest.raises(dataclasses.FrozenInstanceError):
        poke(value, dataclasses.fields(value)[0].name)


def test_equal_values_hash_equal_and_work_in_a_set() -> None:
    assert hash(t28()) == hash(t28())
    assert len({t28(), t28()}) == 1
    assert len({decide("slugify", u) for u in ("user-1", "user-2", "user-3", "user-1")}) == 3
    assert len(set(t28().experiments)) == 2


def test_the_decision_round_trips_through_json() -> None:
    decision = decide("slugify", "user-1")
    assert ArmDecision(**json.loads(json.dumps(dataclasses.asdict(decision)))) == decision


def test_the_feed_round_trips_through_json() -> None:
    parsed = t28()
    assert revive(json.loads(json.dumps(dataclasses.asdict(parsed)))) == parsed


def test_the_fields_of_the_three_value_types_are_those_of_the_spec() -> None:
    names = {cls.__name__: [f.name for f in dataclasses.fields(cls)] for cls in
             (FeedExperiment, ExperimentFeed, ArmDecision)}  # fmt: skip
    assert names == {
        "FeedExperiment": [
            "exp_id", "skill_key", "kind", "state", "step_idx", "weight_bp",
            "control_hash", "candidate_hash", "path",
        ],
        "ExperimentFeed": ["marketplace", "serial", "experiments"],
        "ArmDecision": ["exp_id", "skill_key", "arm", "bucket", "step_idx", "hash", "subject"],
    }  # fmt: skip


@pytest.mark.parametrize("skill", ["slugify", "pr-review"])
def test_a_decision_never_holds_the_raw_user_ref_only_the_subject(skill: str) -> None:
    ref = "ref-5d1c9e-private"
    decision = decide(skill, ref)
    shown = repr(decision) + json.dumps(dataclasses.asdict(decision))
    assert ref not in shown
    assert decision.subject == arm_subject(decision.exp_id, ref)
    assert not [f.name for f in dataclasses.fields(decision) if "user" in f.name or "ref" in f.name]


def test_the_decision_hash_follows_the_arm_candidate_hash_or_control_hash() -> None:
    assert decide("slugify", "user-1").hash == feed.CANDIDATE
    assert decide("slugify", "user-2").hash == feed.CONTROL
