"""Tier-move evidence (S02 4.2, 5.8 V2..V9): the strict reader and `verify_evidence`.

Spec: a move file is the object of `gate_evidence.build_graduation_payload` plus `evidence_sha256`;
V2..V9 judge it against the move, the two content hashes, the BASE configuration, the clock and
the pull request author. The oracles here are the fixture signals of `market-min` read with the M1
code (12 of 12 core gates, composite 0.8076), the `json.dumps` digest written out with the stdlib
(never the code under test), and the canonical-JSON pin of `oracles`.

DERIVED: the spec has no worked example of a rejected file, so the wording of the clauses, the
reader's refusals and the V6 re-derivation from the embedded signals are named by what they must do
(the clause tag at the end of each message, no value of the file in a message).

Mutation check: each of these turns the named tests red. Skipping V5 (the config and threshold
tests), V3 against the head hash only (the base-hash test), V7 reading `>=` (the boundary test), V6
trusting the flags of the file (the forged-flag and forged-observed tests), a digest taken with the
own key still in the object (every verifying test), V8 erroring on an empty list (the empty-list
test), a second canonical form (the pin and the independent digest test).
"""

import copy
import dataclasses
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from datetime import UTC, date, datetime, timedelta
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.core.canonical_json import canonical_sha256
from yakiire.market.config_hash import config_sha256
from yakiire.market.config_load import load_config
from yakiire.market.config_model import MarketConfig
from yakiire.market.demotion import evaluate_demotion
from yakiire.market.errors import EvidenceError
from yakiire.market.evidence import (
    MAX_EVIDENCE_BYTES,
    GraduationEvidence,
    TierMove,
    parse_evidence,
    verify_evidence,
)
from yakiire.market.gate_evidence import build_graduation_payload, evidence_sha256_of
from yakiire.market.gate_models import (
    AlwaysOnBudget,
    ErrorEvidence,
    EvalEvidence,
    GateEvidence,
    LintEvidence,
    RetentionEvidence,
    ScanEvidence,
    SkillAblation,
    UsageEvidence,
    WeeklyQuality,
)
from yakiire.market.gates import evaluate_gates
from yakiire.market.models import AblationVerdict, Tier
from yakiire.market.report import CheckFinding
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
STAMP: Final = "%Y-%m-%dT%H:%M:%SZ"
SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
MODEL: Final = "us.anthropic.claude-sonnet-5-5"
PREFIX: Final = "sha256:"
ZERO_HASH: Final = "0" * 64
ONE_DAY: Final = timedelta(days=1)
LAST_MONDAY: Final = date(2026, 12, 14)
ROOMY: Final = AlwaysOnBudget(10, 1_000, 1, 100)
CANONICAL_PIN: Final = "6b45e1d1110c8f91f4796605bddf8b5e44bb7d7efe56b0adb46b3ba1d3193754"
PLUGIN: Final = "data-analyst"
MOVE_UP: Final = TierMove(PLUGIN, Tier.DOMAIN, Tier.CORE)
MOVE_DOWN: Final = TierMove(PLUGIN, Tier.CORE, Tier.DOMAIN)
MOVE_ALWAYS_ON: Final = TierMove(PLUGIN, Tier.CORE, Tier.ALWAYS_ON)
FORGED_NAME: Final = "ATTACKER-NAME-7"


def _config(authors: tuple[str, ...] = ("@alice",)) -> MarketConfig:
    cfg = load_config(oracles.FIXTURE_ROOT)
    return dataclasses.replace(
        cfg, github=dataclasses.replace(cfg.github, graduation_authors=authors)
    )


CFG: Final = _config()


def _signals(name: str = "data-analyst-pass") -> GateEvidence:
    return parse_gate_evidence((SIGNALS / f"{name}.json").read_bytes())


HEAD_HASH: Final = _signals().content_hash.removeprefix(PREFIX)


def _ready() -> GateEvidence:
    """Evidence of a core plugin that passes every always-on row under the fixture config."""
    return dataclasses.replace(
        _signals(),
        current_tier=Tier.CORE,
        first_released_at=NOW - 200 * ONE_DAY,
        hash_first_seen_at=NOW - 30 * ONE_DAY,
        tier_entered_at=NOW - 60 * ONE_DAY,
        lint=LintEvidence(0, 20, 20),
        eval=EvalEvidence(1000, 1000, NOW),
        ablation=(SkillAblation("run-query", {MODEL: AblationVerdict.HELPS}),),
        supported_models=(MODEL,),
        usage=UsageEvidence(1000, 50, 2000, 1000),
        retention=RetentionEvidence(1000, 1000),
        errors=ErrorEvidence(100_000, 0),
        median_tokens_per_use=100,
        scan=ScanEvidence("SAFE", True),
        provenance_level=2,
        maintainers=("@alice", "@bob"),
        readme_has_rollback=True,
        weekly_quality=tuple(
            WeeklyQuality(LAST_MONDAY - timedelta(days=7 * back), 0.90, False)
            for back in reversed(range(4))
        ),
        canary_passed=True,
    )


def _demotable(**changes: Any) -> GateEvidence:
    """A core plugin whose two newest weekly scores are low: the D1 trigger fires."""
    weeks = tuple(
        WeeklyQuality(LAST_MONDAY - timedelta(days=7 * back), 0.50, False)
        for back in reversed(range(2))
    )
    return dataclasses.replace(_signals(), current_tier=Tier.CORE, weekly_quality=weeks, **changes)


def _sealed(payload: Mapping[str, Any], *, prefixed: bool = True) -> dict[str, Any]:
    body = {key: value for key, value in payload.items() if key != "evidence_sha256"}
    return {**body, "evidence_sha256": (PREFIX if prefixed else "") + evidence_sha256_of(body)}


def _graduation(
    ev: GateEvidence,
    target: Tier,
    cfg: MarketConfig = CFG,
    *,
    budget: AlwaysOnBudget | None = None,
    prefixed: bool = True,
) -> dict[str, Any]:
    result = evaluate_gates(target, ev, cfg, now=NOW, budget=budget)
    digest = (PREFIX if prefixed else "") + config_sha256(cfg)
    payload = build_graduation_payload(
        result, ev, config_sha256=digest, evaluated_at=NOW.strftime(STAMP)
    )
    if not prefixed:
        payload["content_hash"] = payload["content_hash"].removeprefix(PREFIX)
    return _sealed(payload, prefixed=prefixed)


def _demotion(ev: GateEvidence, cfg: MarketConfig = CFG) -> dict[str, Any]:
    result = evaluate_demotion(ev, cfg, now=NOW)
    payload = build_graduation_payload(
        result, ev, config_sha256=PREFIX + config_sha256(cfg), evaluated_at=NOW.strftime(STAMP)
    )
    return _sealed(payload)


def _edited(
    payload: Mapping[str, Any], edit: Callable[[dict[str, Any]], object], *, seal: bool = True
) -> dict[str, Any]:
    changed = copy.deepcopy(dict(payload))
    edit(changed)
    return _sealed(changed) if seal else changed


def _read(payload: Mapping[str, Any]) -> GraduationEvidence:
    return parse_evidence(json.dumps(payload).encode("utf-8"))


def _verify(
    payload: Mapping[str, Any],
    *,
    move: TierMove = MOVE_UP,
    cfg: MarketConfig = CFG,
    head_hash: str = HEAD_HASH,
    base_hash: str = HEAD_HASH,
    head_version: str = "0.3.0",
    now: datetime = NOW,
    author: str | None = "alice",
    budget: AlwaysOnBudget | None = None,
) -> tuple[CheckFinding, ...]:
    return verify_evidence(
        _read(payload),
        move=move,
        base_cfg=cfg,
        head_hash=head_hash,
        base_hash=base_hash,
        head_version=head_version,
        now=now,
        pr_author=author,
        budget=budget,
    )


def _tags(findings: tuple[CheckFinding, ...]) -> tuple[str, ...]:
    """The clause at the end of every message, sorted."""
    tags: list[str] = []
    for item in findings:
        match = re.search(r"\((V[0-9])\)$", item.message)
        assert match is not None, item.message
        tags.append(match.group(1))
    return tuple(sorted(tags))


def _independent_sha256(payload: Mapping[str, Any]) -> str:
    """The digest of the payload without `evidence_sha256`, written out with the stdlib."""
    kept = {key: value for key, value in payload.items() if key != "evidence_sha256"}
    text = json.dumps(kept, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _gate(payload: dict[str, Any], gate_id: str, key: str = "gates") -> dict[str, Any]:
    return next(row for row in payload[key] if row["id"] == gate_id)


# --- a passing move ------------------------------------------------------------------------------


def test_a_passing_graduation_verifies_clean_and_its_digest_recomputes() -> None:
    ev = _signals()
    result = evaluate_gates(Tier.CORE, ev, CFG, now=NOW)
    assert [row.passed for row in result.rows] == [True] * 12
    assert result.quality is not None
    assert result.quality.composite == pytest.approx(0.8076, abs=1e-4)
    payload = _graduation(ev, Tier.CORE)
    evidence = _read(payload)
    assert evidence.computed_sha256 == evidence.evidence_sha256 == _independent_sha256(payload)
    assert evidence.kind == "graduation"
    assert evidence.triggers == ()
    assert len(evidence.gates) == 12
    assert _verify(payload) == ()


@pytest.mark.parametrize("prefixed", [True, False])
def test_both_hash_forms_are_read_and_verify(prefixed: bool) -> None:
    payload = _graduation(_signals(), Tier.CORE, prefixed=prefixed)
    assert payload["evidence_sha256"].startswith(PREFIX) is prefixed
    assert payload["content_hash"].startswith(PREFIX) is prefixed
    evidence = _read(payload)
    assert len(evidence.content_hash) == 64
    assert len(evidence.config_sha256) == 64
    assert len(evidence.evidence_sha256) == 64
    assert _verify(payload) == ()


def test_prefixed_and_bare_plugin_hashes_are_both_accepted_by_v3() -> None:
    payload = _graduation(_signals(), Tier.CORE)
    prefixed = PREFIX + HEAD_HASH
    assert _verify(payload, head_hash=prefixed, base_hash=prefixed) == ()
    assert _verify(payload, head_hash=HEAD_HASH, base_hash=prefixed) == ()


def test_every_finding_names_the_plugin_and_the_check_and_never_a_value_of_the_file() -> None:
    payload = _edited(
        _graduation(_signals(), Tier.CORE), lambda p: p.__setitem__("plugin", FORGED_NAME)
    )
    found = _verify(payload, head_version="9.9.9")
    assert found
    for item in found:
        assert item.id == "MK-019"
        assert item.plugin == PLUGIN
        assert item.path is None
        assert FORGED_NAME not in item.message


def test_a_naive_now_is_a_caller_error() -> None:
    with pytest.raises(ValueError, match="timezone"):
        _verify(_graduation(_signals(), Tier.CORE), now=NOW.replace(tzinfo=None))


def test_the_canonical_json_pin_goes_through_core_canonical_json() -> None:
    assert oracles.CANONICAL_JSON_GOLDEN == CANONICAL_PIN
    assert canonical_sha256(oracles.CANONICAL_JSON_INPUT) == CANONICAL_PIN
    stale = {**oracles.CANONICAL_JSON_INPUT, "evidence_sha256": "stale"}
    assert evidence_sha256_of(stale) == CANONICAL_PIN


# --- V2 ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("plugin", "other-plugin"),
        ("from_tier", "core"),
        ("to_tier", "always-on"),
        ("version", "0.4.0"),
    ],
)
def test_v2_a_header_field_that_differs_from_the_move_is_one_finding(key: str, value: str) -> None:
    payload = _edited(_graduation(_signals(), Tier.CORE), lambda p: p.__setitem__(key, value))
    assert _tags(_verify(payload)) == ("V2",)


def test_v2_a_head_version_that_differs_from_the_file_is_a_finding() -> None:
    assert _tags(_verify(_graduation(_signals(), Tier.CORE), head_version="0.3.1")) == ("V2",)


# --- V3 ------------------------------------------------------------------------------------------


def test_v3_the_hash_must_equal_the_head_hash_and_the_base_hash() -> None:
    payload = _graduation(_signals(), Tier.CORE)
    assert _tags(_verify(payload, head_hash=ZERO_HASH)) == ("V3",)
    assert _tags(_verify(payload, base_hash=ZERO_HASH)) == ("V3",)
    assert _tags(_verify(payload, head_hash=ZERO_HASH, base_hash=ZERO_HASH)) == ("V3", "V3")


# --- V4 ------------------------------------------------------------------------------------------


def test_v4_a_file_changed_after_it_was_sealed_is_refused() -> None:
    good = _graduation(_signals(), Tier.CORE)
    tampered = _edited(good, lambda p: _gate(p, "C1").__setitem__("name", "renamed"), seal=False)
    assert _tags(_verify(tampered)) == ("V4",)


def test_v4_a_stored_digest_of_other_content_is_refused() -> None:
    good = _graduation(_signals(), Tier.CORE)
    other = _edited(
        good, lambda p: p.__setitem__("evidence_sha256", PREFIX + ZERO_HASH), seal=False
    )
    assert _tags(_verify(other)) == ("V4",)


# --- V5 ------------------------------------------------------------------------------------------


def test_v5_an_altered_config_digest_is_refused() -> None:
    payload = _edited(
        _graduation(_signals(), Tier.CORE),
        lambda p: p.__setitem__("config_sha256", PREFIX + ZERO_HASH),
    )
    assert _tags(_verify(payload)) == ("V5",)


def test_v5_evidence_judged_by_another_base_config_is_refused() -> None:
    payload = _graduation(_signals(), Tier.CORE)
    other = dataclasses.replace(CFG, gates=dataclasses.replace(CFG.gates, evidence_max_age_days=8))
    assert _tags(_verify(payload, cfg=other)) == ("V5",)


def test_v5_a_lowered_threshold_is_refused_even_when_the_digests_are_right() -> None:
    good = _graduation(_signals(), Tier.CORE)
    assert _gate(good, "C3")["threshold"]["min_lb95"] > 0.5

    def lower(payload: dict[str, Any]) -> None:
        _gate(payload, "C3")["threshold"]["min_lb95"] = 0.5

    found = _verify(_edited(good, lower))
    assert _tags(found) == ("V5",)
    assert "C3" in found[0].message


# --- V6 ------------------------------------------------------------------------------------------


def test_v6_a_flipped_passed_flag_of_a_failing_gate_is_caught_by_the_re_evaluation() -> None:
    honest = _graduation(_signals("data-analyst-fail-error"), Tier.CORE)
    assert _gate(honest, "C7")["passed"] is False
    assert honest["passed"] is False
    assert _tags(_verify(honest)) == ("V9",)

    def flip(payload: dict[str, Any]) -> None:
        _gate(payload, "C7")["passed"] = True
        payload["passed"] = True

    found = _verify(_edited(honest, flip))
    assert _tags(found) == ("V6", "V6")
    assert any("C7" in item.message for item in found)


def test_v6_a_forged_observed_value_is_refused() -> None:
    def forge(payload: dict[str, Any]) -> None:
        observed = _gate(payload, "C5")["observed"]
        key = next(
            name
            for name, value in observed.items()
            if isinstance(value, int | float) and not isinstance(value, bool)
        )
        observed[key] += 1000

    found = _verify(_edited(_graduation(_signals(), Tier.CORE), forge))
    assert _tags(found) == ("V6",)
    assert "C5" in found[0].message


def test_v6_a_missing_gate_row_is_refused() -> None:
    payload = _edited(_graduation(_signals(), Tier.CORE), lambda p: p["gates"].pop())
    assert _tags(_verify(payload)) == ("V6",)


@pytest.mark.parametrize(
    "edit",
    [
        pytest.param(lambda s: s.pop("lint"), id="signals-not-valid"),
        pytest.param(lambda s: s.__setitem__("current_tier", "core"), id="other-tier"),
        pytest.param(lambda s: s.__setitem__("plugin", "other-plugin"), id="other-plugin"),
        pytest.param(lambda s: s.__setitem__("version", "0.9.9"), id="other-version"),
        pytest.param(lambda s: s.__setitem__("content_hash", PREFIX + ZERO_HASH), id="other-hash"),
    ],
)
def test_v6_a_signals_block_that_is_bad_or_describes_another_plugin_is_one_finding(
    edit: Callable[[dict[str, Any]], object],
) -> None:
    payload = _edited(_graduation(_signals(), Tier.CORE), lambda p: edit(p["signals"]))
    assert _tags(_verify(payload)) == ("V6",)


def test_v6_is_held_back_when_v2_fails_so_a_forged_move_gets_only_the_header_finding() -> None:
    def forge(payload: dict[str, Any]) -> None:
        payload["plugin"] = FORGED_NAME
        _gate(payload, "C5")["passed"] = False

    assert _tags(_verify(_edited(_graduation(_signals(), Tier.CORE), forge))) == ("V2",)


def test_v6_an_always_on_target_is_judged_with_the_budget_it_was_built_with() -> None:
    ready = _ready()
    assert evaluate_gates(Tier.ALWAYS_ON, ready, CFG, now=NOW, budget=ROOMY).passed
    payload = _graduation(ready, Tier.ALWAYS_ON, budget=ROOMY)
    assert len(payload["gates"]) == 16
    assert _verify(payload, move=MOVE_ALWAYS_ON, budget=ROOMY) == ()
    without = _verify(payload, move=MOVE_ALWAYS_ON, budget=None)
    assert without
    assert set(_tags(without)) == {"V6"}
    assert any("A4" in item.message for item in without)


def test_v6_a_demotion_with_a_fired_trigger_verifies_without_a_reason() -> None:
    ev = _demotable()
    assert evaluate_demotion(ev, CFG, now=NOW).outcome == "triggered"
    payload = _demotion(ev)
    assert payload["kind"] == "demotion"
    assert payload["passed"] is True
    assert "gates" not in payload
    assert _verify(payload, move=MOVE_DOWN) == ()


def test_v6_a_demotion_that_claims_a_trigger_the_signals_do_not_fire_is_refused() -> None:
    clear = _demotion(dataclasses.replace(_signals(), current_tier=Tier.CORE))
    assert clear["passed"] is False

    def forge(payload: dict[str, Any]) -> None:
        _gate(payload, "D1", "triggers")["passed"] = True
        payload["passed"] = True

    assert _tags(_verify(_edited(clear, forge), move=MOVE_DOWN)) == ("V6", "V6")


def test_v6_a_demotion_must_name_the_tier_its_triggers_evaluate_to() -> None:
    ev = dataclasses.replace(_demotable(), current_tier=Tier.ALWAYS_ON)
    payload = _demotion(ev)
    assert payload["to_tier"] == "core"
    skipped = _edited(payload, lambda p: p.__setitem__("to_tier", "domain"))
    move = TierMove(PLUGIN, Tier.ALWAYS_ON, Tier.DOMAIN)
    assert _tags(_verify(skipped, move=move)) == ("V6",)


# --- V7 ------------------------------------------------------------------------------------------


def test_v7_evidence_is_accepted_up_to_exactly_the_maximum_age() -> None:
    payload = _graduation(_signals(), Tier.CORE)
    limit = timedelta(days=CFG.gates.evidence_max_age_days)
    assert _verify(payload, now=NOW + limit) == ()
    assert _tags(_verify(payload, now=NOW + limit + timedelta(seconds=1))) == ("V7",)


def test_v7_evidence_stamped_after_now_is_refused() -> None:
    payload = _graduation(_signals(), Tier.CORE)
    assert _tags(_verify(payload, now=NOW - timedelta(seconds=1))) == ("V7",)


# --- V8 ------------------------------------------------------------------------------------------


@pytest.mark.parametrize("author", ["alice", "@alice", "Alice"])
def test_v8_an_author_in_the_list_is_accepted(author: str) -> None:
    assert _verify(_graduation(_signals(), Tier.CORE), author=author) == ()


@pytest.mark.parametrize("author", ["mallory", None, ""])
def test_v8_an_author_not_in_the_list_or_unknown_is_refused(author: str | None) -> None:
    found = _verify(_graduation(_signals(), Tier.CORE), author=author)
    assert _tags(found) == ("V8",)
    assert [item.severity.value for item in found] == ["error"]


def test_v8_an_empty_author_list_is_a_warning_and_not_an_error() -> None:
    empty = _config(())
    payload = _graduation(_signals(), Tier.CORE, empty)
    found = _verify(payload, cfg=empty, author="anyone")
    assert _tags(found) == ("V8",)
    assert [item.severity.value for item in found] == ["warn"]


# --- V9 ------------------------------------------------------------------------------------------


def test_v9_an_upward_move_needs_graduation_evidence() -> None:
    def as_demotion(payload: dict[str, Any]) -> None:
        payload["kind"] = "demotion"
        payload["triggers"] = payload.pop("gates")

    assert _tags(_verify(_edited(_graduation(_signals(), Tier.CORE), as_demotion))) == ("V9",)


def test_v9_an_upward_move_needs_a_graduation_that_passed() -> None:
    honest = _graduation(_signals("data-analyst-fail-error"), Tier.CORE)
    assert _tags(_verify(honest)) == ("V9",)
    edited = _edited(_graduation(_signals(), Tier.CORE), lambda p: p.__setitem__("passed", False))
    assert _tags(_verify(edited)) == ("V9",)


def test_v9_a_downward_move_needs_demotion_evidence() -> None:
    def as_core_to_domain(payload: dict[str, Any]) -> None:
        payload["from_tier"] = "core"
        payload["to_tier"] = "domain"

    payload = _edited(_graduation(_signals(), Tier.CORE), as_core_to_domain)
    assert _tags(_verify(payload, move=MOVE_DOWN)) == ("V9",)


def test_v9_a_downward_move_needs_a_fired_trigger_or_a_reason() -> None:
    clear = _demotion(dataclasses.replace(_signals(), current_tier=Tier.CORE))
    assert _tags(_verify(clear, move=MOVE_DOWN)) == ("V9",)
    blank = _edited(clear, lambda p: p.__setitem__("reason", "  "))
    assert _tags(_verify(blank, move=MOVE_DOWN)) == ("V9",)
    reasoned = _edited(clear, lambda p: p.__setitem__("reason", "the maintainers asked for it"))
    assert _read(reasoned).reason == "the maintainers asked for it"
    assert _verify(reasoned, move=MOVE_DOWN) == ()


def test_v9_a_move_that_keeps_the_tier_is_an_error() -> None:
    def to_core(payload: dict[str, Any]) -> None:
        payload["from_tier"] = "core"

    payload = _edited(_graduation(_signals(), Tier.CORE), to_core)
    assert _tags(_verify(payload, move=TierMove(PLUGIN, Tier.CORE, Tier.CORE))) == ("V9",)


# --- the reader ----------------------------------------------------------------------------------


def _deep(levels: int) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for _ in range(levels):
        value = {"a": value}
    return value


REFUSED_EDITS: Final = {
    "unknown-key": lambda p: p.__setitem__("extra", 1),
    "missing-key": lambda p: p.pop("passed"),
    "wrong-schema": lambda p: p.__setitem__("schema", "yakiire.market.graduation/2"),
    "bad-kind": lambda p: p.__setitem__("kind", "promotion"),
    "reason-in-a-graduation": lambda p: p.__setitem__("reason", "why"),
    "triggers-in-a-graduation": lambda p: p.__setitem__("triggers", []),
    "bad-tier": lambda p: p.__setitem__("from_tier", "gold"),
    "stamp-with-offset": lambda p: p.__setitem__("evaluated_at", "2026-12-20T00:00:00+00:00"),
    "stamp-not-a-date": lambda p: p.__setitem__("evaluated_at", "2026-13-40T00:00:00Z"),
    "short-hash": lambda p: p.__setitem__("content_hash", PREFIX + "ab12"),
    "upper-hash": lambda p: p.__setitem__("evidence_sha256", "AB" * 32),
    "passed-not-bool": lambda p: p.__setitem__("passed", "yes"),
    "empty-plugin": lambda p: p.__setitem__("plugin", ""),
    "bad-version": lambda p: p.__setitem__("version", "1.2"),
    "signals-not-object": lambda p: p.__setitem__("signals", []),
    "signals-too-deep": lambda p: p["signals"].__setitem__("deep", _deep(40)),
    "gates-not-list": lambda p: p.__setitem__("gates", {}),
    "too-many-gates": lambda p: p.__setitem__("gates", p["gates"] * 3),
    "gate-extra-key": lambda p: p["gates"][0].__setitem__("extra", 1),
    "gate-bad-id": lambda p: p["gates"][0].__setitem__("id", "c1"),
    "gate-passed-not-bool": lambda p: p["gates"][0].__setitem__("passed", 1),
    "gate-observed-not-object": lambda p: p["gates"][0].__setitem__("observed", [1]),
}


@pytest.mark.parametrize("edit", REFUSED_EDITS.values(), ids=list(REFUSED_EDITS))
def test_the_reader_refuses_a_file_that_is_not_exactly_the_move_shape(
    edit: Callable[[dict[str, Any]], object],
) -> None:
    payload = _edited(_graduation(_signals(), Tier.CORE), edit, seal=False)
    with pytest.raises(EvidenceError):
        _read(payload)


def test_the_reader_refusals_are_evidence_errors_without_a_value_of_the_file() -> None:
    good = _graduation(_signals(), Tier.CORE)
    payload = _edited(good, lambda p: p.__setitem__(FORGED_NAME, FORGED_NAME), seal=False)
    with pytest.raises(EvidenceError) as caught:
        _read(payload)
    assert FORGED_NAME not in str(caught.value)


def test_the_reader_refuses_text_that_is_not_a_strict_json_object() -> None:
    text = json.dumps(_graduation(_signals(), Tier.CORE))
    duplicate = text[:-1] + ',"plugin":"' + PLUGIN + '"}'
    for raw in (duplicate, "{", "[]", '{"schema": NaN}', "", "null"):
        with pytest.raises(EvidenceError):
            parse_evidence(raw)
    with pytest.raises(EvidenceError):
        parse_evidence(b"\xff\xfe")
    with pytest.raises(EvidenceError):
        parse_evidence("\ud800")


def test_the_reader_refuses_a_file_over_the_size_cap_and_takes_one_at_the_cap() -> None:
    with pytest.raises(EvidenceError, match="larger"):
        parse_evidence(b" " * (MAX_EVIDENCE_BYTES + 1))
    padded = json.dumps(_graduation(_signals(), Tier.CORE)).encode("utf-8")
    assert len(padded) < MAX_EVIDENCE_BYTES
    assert parse_evidence(padded + b" " * (MAX_EVIDENCE_BYTES - len(padded))).plugin == PLUGIN


def test_the_reader_limits_a_demotion_reason_to_280_printable_characters() -> None:
    clear = _demotion(dataclasses.replace(_signals(), current_tier=Tier.CORE))
    assert _read(_edited(clear, lambda p: p.__setitem__("reason", "x" * 280))).reason == "x" * 280
    for bad in ("x" * 281, "two\nlines", 7):
        with pytest.raises(EvidenceError):
            _read(_edited(clear, lambda p, bad=bad: p.__setitem__("reason", bad), seal=False))


def test_a_read_evidence_is_immutable_all_the_way_down() -> None:
    evidence = _read(_graduation(_signals(), Tier.CORE))
    assert isinstance(evidence.gates, tuple)
    with pytest.raises(TypeError):
        evidence.signals["plugin"] = "x"
    with pytest.raises(TypeError):
        evidence.signals["lint"]["blocking_failures"] = 9
    with pytest.raises(TypeError):
        evidence.gates[0].observed["x"] = 1
    with pytest.raises(dataclasses.FrozenInstanceError):
        evidence.plugin = "x"


def test_a_non_ascii_reason_is_hashed_in_the_canonical_form() -> None:
    clear = _demotion(dataclasses.replace(_signals(), current_tier=Tier.CORE))
    reasoned = _edited(clear, lambda p: p.__setitem__("reason", "décision des mainteneurs"))
    assert _read(reasoned).computed_sha256 == _independent_sha256(reasoned)
    assert _verify(reasoned, move=MOVE_DOWN) == ()
