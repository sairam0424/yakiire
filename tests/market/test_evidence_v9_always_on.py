"""V9 of the tier-move evidence: a plugin enters always-on from core only (T7 follow-up of wave 4).

A graduation that carries a passing evidence used to be accepted for a move from the domain tier
straight to always-on. The always-on rows take the plugin to be core already (C1 is not asked
again and A1 reads the time of the CURRENT tier), so a domain plugin passed with its domain time
counted as core tenure. `graduate._check_graduation_path` refuses the move on the writer side;
V9 refuses it on the reader side, so a hand-written file cannot get around the writer.

DERIVED: the spec names no worked example of this refusal. The text is fixed and carries no value
read from the file (the clause tag at the end is the same one the other V9 messages use). `Tier`
has the three members always-on, core and domain, so the only source tier but core that can reach
always-on through a move is domain; the rule is written as "not core" so a tier added later is
refused too.

Mutation check: each of these turns the named tests red. Deleting the sub-rule (the domain tests),
refusing core as a source (the core test), putting the tier name of the file into the text (the
fixed-text test).
"""

import dataclasses
import json
import re
from collections.abc import Mapping
from datetime import UTC, date, datetime, timedelta
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.market.config_hash import config_sha256
from yakiire.market.config_load import load_config
from yakiire.market.config_model import MarketConfig
from yakiire.market.demotion import evaluate_demotion
from yakiire.market.evidence import GraduationEvidence, TierMove, parse_evidence, verify_evidence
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
ONE_DAY: Final = timedelta(days=1)
LAST_MONDAY: Final = date(2026, 12, 14)
ROOMY: Final = AlwaysOnBudget(10, 1_000, 1, 100)
PLUGIN: Final = "data-analyst"
FIXED_TEXT: Final = "a plugin enters always-on from core only (V9)"
MOVE_FROM_DOMAIN: Final = TierMove(PLUGIN, Tier.DOMAIN, Tier.ALWAYS_ON)
MOVE_FROM_CORE: Final = TierMove(PLUGIN, Tier.CORE, Tier.ALWAYS_ON)


def _config() -> MarketConfig:
    cfg = load_config(oracles.FIXTURE_ROOT)
    return dataclasses.replace(
        cfg, github=dataclasses.replace(cfg.github, graduation_authors=("@alice",))
    )


CFG: Final = _config()


def _signals() -> GateEvidence:
    return parse_gate_evidence((SIGNALS / "data-analyst-pass.json").read_bytes())


HEAD_HASH: Final = _signals().content_hash.removeprefix(PREFIX)


def _ready(tier: Tier) -> GateEvidence:
    """Evidence that passes every always-on row under the fixture config, from the given tier."""
    return dataclasses.replace(
        _signals(),
        current_tier=tier,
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


def _sealed(payload: Mapping[str, Any]) -> dict[str, Any]:
    body = {key: value for key, value in payload.items() if key != "evidence_sha256"}
    return {**body, "evidence_sha256": PREFIX + evidence_sha256_of(body)}


def _graduation(ev: GateEvidence, target: Tier) -> dict[str, Any]:
    result = evaluate_gates(target, ev, CFG, now=NOW, budget=ROOMY)
    payload = build_graduation_payload(
        result,
        ev,
        config_sha256=PREFIX + config_sha256(CFG),
        evaluated_at=NOW.strftime(STAMP),
    )
    return _sealed(payload)


def _demotion(ev: GateEvidence) -> dict[str, Any]:
    result = evaluate_demotion(ev, CFG, now=NOW)
    payload = build_graduation_payload(
        result,
        ev,
        config_sha256=PREFIX + config_sha256(CFG),
        evaluated_at=NOW.strftime(STAMP),
    )
    return _sealed(payload)


def _read(payload: Mapping[str, Any]) -> GraduationEvidence:
    return parse_evidence(json.dumps(payload).encode("utf-8"))


def _verify(payload: Mapping[str, Any], move: TierMove) -> tuple[CheckFinding, ...]:
    return verify_evidence(
        _read(payload),
        move=move,
        base_cfg=CFG,
        head_hash=HEAD_HASH,
        base_hash=HEAD_HASH,
        head_version="0.3.0",
        now=NOW,
        pr_author="alice",
        budget=ROOMY,
    )


def _tags(findings: tuple[CheckFinding, ...]) -> tuple[str, ...]:
    tags: list[str] = []
    for item in findings:
        match = re.search(r"\((V[0-9])\)$", item.message)
        assert match is not None, item.message
        tags.append(match.group(1))
    return tuple(sorted(tags))


def _domain_to_always_on() -> dict[str, Any]:
    """A graduation of a domain plugin to always-on whose own gates all pass."""
    payload = _graduation(_ready(Tier.DOMAIN), Tier.ALWAYS_ON)
    assert payload["passed"] is True
    assert (payload["from_tier"], payload["to_tier"]) == ("domain", "always-on")
    return payload


def test_a_passing_graduation_from_domain_to_always_on_is_a_v9_error() -> None:
    found = _verify(_domain_to_always_on(), MOVE_FROM_DOMAIN)
    assert _tags(found) == ("V9",)
    assert [item.severity.value for item in found] == ["error"]
    assert found[0].plugin == PLUGIN


def test_the_refusal_text_is_fixed_and_holds_no_value_read_from_the_file() -> None:
    payload = _domain_to_always_on()
    (found,) = _verify(payload, MOVE_FROM_DOMAIN)
    assert found.message == FIXED_TEXT
    for value in (payload["from_tier"], payload["plugin"], payload["version"]):
        assert value not in found.message


def test_the_refusal_says_to_move_to_core_first_and_not_to_regenerate_the_file() -> None:
    """A new evidence file cannot make the move legal, so the hint must not ask for one."""
    (found,) = _verify(_domain_to_always_on(), MOVE_FROM_DOMAIN)
    assert found.fix == "Graduate the plugin to core first, then from core to always-on."


def test_a_passing_graduation_from_core_to_always_on_has_no_v9_error() -> None:
    payload = _graduation(_ready(Tier.CORE), Tier.ALWAYS_ON)
    assert payload["passed"] is True
    assert _verify(payload, MOVE_FROM_CORE) == ()


def test_a_graduation_from_domain_to_core_is_unchanged() -> None:
    payload = _graduation(_signals(), Tier.CORE)
    assert _verify(payload, TierMove(PLUGIN, Tier.DOMAIN, Tier.CORE)) == ()


@pytest.mark.parametrize("target", [Tier.CORE, Tier.DOMAIN])
def test_a_demotion_out_of_always_on_is_unchanged(target: Tier) -> None:
    weeks = tuple(
        WeeklyQuality(LAST_MONDAY - timedelta(days=7 * back), 0.50, False)
        for back in reversed(range(2))
    )
    ev = dataclasses.replace(_signals(), current_tier=Tier.ALWAYS_ON, weekly_quality=weeks)
    payload = _demotion(ev)
    if target is Tier.DOMAIN:
        payload = _sealed({**payload, "to_tier": "domain"})
    found = _verify(payload, TierMove(PLUGIN, Tier.ALWAYS_ON, target))
    assert FIXED_TEXT not in [item.message for item in found]
    assert "V9" not in _tags(found)


def test_a_move_that_keeps_the_always_on_tier_keeps_its_own_v9_text() -> None:
    payload = _sealed({**_graduation(_ready(Tier.CORE), Tier.ALWAYS_ON), "from_tier": "always-on"})
    found = _verify(payload, TierMove(PLUGIN, Tier.ALWAYS_ON, Tier.ALWAYS_ON))
    assert "a move that keeps the tier is neither a graduation nor a demotion (V9)" in [
        item.message for item in found
    ]
    assert FIXED_TEXT not in [item.message for item in found]
