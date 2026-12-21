"""MK-019 tier move: injected pull requests in temporary git repositories, and the moves that pass.

What is pinned here, each case built as a real base commit and head commit with `prworld`:

- a pure move of data-analyst to core with fresh evidence passes (no finding), a demotion with a
  fired trigger passes, and an always-on move passes with the budget that the base always-on
  listing plus the candidate give (evidence that the test seals with the same numbers);
- the injections: an extra edit with the move (V3, so it is not a pure move), a move with no
  evidence file, two new evidence files, an old file that is edited instead of a new one (V1),
  `min_wilson_lb95` lowered to 0.5 in the echoed thresholds (V5), evidence older than seven days
  (V7), evidence whose content hash is another version's (V3), an author who is not listed (V8), a
  demotion with no fired trigger and no reason (V9), a file that is not evidence at all (V1), and a
  direct add to core or always-on outside `direct_add_allowlist`;
- a `yakiire.market.yaml` weakened in the same pull request: the gates are judged with the BASE
  config (V5 on the config digest), and MK-024 adds its info that the config changed;
- PROPOSAL (critic note on U17/U18): a lateral move (same tier, other area) needs no evidence and
  MK-019 stays silent; with no base nothing is reported and no skipped entry is added.

Mutants this module is written to catch: judging the evidence with the head config, accepting two
evidence files, accepting an edited (not new) file, allowing a direct add to core without the
allowlist, treating an extra edit as a pure move, and reporting with no base.
"""

import copy
import dataclasses
import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures, prworld
from tests.market.support.fakes import FakeInspector, FakeScanner
from yakiire.market import ci
from yakiire.market.checks.generated import ConfigChangedCheck
from yakiire.market.checks.tier_move import TierMoveCheck
from yakiire.market.ci_model import Check, CiEvent, CiOptions, ClaudeMode, PullContext
from yakiire.market.config import parse_config
from yakiire.market.config_hash import config_sha256
from yakiire.market.config_model import MarketConfig
from yakiire.market.demotion import evaluate_demotion
from yakiire.market.discover import CoreFolderHasher, discover_plugins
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
from yakiire.market.models import AblationVerdict, PluginRecord, Tier
from yakiire.market.ports import Ports
from yakiire.market.report import CheckFinding, CiReport, Severity
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = [pytest.mark.usefixtures("no_network"), pytest.mark.git]

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
ONE_DAY: Final = timedelta(days=1)
LAST_MONDAY: Final = date(2026, 12, 14)
STAMP: Final = "%Y-%m-%dT%H:%M:%SZ"
PREFIX: Final = "sha256:"
MODEL: Final = "us.anthropic.claude-sonnet-5-5"
CONFIG_FILE: Final = "yakiire.market.yaml"
MANIFEST: Final = ".claude-plugin/plugin.json"
DATA_ANALYST: Final = "plugins/domain/data/data-analyst"
CORE_PATH: Final = "plugins/core/data-analyst"
ALWAYS_ON_PATH: Final = "plugins/always-on/data-analyst"
EVIDENCE_PATH: Final = "graduations/data-analyst/2026-12-20.json"
SECOND_EVIDENCE_PATH: Final = "graduations/data-analyst/2026-12-20-again.json"
CHECK_ID: Final = "MK-019"

BASE_TEXT: Final = (oracles.FIXTURE_ROOT / CONFIG_FILE).read_text(encoding="utf-8")


def _swap(text: str, old: str, new: str) -> str:
    """`text` with the first `old` replaced; an `old` that is not there is a mistake in the test."""
    assert old in text
    return text.replace(old, new, 1)


CONFIG_TEXT: Final = _swap(BASE_TEXT, "graduation_authors: []", 'graduation_authors: ["@alice"]')
CORE_ALLOWED_TEXT: Final = _swap(
    CONFIG_TEXT, "direct_add_allowlist: []", "direct_add_allowlist: [newbie]"
)
WEAKENED_TEXT: Final = _swap(CONFIG_TEXT, "min_wilson_lb95: 0.80", "min_wilson_lb95: 0.50")
CFG: Final = parse_config(CONFIG_TEXT)


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


# --- the world ----------------------------------------------------------------------------------


def _now() -> datetime:
    return NOW


def _ports(world: prworld.PrWorld | None = None) -> Ports:
    return Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=None if world is None else world.git,
        clock=_now,
    )


def _pr(
    tmp_path: Path,
    *,
    base: Sequence[prworld.Op] = (),
    head: Sequence[prworld.Op] = (),
    config_text: str = CONFIG_TEXT,
) -> prworld.PrWorld:
    """A pull request whose base config is `config_text`, plus the ops of the base and the head."""
    config = prworld.Write(CONFIG_FILE, config_text.encode("utf-8"))
    return prworld.build_pr(tmp_path, base_files=[config, *base], head_files=list(head))


def _run(
    world: prworld.PrWorld,
    cfg: MarketConfig = CFG,
    *,
    checks: Sequence[Check] | None = None,
    head_cfg: MarketConfig | None = None,
    author: str = "alice",
) -> CiReport:
    return ci.run_ci(
        world.root,
        cfg,
        base=world.base,
        head=world.head,
        event=CiEvent.PULL_REQUEST,
        pr=PullContext(repo="acme/skills", number=7, head_sha=world.head, author=author),
        ports=_ports(world),
        claude_validate=ClaudeMode.NEVER,
        options=CiOptions(jobs=1),
        head_cfg=head_cfg,
        checks=[TierMoveCheck()] if checks is None else checks,
    )


def _mk19(report: CiReport) -> tuple[CheckFinding, ...]:
    return tuple(item for item in report.checks if item.id == CHECK_ID)


def _tags(items: Sequence[CheckFinding]) -> list[str]:
    """The clause at the end of every message, in order."""
    tags: list[str] = []
    for item in items:
        match = re.search(r"\((V[0-9])\)$", item.message)
        assert match is not None, item.message
        tags.append(match.group(1))
    return tags


def _records(tmp_path: Path) -> dict[str, PluginRecord]:
    tree = prworld.copy_fixture(tmp_path / "probe-tree")
    return {item.dir_name: item for item in discover_plugins(tree, CFG, _ports())}


def _manifest(name: str) -> bytes:
    body = {
        "name": name,
        "version": "0.1.0",
        "description": "A new plugin",
        "author": {"name": "Data team"},
        "license": "Apache-2.0",
    }
    return json.dumps(body).encode("utf-8")


# --- the evidence -------------------------------------------------------------------------------


def _signals() -> GateEvidence:
    raw = (oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json").read_bytes()
    return parse_gate_evidence(raw)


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


def _demotable() -> GateEvidence:
    """A core plugin whose two newest weekly scores are low: the D1 trigger fires."""
    weeks = tuple(
        WeeklyQuality(LAST_MONDAY - timedelta(days=7 * back), 0.50, False)
        for back in reversed(range(2))
    )
    return dataclasses.replace(_signals(), current_tier=Tier.CORE, weekly_quality=weeks)


def _sealed(payload: Mapping[str, Any]) -> dict[str, Any]:
    body = {key: value for key, value in payload.items() if key != "evidence_sha256"}
    return {**body, "evidence_sha256": PREFIX + evidence_sha256_of(body)}


def _graduation(
    ev: GateEvidence,
    target: Tier,
    cfg: MarketConfig = CFG,
    *,
    budget: AlwaysOnBudget | None = None,
    when: datetime = NOW,
) -> dict[str, Any]:
    result = evaluate_gates(target, ev, cfg, now=when, budget=budget)
    payload = build_graduation_payload(
        result, ev, config_sha256=PREFIX + config_sha256(cfg), evaluated_at=when.strftime(STAMP)
    )
    return _sealed(payload)


def _demotion(ev: GateEvidence, cfg: MarketConfig = CFG) -> dict[str, Any]:
    result = evaluate_demotion(ev, cfg, now=NOW)
    payload = build_graduation_payload(
        result, ev, config_sha256=PREFIX + config_sha256(cfg), evaluated_at=NOW.strftime(STAMP)
    )
    return _sealed(payload)


def _file(payload: Mapping[str, Any], path: str = EVIDENCE_PATH) -> prworld.Write:
    return prworld.Write(path, json.dumps(payload).encode("utf-8"))


def _up(payload: Mapping[str, Any] | None = None) -> list[prworld.Op]:
    """The ops of a graduation of data-analyst to core, with its (default passing) evidence."""
    body = _graduation(_signals(), Tier.CORE) if payload is None else payload
    return [prworld.Move(DATA_ANALYST, CORE_PATH), _file(body)]


# --- moves that pass ----------------------------------------------------------------------------


def test_the_fixture_hash_the_evidence_relies_on_is_the_real_one(tmp_path: Path) -> None:
    record = _records(tmp_path)["data-analyst"]
    assert record.content_hash == oracles.PLUGIN_HASHES_PREFIXED["data-analyst"]


def test_a_pure_move_with_fresh_evidence_passes(tmp_path: Path) -> None:
    world = _pr(tmp_path, head=_up())
    report = _run(world)
    assert [(item.name, item.change) for item in report.changed_plugins] == [
        ("data-analyst", "moved")
    ]
    assert _mk19(report) == ()
    assert report.summary.errors == 0


def test_a_demotion_with_a_fired_trigger_passes(tmp_path: Path) -> None:
    ops: list[prworld.Op] = [prworld.Move(CORE_PATH, DATA_ANALYST), _file(_demotion(_demotable()))]
    world = _pr(tmp_path, base=[prworld.Move(DATA_ANALYST, CORE_PATH)], head=ops)
    assert _mk19(_run(world)) == ()


def test_an_always_on_move_passes_with_the_budget_of_the_base_listing(tmp_path: Path) -> None:
    records = _records(tmp_path)
    existing, candidate = records["pr-tools"], records["data-analyst"]
    budget = AlwaysOnBudget(
        len(existing.skills), existing.listing_chars, len(candidate.skills), candidate.listing_chars
    )
    payload = _graduation(_ready(), Tier.ALWAYS_ON, budget=budget)
    ops: list[prworld.Op] = [prworld.Move(CORE_PATH, ALWAYS_ON_PATH), _file(payload)]
    world = _pr(tmp_path, base=[prworld.Move(DATA_ANALYST, CORE_PATH)], head=ops)
    assert _mk19(_run(world)) == ()


def test_a_lateral_move_needs_no_evidence(tmp_path: Path) -> None:
    world = _pr(tmp_path, head=[prworld.Move(DATA_ANALYST, "plugins/domain/ops/data-analyst")])
    report = _run(world)
    assert [(item.name, item.tier, item.change) for item in report.changed_plugins] == [
        ("data-analyst", Tier.DOMAIN, "moved")
    ]
    assert _mk19(report) == ()


def test_a_direct_add_on_the_allowlist_and_a_domain_add_are_silent(tmp_path: Path) -> None:
    added = [
        prworld.Write(f"plugins/core/newbie/{MANIFEST}", _manifest("newbie")),
        prworld.Write(f"plugins/domain/data/other/{MANIFEST}", _manifest("other")),
    ]
    world = _pr(tmp_path, head=added, config_text=CORE_ALLOWED_TEXT)
    report = _run(world, parse_config(CORE_ALLOWED_TEXT))
    assert {item.name for item in report.changed_plugins} == {"newbie", "other"}
    assert _mk19(report) == ()


def test_with_no_base_nothing_is_reported_and_nothing_is_skipped(tmp_path: Path) -> None:
    tree = prworld.copy_fixture(tmp_path / "tree")
    prworld.apply_ops(tree, [prworld.Write(f"plugins/core/newbie/{MANIFEST}", _manifest("newbie"))])
    report = ci.run_ci(
        tree,
        CFG,
        base=None,
        head="HEAD",
        event=CiEvent.LOCAL,
        pr=PullContext(repo="acme/skills", number=7, head_sha="9f3c1d2" + "0" * 33, author="octo"),
        ports=_ports(),
        claude_validate=ClaudeMode.NEVER,
        options=CiOptions(jobs=1),
        checks=[TierMoveCheck()],
    )
    assert {item.change for item in report.changed_plugins} == {"added"}
    assert report.checks == ()


# --- V1: the evidence file ----------------------------------------------------------------------


def test_a_move_with_no_evidence_file_is_an_error(tmp_path: Path) -> None:
    world = _pr(tmp_path, head=[prworld.Move(DATA_ANALYST, CORE_PATH)])
    (found,) = _mk19(_run(world))
    assert found.severity == Severity.ERROR
    assert found.plugin == "data-analyst"
    assert "exactly one new evidence file" in found.message
    assert "found none" in found.message
    assert _tags([found]) == ["V1"]


def test_two_new_evidence_files_are_an_error(tmp_path: Path) -> None:
    payload = _graduation(_signals(), Tier.CORE)
    ops = [*_up(payload), _file(payload, SECOND_EVIDENCE_PATH)]
    (found,) = _mk19(_run(_pr(tmp_path, head=ops)))
    assert "found 2" in found.message
    assert _tags([found]) == ["V1"]


def test_an_edited_old_file_is_not_a_new_evidence_file(tmp_path: Path) -> None:
    older = _graduation(_signals(), Tier.CORE, when=NOW - 30 * ONE_DAY)
    newer = _graduation(_signals(), Tier.CORE)
    world = _pr(
        tmp_path,
        base=[_file(older, EVIDENCE_PATH)],
        head=[prworld.Move(DATA_ANALYST, CORE_PATH), _file(newer, EVIDENCE_PATH)],
    )
    (found,) = _mk19(_run(world))
    assert "found none" in found.message
    assert "edited does not count" in found.message


@pytest.mark.parametrize("raw", [b"this is not json", b'{"schema": "yakiire.market.graduation/1"}'])
def test_a_file_that_is_not_evidence_is_a_finding_not_a_crash(tmp_path: Path, raw: bytes) -> None:
    ops: list[prworld.Op] = [
        prworld.Move(DATA_ANALYST, CORE_PATH),
        prworld.Write(EVIDENCE_PATH, raw),
    ]
    (found,) = _mk19(_run(_pr(tmp_path, head=ops)))
    assert found.severity == Severity.ERROR
    assert "not valid" in found.message
    assert _tags([found]) == ["V1"]
    assert found.path == EVIDENCE_PATH


# --- V2..V9: what the evidence says -------------------------------------------------------------


def test_an_extra_edit_with_the_move_is_not_a_pure_move(tmp_path: Path) -> None:
    ops = [*_up(), prworld.Write(f"{CORE_PATH}/NOTES.md", b"one more file\n")]
    (found,) = _mk19(_run(_pr(tmp_path, head=ops)))
    assert _tags([found]) == ["V3"]
    assert "at head" in found.message
    assert found.path == EVIDENCE_PATH


def test_evidence_of_another_version_fails_on_both_hashes(tmp_path: Path) -> None:
    other = dataclasses.replace(_signals(), content_hash=PREFIX + "ab" * 32)
    found = _mk19(_run(_pr(tmp_path, head=_up(_graduation(other, Tier.CORE)))))
    assert sorted(_tags(found)).count("V3") == 2
    assert {item.severity for item in found} == {Severity.ERROR}


def test_a_lowered_echoed_threshold_fails_v5(tmp_path: Path) -> None:
    payload = copy.deepcopy(_graduation(_signals(), Tier.CORE))
    (row,) = [item for item in payload["gates"] if item["id"] == "C3"]
    assert row["threshold"]["min_lb95"] == 0.8
    row["threshold"]["min_lb95"] = 0.5
    (found,) = _mk19(_run(_pr(tmp_path, head=_up(_sealed(payload)))))
    assert _tags([found]) == ["V5"]
    assert "gate C3" in found.message
    assert "differs from the base config" in found.message


def test_evidence_older_than_seven_days_fails_v7(tmp_path: Path) -> None:
    old = _graduation(_signals(), Tier.CORE, when=NOW - 8 * ONE_DAY)
    found = _mk19(_run(_pr(tmp_path, head=_up(old))))
    assert "V7" in _tags(found)
    assert any("older than gates.evidence_max_age_days" in item.message for item in found)


def test_an_author_who_is_not_listed_fails_v8(tmp_path: Path) -> None:
    found = _mk19(_run(_pr(tmp_path, head=_up()), author="mallory"))
    assert _tags(found) == ["V8"]
    assert found[0].severity == Severity.ERROR


def test_a_demotion_with_no_trigger_and_no_reason_fails_v9(tmp_path: Path) -> None:
    clear = _demotion(dataclasses.replace(_signals(), current_tier=Tier.CORE))
    ops: list[prworld.Op] = [prworld.Move(CORE_PATH, DATA_ANALYST), _file(clear)]
    world = _pr(tmp_path, base=[prworld.Move(DATA_ANALYST, CORE_PATH)], head=ops)
    found = _mk19(_run(world))
    assert _tags(found) == ["V9"]
    assert "no fired trigger and no reason" in found[0].message


# --- the config ---------------------------------------------------------------------------------


def test_a_config_weakened_in_the_same_pull_request_is_judged_with_the_base(
    tmp_path: Path,
) -> None:
    weakened = parse_config(WEAKENED_TEXT)
    assert config_sha256(weakened) != config_sha256(CFG)
    evidence = _graduation(_signals(), Tier.CORE, weakened)
    ops = [*_up(evidence), prworld.Write(CONFIG_FILE, WEAKENED_TEXT.encode("utf-8"))]
    world = _pr(tmp_path, head=ops)
    report = _run(world, CFG, head_cfg=weakened, checks=[TierMoveCheck(), ConfigChangedCheck()])
    found = _mk19(report)
    assert "V5" in _tags(found)
    assert any("config_sha256 differs from the base config" in item.message for item in found)
    (changed,) = [item for item in report.checks if item.id == "MK-024"]
    assert changed.severity == Severity.INFO
    assert not changed.skipped


# --- direct add ---------------------------------------------------------------------------------


@pytest.mark.parametrize("tier", ["core", "always-on"])
def test_a_direct_add_outside_the_allowlist_is_an_error(tmp_path: Path, tier: str) -> None:
    added = prworld.Write(f"plugins/{tier}/newbie/{MANIFEST}", _manifest("newbie"))
    (found,) = _mk19(_run(_pr(tmp_path, head=[added])))
    assert found.severity == Severity.ERROR
    assert found.plugin == "newbie"
    assert found.path == f"plugins/{tier}/newbie"
    assert f"tiers.{tier}.direct_add_allowlist" in found.message
