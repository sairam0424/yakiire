"""demote: the automatic (a fired trigger) and the manual (a reason) demotion commits.

What is pinned here, on throwaway repositories that hold the market-min tree (one with the plugin in
the core tier, one with it in the always-on tier):

- `auto=True` needs a fired trigger of `evaluate_demotion`: the file is kind `demotion`, carries
  the three trigger rows (not gate rows) with `passed` true, and M2 `verify_evidence` finds
  nothing. With no trigger fired the demotion is refused (`MoveError`, exit 2) before any git call.
- `auto=False` needs a reason of 1 to 280 printable characters, refused before any git call
  otherwise, and the file carries it under the key `reason`; for a plugin whose triggers all
  stayed clear the rows say `passed` false and M2 accepts the file by its reason (V9).
- A move into the domain tier needs an area, a move into any other tier takes none, a target that
  is not below the tier of the plugin is refused, and so is a target that skips a tier.
- The commit is the pure move of `graduate`: every blob id and mode is kept, only the evidence
  file is added, the base is the only parent, no ref changes, the branch is
  `yakiire/demote-<plugin>-<from>-to-<to>` and the message is
  `demotion: move <plugin> from <from> to <to>`. The same preconditions hold at the base (a domain
  target needs its `AREA.yaml`).
"""

import dataclasses
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures, gitrepo, m3env
from tests.market.test_graduate import (
    CFG,
    CORE_PLUGIN,
    DOMAIN_PLUGIN,
    DOWN_FILE,
    IDENTITY,
    NAME,
    NO_EDITOR,
    NO_GIT,
    NOW,
    REASON,
    RUN_SH,
    WHEN,
    World,
    build_world,
    commit_text,
    core_record,
    demotable,
    domain_record,
    evidence_of,
    fixture_files,
    outside,
    ref_files,
    shapes,
    signals,
    tree_of,
    verify,
)
from yakiire.market.config_hash import config_sha256
from yakiire.market.demote import demote_plugin
from yakiire.market.demotion import evaluate_demotion
from yakiire.market.errors import exit_code_of
from yakiire.market.evidence import TierMove, parse_evidence
from yakiire.market.gate_models import GateEvidence
from yakiire.market.git_port import GitRunner
from yakiire.market.gitexec import GitExec
from yakiire.market.gitrunner import SubprocessGit
from yakiire.market.gittree import GitTreeEditor, MoveError, TreeEditor
from yakiire.market.graduate import MoveCommit
from yakiire.market.models import PluginRecord, Tier

# conftest.py is a judge file the guards refuse, so the guards are bound here, not collected.
no_network = fixtures.no_network
clean_git_env = m3env.clean_git_env
pytestmark = pytest.mark.usefixtures("no_network", "clean_git_env")

ALWAYS_ON_PLUGIN: Final = "plugins/always-on/data-analyst"
ALWAYS_ON_FILE: Final = "graduations/data-analyst/2026-12-20-always-on-to-core.json"
HEAD_HASH: Final = oracles.PLUGIN_HASHES[NAME]
BAD_REASONS: Final = ("", "   ", "x" * 281, "two\nlines", "tab\there")


def quiet() -> GateEvidence:
    """A core plugin that fires no trigger: no weekly score, and the fixture's own ablation."""
    return dataclasses.replace(signals(), current_tier=Tier.CORE, weekly_quality=())


def at_always_on(ev: GateEvidence) -> GateEvidence:
    return dataclasses.replace(ev, current_tier=Tier.ALWAYS_ON)


def always_on_record(ev: GateEvidence) -> PluginRecord:
    return domain_record(ev, tier=Tier.ALWAYS_ON, area=None, path=ALWAYS_ON_PLUGIN)


def build_always_on_world(tmp_path: Path) -> World:
    files = {
        (
            ALWAYS_ON_PLUGIN + path[len(CORE_PLUGIN) :]
            if path.startswith(CORE_PLUGIN + "/")
            else path
        ): data
        for path, data in fixture_files(at_core=True).items()
    }
    repo = gitrepo.make_repo(tmp_path)
    base = gitrepo.commit_files(
        repo, files, "market-min", WHEN, executable=(f"{ALWAYS_ON_PLUGIN}/{RUN_SH}",)
    )
    git = SubprocessGit(repo.git_dir, env=repo.env)
    return World(repo, base, git, GitTreeEditor(GitExec(repo.git_dir, env=repo.env)))


def run_demotion(
    *,
    git: GitRunner,
    editor: TreeEditor,
    ev: GateEvidence,
    base: str = "main",
    record: PluginRecord | None = None,
    to_tier: Tier = Tier.DOMAIN,
    area: str | None = "data",
    reason: str | None = REASON,
    auto: bool = False,
    now: datetime = NOW,
) -> MoveCommit:
    return demote_plugin(
        git=git,
        editor=editor,
        base_commit=base,
        record=record if record is not None else core_record(ev),
        ev=ev,
        cfg=CFG,
        to_tier=to_tier,
        area=area,
        config_sha256=config_sha256(CFG),
        now=now,
        identity=IDENTITY,
        reason=reason,
        auto=auto,
    )


def in_world(world: World, ev: GateEvidence, **options: Any) -> MoveCommit:
    return run_demotion(git=world.git, editor=world.editor, base=world.base, ev=ev, **options)


def without_git(ev: GateEvidence, **options: Any) -> MoveCommit:
    """A demotion that must be refused before any git call: any call on the runner would raise."""
    return run_demotion(git=NO_GIT, editor=NO_EDITOR, ev=ev, **options)


# --- the automatic demotion ---------------------------------------------------------------------


@pytest.mark.git
def test_an_automatic_demotion_records_the_fired_triggers_and_verifies_clean(
    tmp_path: Path,
) -> None:
    world = build_world(tmp_path, at_core=True)
    ev = demotable()
    assert evaluate_demotion(ev, CFG, now=NOW).passed
    moved = in_world(world, ev, reason=None, auto=True)
    data = evidence_of(world, moved)
    raw = json.loads(data)
    evidence = parse_evidence(data)
    assert (raw["kind"], evidence.kind, evidence.to_tier) == ("demotion", "demotion", Tier.DOMAIN)
    assert "gates" not in raw
    assert "reason" not in raw
    assert evidence.reason is None
    assert [row["id"] for row in raw["triggers"]] == ["D1", "D2", "D3"]
    assert {row["id"]: row["passed"] for row in raw["triggers"]}["D1"] is True
    assert raw["passed"] is True
    move = TierMove(NAME, Tier.CORE, Tier.DOMAIN)
    assert verify(data, move, HEAD_HASH, HEAD_HASH, ev) == ()


@pytest.mark.git
def test_an_automatic_demotion_is_the_pure_move_of_a_graduation_read_downwards(
    tmp_path: Path,
) -> None:
    world = build_world(tmp_path, at_core=True)
    refs_before = ref_files(world)
    moved = in_world(world, demotable(), reason=None, auto=True)
    before, after = tree_of(world, world.base), tree_of(world, moved.commit)
    assert shapes(after, DOMAIN_PLUGIN) == shapes(before, CORE_PLUGIN)
    assert set(outside(after, DOMAIN_PLUGIN)) == set(outside(before, CORE_PLUGIN)) | {DOWN_FILE}
    assert moved.evidence_path == DOWN_FILE
    assert moved.message == "demotion: move data-analyst from core to domain"
    assert moved.branch == "yakiire/demote-data-analyst-core-to-domain"
    assert moved.base_commit == world.base
    lines = commit_text(world, moved.commit).splitlines()
    assert [line for line in lines if line.startswith("parent ")] == [f"parent {world.base}"]
    assert ref_files(world) == refs_before


def test_an_automatic_demotion_without_a_fired_trigger_is_refused_before_any_git_call() -> None:
    ev = quiet()
    assert not evaluate_demotion(ev, CFG, now=NOW).passed
    for reason in (None, REASON):
        with pytest.raises(MoveError, match="no trigger fired") as refused:
            without_git(ev, reason=reason, auto=True)
        assert exit_code_of(refused.value) == 2


@pytest.mark.git
@pytest.mark.parametrize("auto", [True, False])
def test_a_reason_given_with_fired_triggers_is_recorded_next_to_the_trigger_rows(
    tmp_path: Path, auto: bool
) -> None:
    world = build_world(tmp_path, at_core=True)
    ev = demotable()
    moved = in_world(world, ev, reason=REASON, auto=auto)
    data = evidence_of(world, moved)
    raw = json.loads(data)
    assert raw["reason"] == REASON
    assert raw["kind"] == "demotion"
    assert raw["passed"] is True
    assert any(row["passed"] for row in raw["triggers"])
    assert parse_evidence(data).reason == REASON
    assert verify(data, TierMove(NAME, Tier.CORE, Tier.DOMAIN), HEAD_HASH, HEAD_HASH, ev) == ()


# --- the manual demotion ------------------------------------------------------------------------


def test_a_manual_demotion_without_a_reason_is_refused_before_any_git_call() -> None:
    with pytest.raises(MoveError, match="needs a reason") as refused:
        without_git(quiet(), reason=None)
    assert exit_code_of(refused.value) == 2


@pytest.mark.parametrize("auto", [False, True])
@pytest.mark.parametrize("reason", BAD_REASONS)
def test_a_reason_that_is_not_printable_text_of_1_to_280_characters_is_refused(
    reason: str, auto: bool
) -> None:
    with pytest.raises(MoveError, match="reason must be printable text"):
        without_git(demotable(), reason=reason, auto=auto)


@pytest.mark.git
def test_a_manual_demotion_of_a_quiet_plugin_carries_the_reason_and_verifies_clean(
    tmp_path: Path,
) -> None:
    world = build_world(tmp_path, at_core=True)
    ev = quiet()
    moved = in_world(world, ev, reason=REASON)
    data = evidence_of(world, moved)
    raw = json.loads(data)
    assert raw["reason"] == REASON
    assert raw["kind"] == "demotion"
    assert raw["passed"] is False
    assert [row["passed"] for row in raw["triggers"]] == [False, False, False]
    assert parse_evidence(data).reason == REASON
    assert verify(data, TierMove(NAME, Tier.CORE, Tier.DOMAIN), HEAD_HASH, HEAD_HASH, ev) == ()


def test_a_reason_of_exactly_280_characters_is_accepted_by_the_checks_before_git() -> None:
    reason = "x" * 280
    with pytest.raises(AttributeError):
        without_git(quiet(), reason=reason)


# --- the area and the direction -----------------------------------------------------------------


def test_a_demotion_into_the_domain_tier_needs_an_area_and_another_target_takes_none() -> None:
    with pytest.raises(MoveError, match="needs an area"):
        without_git(demotable(), area=None, auto=True)
    ev = at_always_on(demotable())
    with pytest.raises(MoveError, match="takes an area"):
        without_git(ev, record=always_on_record(ev), to_tier=Tier.CORE, area="data", auto=True)


@pytest.mark.parametrize(
    ("tier", "to_tier"),
    [
        (Tier.CORE, Tier.ALWAYS_ON),
        (Tier.CORE, Tier.CORE),
        (Tier.DOMAIN, Tier.CORE),
        (Tier.DOMAIN, Tier.DOMAIN),
        (Tier.ALWAYS_ON, Tier.ALWAYS_ON),
    ],
)
def test_a_demotion_that_does_not_go_down_is_refused_before_any_git_call(
    tier: Tier, to_tier: Tier
) -> None:
    ev = demotable()
    with pytest.raises(MoveError, match="moves a plugin down"):
        without_git(ev, record=domain_record(ev, tier=tier), to_tier=to_tier, auto=True)


def test_a_demotion_that_skips_a_tier_is_refused_before_any_git_call() -> None:
    ev = at_always_on(demotable())
    with pytest.raises(MoveError, match="another tier"):
        without_git(ev, record=always_on_record(ev), to_tier=Tier.DOMAIN, auto=True)


def test_a_naive_clock_is_a_value_error_before_any_git_call() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        without_git(demotable(), auto=True, now=datetime(2026, 12, 20))


@pytest.mark.git
def test_a_demotion_into_an_area_without_area_yaml_is_refused_at_the_base(tmp_path: Path) -> None:
    world = build_world(tmp_path, at_core=True)
    with pytest.raises(MoveError, match="area does not exist"):
        in_world(world, demotable(), area="other", auto=True)


# --- always-on to core --------------------------------------------------------------------------


@pytest.mark.git
def test_an_always_on_demotion_moves_the_folder_to_core_without_an_area(tmp_path: Path) -> None:
    world = build_always_on_world(tmp_path)
    ev = at_always_on(demotable())
    moved = in_world(
        world, ev, record=always_on_record(ev), to_tier=Tier.CORE, area=None, reason=None, auto=True
    )
    before, after = tree_of(world, world.base), tree_of(world, moved.commit)
    assert shapes(after, CORE_PLUGIN) == shapes(before, ALWAYS_ON_PLUGIN)
    assert set(outside(after, CORE_PLUGIN)) == set(outside(before, ALWAYS_ON_PLUGIN)) | {
        ALWAYS_ON_FILE
    }
    assert moved.plan.area is None
    assert moved.plan.dst_path == CORE_PLUGIN
    assert moved.evidence_path == ALWAYS_ON_FILE
    assert moved.message == "demotion: move data-analyst from always-on to core"
    assert moved.branch == "yakiire/demote-data-analyst-always-on-to-core"
    data = evidence_of(world, moved)
    assert parse_evidence(data).kind == "demotion"
    move = TierMove(NAME, Tier.ALWAYS_ON, Tier.CORE)
    assert verify(data, move, HEAD_HASH, HEAD_HASH, ev) == ()
