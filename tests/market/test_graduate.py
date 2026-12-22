"""graduate: a tier move is a pure directory move plus one evidence file, built as a commit object.

What is pinned here, on throwaway bare repositories that hold the market-min tree:

- data-analyst moved from domain to core keeps every blob id, mode (the execute bit of run.sh
  included) and size, changes no file outside the plugin folder, adds exactly the file
  `graduations/data-analyst/2026-12-20-domain-to-core.json`, and the commit has the base commit as
  its only parent, the tree it reports, the message `<kind>: move <plugin> from <from> to <to>` and
  the date it was given. No ref of the repository changes.
- The evidence file is read back by M2: `verify_evidence` with the folder hash of the base and of
  the moved folder (both the golden of the fixture) finds nothing, and one byte changed in
  `plugin.json` after the move is a V3 finding. The digest of the BASE configuration is echoed as
  given.
- A failing gate is refused without a reason; with a reason the file records `passed` false and CI
  V9 still refuses it. A destination folder, an evidence path, a missing source folder and a
  missing area at the base are refused, an evidence file of another plugin, version, hash or tier
  is refused, and the refusals that need no git happen before any git call.
- `plan_tier_move` is a table; a demotion goes through the same `commit_tier_move`.
"""

import dataclasses
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Final, Literal, cast

import pytest

from tests.market import oracles
from tests.market.support import adrhash, fixtures, gitrepo, m3env, records
from yakiire.market.config_hash import config_sha256
from yakiire.market.config_load import load_config
from yakiire.market.config_model import MarketConfig
from yakiire.market.demotion import evaluate_demotion
from yakiire.market.errors import EvidenceError, MarketError, exit_code_of
from yakiire.market.evidence import TierMove, parse_evidence, verify_evidence
from yakiire.market.gate_models import GateEvidence, WeeklyQuality
from yakiire.market.gates import evaluate_gates
from yakiire.market.git_port import ArchiveCaps, GitRunner, Identity, TreeEntry
from yakiire.market.gitexec import GitExec
from yakiire.market.gitrunner import SubprocessGit
from yakiire.market.gittree import GitTreeEditor, MoveError, TreeEditor
from yakiire.market.graduate import (
    MoveCommit,
    TierMovePlan,
    commit_tier_move,
    graduate_plugin,
    plan_tier_move,
)
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guards are bound here, not collected.
no_network = fixtures.no_network
clean_git_env = m3env.clean_git_env
pytestmark = pytest.mark.usefixtures("no_network", "clean_git_env")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
WHEN: Final = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
IDENTITY: Final = Identity("Market Mover", "mover@example.invalid")
NAME: Final = "data-analyst"
DOMAIN_PLUGIN: Final = "plugins/domain/data/data-analyst"
CORE_PLUGIN: Final = "plugins/core/data-analyst"
RUN_SH: Final = "skills/run-query/scripts/run.sh"
PLUGIN_JSON: Final = ".claude-plugin/plugin.json"
UP_FILE: Final = "graduations/data-analyst/2026-12-20-domain-to-core.json"
DOWN_FILE: Final = "graduations/data-analyst/2026-12-20-core-to-domain.json"
REASON: Final = "the maintainers asked for it"
SENTINEL_DIGEST: Final = "ab" * 32
LAST_MONDAY: Final = date(2026, 12, 14)
MAX_EVIDENCE: Final = 1_048_576
CLAUSE: Final = re.compile(r"\((V[0-9])\)$")
NO_GIT: Final = cast(GitRunner, object())  # any call on it is an AttributeError
NO_EDITOR: Final = cast(TreeEditor, object())


def _config() -> MarketConfig:
    cfg = load_config(oracles.FIXTURE_ROOT)
    return dataclasses.replace(
        cfg, github=dataclasses.replace(cfg.github, graduation_authors=("@alice",))
    )


CFG: Final = _config()


def signals(name: str = "data-analyst-pass") -> GateEvidence:
    return parse_gate_evidence((oracles.FIXTURE_ROOT / "signals" / f"{name}.json").read_bytes())


def demotable() -> GateEvidence:
    """A core plugin whose two newest weekly scores are low: the D1 trigger fires."""
    weeks = tuple(
        WeeklyQuality(LAST_MONDAY - timedelta(days=7 * back), 0.50, False)
        for back in reversed(range(2))
    )
    return dataclasses.replace(signals(), current_tier=Tier.CORE, weekly_quality=weeks)


def domain_record(ev: GateEvidence, **overrides: Any) -> PluginRecord:
    base = records.make_record(
        name=NAME,
        dir_name=NAME,
        version=ev.version,
        tier=Tier.DOMAIN,
        area="data",
        path=DOMAIN_PLUGIN,
        content_hash=ev.content_hash,
    )
    return dataclasses.replace(base, **overrides)


def core_record(ev: GateEvidence) -> PluginRecord:
    return domain_record(ev, tier=Tier.CORE, area=None, path=CORE_PLUGIN)


# --- a throwaway repository with the market-min tree --------------------------------------------


@dataclass(frozen=True)
class World:
    repo: gitrepo.Repo
    base: str
    git: SubprocessGit
    editor: GitTreeEditor


def fixture_files(*, at_core: bool = False) -> dict[str, bytes]:
    root = oracles.FIXTURE_ROOT
    files = {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }
    if not at_core:
        return files
    return {
        (
            CORE_PLUGIN + path[len(DOMAIN_PLUGIN) :]
            if path.startswith(DOMAIN_PLUGIN + "/")
            else path
        ): data
        for path, data in files.items()
    }


def build_world(
    tmp_path: Path, *, at_core: bool = False, extra: dict[str, bytes] | None = None
) -> World:
    folder = CORE_PLUGIN if at_core else DOMAIN_PLUGIN
    files = {**fixture_files(at_core=at_core), **(extra or {})}
    repo = gitrepo.make_repo(tmp_path)
    base = gitrepo.commit_files(repo, files, "market-min", WHEN, executable=(f"{folder}/{RUN_SH}",))
    git = SubprocessGit(repo.git_dir, env=repo.env)
    return World(repo, base, git, GitTreeEditor(GitExec(repo.git_dir, env=repo.env)))


def graduate(
    world: World,
    ev: GateEvidence | None = None,
    *,
    record: PluginRecord | None = None,
    base: str | None = None,
    to_tier: Tier = Tier.CORE,
    digest: str | None = None,
    reason: str | None = None,
) -> MoveCommit:
    evidence = ev if ev is not None else signals()
    return graduate_plugin(
        git=world.git,
        editor=world.editor,
        base_commit=base if base is not None else world.base,
        record=record if record is not None else domain_record(evidence),
        ev=evidence,
        cfg=CFG,
        to_tier=to_tier,
        config_sha256=digest if digest is not None else config_sha256(CFG),
        now=NOW,
        identity=IDENTITY,
        reason=reason,
    )


def tree_of(world: World, ref: str) -> dict[str, TreeEntry]:
    return {entry.path: entry for entry in world.git.ls_tree(ref)}


def shapes(files: dict[str, TreeEntry], folder: str) -> dict[str, tuple[str, str, str, int | None]]:
    """What a folder holds, by path below it: mode, kind, object id and size."""
    return {
        path.removeprefix(folder + "/"): (entry.mode, entry.kind, entry.oid, entry.size)
        for path, entry in files.items()
        if path.startswith(folder + "/")
    }


def outside(files: dict[str, TreeEntry], folder: str) -> dict[str, TreeEntry]:
    return {path: entry for path, entry in files.items() if not path.startswith(folder + "/")}


def commit_text(world: World, commit: str) -> str:
    return gitrepo.git_ok(world.repo, ["cat-file", "-p", "--", commit]).decode("utf-8")


def ref_files(world: World) -> dict[str, bytes]:
    refs = world.repo.git_dir / "refs"
    return {
        path.relative_to(refs).as_posix(): path.read_bytes()
        for path in refs.rglob("*")
        if path.is_file()
    }


def evidence_of(world: World, moved: MoveCommit) -> bytes:
    return world.git.show(moved.commit, moved.evidence_path, max_bytes=MAX_EVIDENCE)


def folder_hash(world: World, tmp_path: Path, ref: str, folder: str, name: str) -> str:
    dest = tmp_path / name
    world.git.archive_to(ref, folder, dest, ArchiveCaps())
    return adrhash.folder_hash(dest)


def tags_of(findings: tuple[object, ...]) -> tuple[str, ...]:
    tags: list[str] = []
    for item in findings:
        match = CLAUSE.search(str(getattr(item, "message", "")))
        assert match is not None, item
        tags.append(match.group(1))
    return tuple(sorted(tags))


def verify(
    data: bytes, move: TierMove, head_hash: str, base_hash: str, ev: GateEvidence
) -> tuple[str, ...]:
    findings = verify_evidence(
        parse_evidence(data),
        move=move,
        base_cfg=CFG,
        head_hash=head_hash,
        base_hash=base_hash,
        head_version=ev.version,
        now=NOW,
        pr_author="alice",
    )
    return tags_of(findings)


# --- the move is pure ---------------------------------------------------------------------------


@pytest.mark.git
def test_a_graduation_moves_the_folder_byte_for_byte_and_adds_one_evidence_file(
    tmp_path: Path,
) -> None:
    world = build_world(tmp_path)
    moved = graduate(world)
    before, after = tree_of(world, world.base), tree_of(world, moved.commit)
    folder = shapes(before, DOMAIN_PLUGIN)
    assert folder
    assert folder[RUN_SH][0] == "100755"
    assert shapes(after, CORE_PLUGIN) == folder
    assert not any(path.startswith(DOMAIN_PLUGIN + "/") for path in after)
    rest_before, rest_after = outside(before, DOMAIN_PLUGIN), outside(after, CORE_PLUGIN)
    assert set(rest_after) == set(rest_before) | {UP_FILE}
    assert all(rest_after[path] == entry for path, entry in rest_before.items())
    assert moved.evidence_path == UP_FILE


@pytest.mark.git
def test_the_commit_has_the_base_as_its_only_parent_and_the_message_of_the_move(
    tmp_path: Path,
) -> None:
    world = build_world(tmp_path)
    moved = graduate(world)
    lines = commit_text(world, moved.commit).splitlines()
    assert [line for line in lines if line.startswith("parent ")] == [f"parent {world.base}"]
    assert lines[0] == f"tree {moved.tree}"
    assert lines[-1] == "graduation: move data-analyst from domain to core"
    assert moved.message == lines[-1]
    assert moved.base_commit == world.base
    assert moved.branch == "yakiire/graduate-data-analyst-domain-to-core"
    assert any(
        f" {int(NOW.timestamp())} +0000" in line for line in lines if line.startswith("committer ")
    )
    assert moved.plan == TierMovePlan(
        NAME, Tier.DOMAIN, Tier.CORE, DOMAIN_PLUGIN, CORE_PLUGIN, None
    )


@pytest.mark.git
def test_a_graduation_writes_no_ref_and_leaves_the_base_commit_alone(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    refs = ref_files(world)
    graduate(world)
    assert ref_files(world) == refs
    assert world.git.rev_parse("main") == world.base


@pytest.mark.git
def test_a_branch_name_of_the_base_is_resolved_to_the_commit_id(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    moved = graduate(world, base="main")
    assert moved.base_commit == world.base
    assert f"parent {world.base}" in commit_text(world, moved.commit)


# --- the evidence file is what M2 reads -----------------------------------------------------------


@pytest.mark.git
def test_the_evidence_file_verifies_clean_against_the_folder_hash_of_both_ends(
    tmp_path: Path,
) -> None:
    world = build_world(tmp_path)
    ev = signals()
    moved = graduate(world, ev)
    base_hash = folder_hash(world, tmp_path, world.base, DOMAIN_PLUGIN, "base")
    head_hash = folder_hash(world, tmp_path, moved.commit, CORE_PLUGIN, "head")
    golden = oracles.PLUGIN_HASHES[NAME]
    assert base_hash == head_hash == golden == ev.content_hash.removeprefix("sha256:")
    data = evidence_of(world, moved)
    assert verify(data, TierMove(NAME, Tier.DOMAIN, Tier.CORE), head_hash, base_hash, ev) == ()
    evidence = parse_evidence(data)
    assert evidence.kind == "graduation"
    assert evidence.passed is True
    assert evidence.evidence_sha256 == evidence.computed_sha256 == moved.evidence_sha256
    assert data.count(b"sha256:") >= 3


@pytest.mark.git
def test_one_byte_changed_after_the_move_is_a_v3_finding(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    ev = signals()
    moved = graduate(world, ev)
    dest = tmp_path / "variant"
    world.git.archive_to(moved.commit, CORE_PLUGIN, dest, ArchiveCaps())
    manifest = dest / PLUGIN_JSON
    original = manifest.read_bytes()
    manifest.write_bytes(original.replace(b"data-analyst", b"data-analyzt", 1))
    changed = adrhash.folder_hash(dest)
    assert changed != oracles.PLUGIN_HASHES[NAME]
    base_hash = oracles.PLUGIN_HASHES[NAME]
    move = TierMove(NAME, Tier.DOMAIN, Tier.CORE)
    assert verify(evidence_of(world, moved), move, changed, base_hash, ev) == ("V3",)


@pytest.mark.git
def test_the_digest_of_the_base_configuration_is_written_as_given(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    moved = graduate(world, digest=SENTINEL_DIGEST)
    evidence = parse_evidence(evidence_of(world, moved))
    assert evidence.config_sha256 == SENTINEL_DIGEST
    assert config_sha256(CFG) != SENTINEL_DIGEST


# --- the gates ----------------------------------------------------------------------------------


@pytest.mark.git
def test_a_failing_gate_is_refused_without_a_reason_and_nothing_is_committed(
    tmp_path: Path,
) -> None:
    world = build_world(tmp_path)
    ev = signals("data-analyst-fail-error")
    assert not evaluate_gates(Tier.CORE, ev, CFG, now=NOW).passed
    refs = ref_files(world)
    with pytest.raises(MoveError) as refused:
        graduate(world, ev)
    assert exit_code_of(refused.value) == 2
    assert ref_files(world) == refs


@pytest.mark.git
def test_a_failing_gate_with_a_reason_records_passed_false_and_ci_still_refuses_it(
    tmp_path: Path,
) -> None:
    world = build_world(tmp_path)
    ev = signals("data-analyst-fail-error")
    moved = graduate(world, ev, reason=REASON)
    data = evidence_of(world, moved)
    assert parse_evidence(data).passed is False
    assert REASON.encode() not in data
    head = oracles.PLUGIN_HASHES[NAME]
    assert "V9" in verify(data, TierMove(NAME, Tier.DOMAIN, Tier.CORE), head, head, ev)


@pytest.mark.parametrize("reason", ["", "   ", "x" * 281, "two\nlines"])
def test_a_bad_reason_is_refused_before_any_git_call(reason: str) -> None:
    ev = signals("data-analyst-fail-error")
    with pytest.raises(MoveError):
        graduate_plugin(
            git=NO_GIT,
            editor=NO_EDITOR,
            base_commit="main",
            record=domain_record(ev),
            ev=ev,
            cfg=CFG,
            to_tier=Tier.CORE,
            config_sha256=config_sha256(CFG),
            now=NOW,
            identity=IDENTITY,
            reason=reason,
        )


# --- the preconditions at the base --------------------------------------------------------------


@pytest.mark.git
def test_a_destination_folder_that_exists_is_refused(tmp_path: Path) -> None:
    world = build_world(tmp_path, extra={f"{CORE_PLUGIN}/README.md": b"squatter\n"})
    with pytest.raises(MoveError) as refused:
        graduate(world)
    assert "squatter" not in str(refused.value)
    assert exit_code_of(refused.value) == 2


@pytest.mark.git
def test_an_evidence_path_that_exists_is_refused(tmp_path: Path) -> None:
    world = build_world(tmp_path, extra={UP_FILE: b"{}\n"})
    with pytest.raises(EvidenceError) as refused:
        graduate(world)
    assert exit_code_of(refused.value) == 2


@pytest.mark.git
def test_a_source_folder_that_is_empty_at_the_base_is_refused(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    files = {
        path: data for path, data in fixture_files().items() if not path.startswith(DOMAIN_PLUGIN)
    }
    bare = gitrepo.commit_files(world.repo, files, "no plugin", WHEN, branch=None)
    with pytest.raises(MoveError):
        graduate(world, base=bare)


@pytest.mark.git
def test_a_demotion_into_an_area_without_area_yaml_is_refused(tmp_path: Path) -> None:
    world = build_world(tmp_path, at_core=True)
    ev = demotable()
    with pytest.raises(MoveError):
        demote(world, ev, area="nowhere")


@pytest.mark.git
def test_evidence_about_another_plugin_version_hash_or_tier_is_refused(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    ev = signals()
    other_hash = "sha256:" + "0" * 64
    cases = (
        dataclasses.replace(ev, plugin="other-plugin"),
        dataclasses.replace(ev, version="9.9.9"),
        dataclasses.replace(ev, content_hash=other_hash),
        dataclasses.replace(ev, current_tier=Tier.CORE),
    )
    for wrong in cases:
        with pytest.raises(EvidenceError):
            graduate(world, wrong, record=domain_record(ev))


def test_the_refusals_that_need_no_git_happen_before_any_git_call() -> None:
    ev = signals()
    result = evaluate_gates(Tier.CORE, ev, CFG, now=NOW)
    misfits: tuple[tuple[Literal["graduation", "demotion"], Tier], ...] = (
        ("demotion", Tier.CORE),
        ("graduation", Tier.DOMAIN),
    )
    for kind, target in misfits:
        with pytest.raises(MarketError):
            commit_tier_move(
                kind=kind,
                result=result,
                git=NO_GIT,
                editor=NO_EDITOR,
                base_commit="main",
                record=domain_record(ev),
                ev=ev,
                to_tier=target,
                area="data",
                config_sha256=config_sha256(CFG),
                now=NOW,
                identity=IDENTITY,
                reason=None,
            )
    with pytest.raises(ValueError):
        graduate_plugin(
            git=NO_GIT,
            editor=NO_EDITOR,
            base_commit="main",
            record=domain_record(ev),
            ev=ev,
            cfg=CFG,
            to_tier=Tier.CORE,
            config_sha256=config_sha256(CFG),
            now=datetime(2026, 12, 20),
            identity=IDENTITY,
        )


def test_a_graduation_that_does_not_go_up_is_refused_before_any_git_call() -> None:
    ev = dataclasses.replace(signals(), current_tier=Tier.CORE)
    for record, target in ((core_record(ev), Tier.DOMAIN), (core_record(ev), Tier.CORE)):
        with pytest.raises(MoveError):
            graduate_plugin(
                git=NO_GIT,
                editor=NO_EDITOR,
                base_commit="main",
                record=record,
                ev=ev,
                cfg=CFG,
                to_tier=target,
                area="data",
                config_sha256=config_sha256(CFG),
                now=NOW,
                identity=IDENTITY,
            )


def test_a_plugin_enters_always_on_from_core_only_before_any_git_call() -> None:
    ev = signals()
    result = evaluate_gates(Tier.ALWAYS_ON, ev, CFG, now=NOW, budget=None)
    with pytest.raises(MoveError, match="always-on from core only"):
        graduate_plugin(
            git=NO_GIT,
            editor=NO_EDITOR,
            base_commit="main",
            record=domain_record(ev),
            ev=ev,
            cfg=CFG,
            to_tier=Tier.ALWAYS_ON,
            config_sha256=config_sha256(CFG),
            now=NOW,
            identity=IDENTITY,
            reason="a reason does not lift a structural rule",
        )
    with pytest.raises(MoveError, match="always-on from core only"):
        commit_tier_move(
            kind="graduation",
            result=result,
            git=NO_GIT,
            editor=NO_EDITOR,
            base_commit="main",
            record=domain_record(ev),
            ev=ev,
            to_tier=Tier.ALWAYS_ON,
            area=None,
            config_sha256=config_sha256(CFG),
            now=NOW,
            identity=IDENTITY,
            reason=None,
        )


@pytest.mark.git
def test_a_core_plugin_still_graduates_to_always_on(tmp_path: Path) -> None:
    world = build_world(tmp_path, at_core=True)
    ev = dataclasses.replace(signals(), current_tier=Tier.CORE)
    moved = graduate(world, ev, record=core_record(ev), to_tier=Tier.ALWAYS_ON, reason="a reason")
    assert (moved.plan.from_tier, moved.plan.to_tier) == (Tier.CORE, Tier.ALWAYS_ON)


# --- a demotion goes through the same commit ----------------------------------------------------


def demote(world: World, ev: GateEvidence, *, area: str | None = "data") -> MoveCommit:
    result = evaluate_demotion(ev, CFG, now=NOW)
    assert result.passed
    return commit_tier_move(
        kind="demotion",
        result=result,
        git=world.git,
        editor=world.editor,
        base_commit=world.base,
        record=core_record(ev),
        ev=ev,
        to_tier=Tier.DOMAIN,
        area=area,
        config_sha256=config_sha256(CFG),
        now=NOW,
        identity=IDENTITY,
        reason=REASON,
    )


@pytest.mark.git
def test_a_demotion_moves_the_folder_down_and_records_the_reason(tmp_path: Path) -> None:
    world = build_world(tmp_path, at_core=True)
    ev = demotable()
    moved = demote(world, ev)
    before, after = tree_of(world, world.base), tree_of(world, moved.commit)
    assert shapes(after, DOMAIN_PLUGIN) == shapes(before, CORE_PLUGIN)
    assert set(outside(after, DOMAIN_PLUGIN)) == set(outside(before, CORE_PLUGIN)) | {DOWN_FILE}
    assert moved.evidence_path == DOWN_FILE
    assert moved.message == "demotion: move data-analyst from core to domain"
    assert moved.branch == "yakiire/demote-data-analyst-core-to-domain"
    data = evidence_of(world, moved)
    evidence = parse_evidence(data)
    assert (evidence.kind, evidence.reason, evidence.to_tier) == ("demotion", REASON, Tier.DOMAIN)
    head = oracles.PLUGIN_HASHES[NAME]
    assert verify(data, TierMove(NAME, Tier.CORE, Tier.DOMAIN), head, head, ev) == ()


# --- plan_tier_move -----------------------------------------------------------------------------


def _plan(tier: Tier, area: str | None, to_tier: Tier, to_area: str | None) -> TierMovePlan:
    ev = signals()
    path = DOMAIN_PLUGIN if tier is Tier.DOMAIN else f"plugins/{tier.value}/{NAME}"
    record = domain_record(ev, tier=tier, area=area, path=path)
    return plan_tier_move(record, to_tier, area=to_area)


@pytest.mark.parametrize(
    ("tier", "area", "to_tier", "to_area", "src", "dst"),
    [
        (Tier.DOMAIN, "data", Tier.CORE, None, DOMAIN_PLUGIN, CORE_PLUGIN),
        (Tier.DOMAIN, "data", Tier.ALWAYS_ON, None, DOMAIN_PLUGIN, f"plugins/always-on/{NAME}"),
        (Tier.CORE, None, Tier.ALWAYS_ON, None, CORE_PLUGIN, f"plugins/always-on/{NAME}"),
        (Tier.ALWAYS_ON, None, Tier.CORE, None, f"plugins/always-on/{NAME}", CORE_PLUGIN),
        (Tier.CORE, None, Tier.DOMAIN, "data", CORE_PLUGIN, DOMAIN_PLUGIN),
        (
            Tier.ALWAYS_ON,
            None,
            Tier.DOMAIN,
            "ops",
            f"plugins/always-on/{NAME}",
            f"plugins/domain/ops/{NAME}",
        ),
    ],
)
def test_plan_tier_move_names_the_two_folders(
    tier: Tier, area: str | None, to_tier: Tier, to_area: str | None, src: str, dst: str
) -> None:
    plan = _plan(tier, area, to_tier, to_area)
    assert (plan.plugin, plan.from_tier, plan.to_tier) == (NAME, tier, to_tier)
    assert (plan.src_path, plan.dst_path, plan.area) == (src, dst, to_area)


@pytest.mark.parametrize(
    ("tier", "area", "to_tier", "to_area"),
    [
        (Tier.DOMAIN, "data", Tier.DOMAIN, "data"),
        (Tier.CORE, None, Tier.CORE, None),
        (Tier.CORE, None, Tier.DOMAIN, None),
        (Tier.DOMAIN, "data", Tier.CORE, "data"),
        (Tier.CORE, None, Tier.DOMAIN, "../data"),
        (Tier.CORE, None, Tier.DOMAIN, "Data Team"),
        (Tier.CORE, None, Tier.DOMAIN, "a" * 41),
    ],
)
def test_plan_tier_move_refuses_what_does_not_fit(
    tier: Tier, area: str | None, to_tier: Tier, to_area: str | None
) -> None:
    with pytest.raises(MoveError) as refused:
        _plan(tier, area, to_tier, to_area)
    assert exit_code_of(refused.value) == 2


def test_plan_tier_move_refuses_a_record_that_is_not_its_own_folder() -> None:
    ev = signals()
    refusals = (
        domain_record(ev, name=None),
        domain_record(ev, dir_name="renamed"),
        domain_record(ev, path="plugins/domain/other/data-analyst"),
        domain_record(ev, name="Data_Analyst", dir_name="Data_Analyst"),
    )
    for record in refusals:
        with pytest.raises(MoveError):
            plan_tier_move(record, Tier.CORE)
