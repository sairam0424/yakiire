"""apply_plan, part 1 (W8-U6a): the preflight, the directory ops, the recording and the report.

The world is the real one of the gated applier tests: real roots on a temp tree, the real schema,
the real recorder and the real `SkillsDirAdapter`; the only doubles are a spy that notes what an
adapter was handed (and can be made to fail) and a recorder that counts, or fails, its calls.
"""

import errno
import os
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, Final

import pytest

from tests.install.skillstore import helpers
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner
from yakiire.install.adapters.base import AGENTS_SKILLS, AgentAdapter, DirectoryApplier
from yakiire.install.adapters.claude import RegistryRead
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.apply import ApplyContext, ApplyOptions, apply_plan
from yakiire.install.apply_report import ApplyReport
from yakiire.install.dir_applier import ApplyHooks
from yakiire.install.errors import InstallError, install_error
from yakiire.install.fsjail import FsJail
from yakiire.install.gate import CandidateLike, GateCandidate, GateOutcome
from yakiire.install.gate_plan import GateKey, key_of
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.plan_model import InstallPlan
from yakiire.install.roots import Scope
from yakiire.install.seam import AGENT_IDS, AgentId, InstalledRow, InstallMode, OpResult, PlannedOp
from yakiire.install.skillstore.hashroles import strict_folder_hash
from yakiire.install.state_file import StateFiles
from yakiire.install.store import InstallRecorder, RecordOutcome

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

A64: Final = "a" * 64
HALTED: Final = "halted_after_security_failure"


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


# --- doubles ----------------------------------------------------------------------------------


class SpyAdapter(SkillsDirAdapter):
    """The real directory adapter; it notes each op it is handed and answers native ops ok."""

    def __init__(
        self, agent: AgentId, applier: DirectoryApplier, seen: list[PlannedOp], failing: bool
    ) -> None:
        super().__init__(agent, FakeRunner(), applier=applier)
        self._seen = seen
        self._failing = failing

    def apply(self, op: PlannedOp) -> OpResult:
        self._seen.append(op)
        if self._failing:
            return OpResult(op, False, error_code="E_AGENT_CMD_FAILED", notes=("agent failed",))
        if op.mode == "native":
            return OpResult(op, True)
        return super().apply(op)


class Probe:
    """What a run did to the adapters: the ops they were handed and how often they were built."""

    def __init__(self, failing: Sequence[AgentId] = ()) -> None:
        self.seen: list[PlannedOp] = []
        self.built = 0
        self._failing = tuple(failing)

    def adapters_for(self, applier: DirectoryApplier) -> Mapping[AgentId, AgentAdapter]:
        self.built += 1
        return {a: SpyAdapter(a, applier, self.seen, a in self._failing) for a in AGENT_IDS}


class CountingRecorder(InstallRecorder):
    """The real recorder; it notes the ops it is asked to record and can fail the first calls."""

    def __init__(self, apply_world: aw.ApplyWorld, fail_times: int = 0) -> None:
        db = apply_world.db
        super().__init__(db.store, db.events, StateFiles(apply_world.world.yakiire_home))
        self.calls: list[PlannedOp] = []
        self.actors: list[str] = []
        self.drift_actors: list[str] = []
        self._fail_times = fail_times

    def record_drift(self, row_id: str, *, actor: str, observed: str = "drifted") -> RecordOutcome:
        self.drift_actors.append(actor)
        return super().record_drift(row_id, actor=actor, observed=observed)

    def record(
        self,
        op: PlannedOp,
        result: OpResult,
        rows: Sequence[InstalledRow],
        *,
        actor: str,
        dry_run: bool = False,
        native_skills: Mapping[str, str] | None = None,
    ) -> RecordOutcome:
        self.calls.append(op)
        self.actors.append(actor)
        if self._fail_times > 0:
            self._fail_times -= 1
            raise sqlite3.OperationalError("disk I/O error")
        return super().record(
            op, result, rows, actor=actor, dry_run=dry_run, native_skills=native_skills
        )


class SkipGate:
    """A gate that allows by skipping the scan, the way an approved `--no-scan` does."""

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        return GateOutcome(
            "allow",
            "skipped",
            observed={"gate": "skipped"},
            scanned_hash=strict_folder_hash(candidate.tree),
        )


# --- builders ---------------------------------------------------------------------------------


def planned(
    apply_world: aw.ApplyWorld, specs: Sequence[tuple[AgentId, str]]
) -> tuple[tuple[PlannedOp, ...], dict[GateKey, GateToken]]:
    """Skill install ops that carry the hash their token proves, and the tokens."""
    ops = [aw.skill_op(apply_world, agent, skill) for agent, skill in specs]
    tokens = aw.gate_tokens(apply_world, ops)
    hashed = tuple(replace(op, source_sha256=tokens[key_of(op)].source_sha256) for op in ops)
    return hashed, tokens


def native_op(apply_world: aw.ApplyWorld, kind: str, source_sha256: str | None = None) -> PlannedOp:
    return PlannedOp(
        "install" if kind == "install" else "remove",
        "claude-code",
        "plugin",
        "core-pr",
        aw.MARKETPLACE,
        aw.VERSION,
        "native",
        "user",
        apply_world.roots.home,
        plugin="core-pr",
        source_sha256=source_sha256,
    )


def build_ctx(
    apply_world: aw.ApplyWorld,
    tokens: Mapping[GateKey, GateToken],
    recorder: InstallRecorder | None = None,
    **changes: Any,
) -> ApplyContext:
    base = ApplyContext(
        roots=apply_world.roots,
        tokens=tokens,
        store=apply_world.db.store,
        recorder=recorder if recorder is not None else CountingRecorder(apply_world),
        ids=apply_world.ids,
        jail_for=aw.jail_factory(apply_world.audit),
        exclude_writer=aw.new_recorder(),
    )
    return replace(base, **changes)


def run(
    apply_world: aw.ApplyWorld,
    ops: Sequence[PlannedOp],
    tokens: Mapping[GateKey, GateToken],
    probe: Probe | None = None,
    recorder: InstallRecorder | None = None,
    **changes: Any,
) -> ApplyReport:
    chosen = probe if probe is not None else Probe()
    ctx = build_ctx(apply_world, tokens, recorder, **changes)
    return apply_plan(InstallPlan(tuple(ops)), chosen.adapters_for, apply_world.db.conn, ctx=ctx)


def refusal_of(run_it: Callable[[], object]) -> InstallError:
    with pytest.raises(InstallError) as caught:
        run_it()
    return caught.value


def canonical(apply_world: aw.ApplyWorld, skill: str, scope: Scope = "project") -> Path:
    return apply_world.roots.scope_root(scope) / AGENTS_SKILLS / skill


def count(apply_world: aw.ApplyWorld, table: str) -> int:
    return int(apply_world.db.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def writes_of(apply_world: aw.ApplyWorld) -> list[Path]:
    """The writes of this test only: the audit is shared by the whole session."""
    root = Path(os.path.realpath(apply_world.world.root))
    return [path for path in apply_world.audit.writes() if path.is_relative_to(root)]


def assert_nothing_written(apply_world: aw.ApplyWorld, probe: Probe) -> None:
    assert writes_of(apply_world) == []
    assert count(apply_world, "ins_install") == 0
    assert count(apply_world, "ins_event") == 0
    assert probe.built == 0
    assert probe.seen == []


def ok_registry(roots: object) -> RegistryRead:
    return RegistryRead((), "ok", "2")


def statuses(report: ApplyReport) -> list[str]:
    return [outcome.status for outcome in report.outcomes]


# --- the preflight writes nothing -------------------------------------------------------------


def test_a_skill_op_without_its_token_is_refused_before_any_write(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, _ = planned(apply_world, [("codex", "slugify")])
    probe = Probe()
    error = refusal_of(lambda: run(apply_world, ops, {}, probe))
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "no_gate_evidence"
    assert_nothing_written(apply_world, probe)


def test_a_native_op_without_a_token_is_refused_too(apply_world: aw.ApplyWorld) -> None:
    probe = Probe()
    op = native_op(apply_world, "install", A64)
    error = refusal_of(lambda: run(apply_world, [op], {}, probe))
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "no_gate_evidence"
    assert_nothing_written(apply_world, probe)


def test_a_token_that_proves_another_hash_than_the_plan_is_refused_before_any_write(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    probe = Probe()
    other = (replace(ops[0], source_sha256="0" * 64),)
    error = refusal_of(lambda: run(apply_world, other, tokens, probe))
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "plan_gate_mismatch"
    assert_nothing_written(apply_world, probe)


def skipped_tokens(
    apply_world: aw.ApplyWorld, op: PlannedOp
) -> tuple[PlannedOp, dict[GateKey, GateToken]]:
    candidate = GateCandidate(
        kind="skill",
        name=op.skill or op.name,
        origin="market",
        tier="domain",
        tree=helpers.build_good(apply_world.work / "skip", op.skill or op.name),
        version=None,
    )
    (token,) = gate_to_tokens(SkipGate(), [candidate])
    assert token.skipped_gate
    return replace(op, source_sha256=token.source_sha256), {key_of(op): token}


def test_a_skipped_gate_without_a_ledger_sink_is_refused_before_any_write(
    apply_world: aw.ApplyWorld,
) -> None:
    op, tokens = skipped_tokens(apply_world, aw.skill_op(apply_world, "codex", "slugify"))
    probe = Probe()
    error = refusal_of(lambda: run(apply_world, [op], tokens, probe))
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "skip_not_recorded"
    assert_nothing_written(apply_world, probe)


def test_a_skipped_gate_with_a_ledger_sink_passes_the_preflight(
    apply_world: aw.ApplyWorld,
) -> None:
    op, tokens = skipped_tokens(apply_world, aw.skill_op(apply_world, "codex", "slugify"))
    report = run(apply_world, [op], tokens, skipped_gate=lambda event: None)
    assert statuses(report) == ["applied"]


@pytest.mark.parametrize(("agent", "mode"), [("codex", "skills-dir"), ("claude-code", "symlink")])
def test_a_poisoned_remove_target_is_refused_next_to_a_native_remove_and_the_victim_survives(
    apply_world: aw.ApplyWorld, agent: AgentId, mode: InstallMode
) -> None:
    victim = apply_world.world.root / "victim"
    victim.mkdir()
    (victim / "keep.txt").write_text("keep", encoding="utf-8")
    native = native_op(apply_world, "remove")
    poisoned = aw.skill_op(apply_world, agent, "slugify", op="remove", mode=mode, targets=(victim,))
    probe = Probe()
    error = refusal_of(
        lambda: run(apply_world, [native, poisoned], {}, probe, registry_for=ok_registry)
    )
    assert error.code == "E_PATH_ESCAPE"
    assert (victim / "keep.txt").read_text(encoding="utf-8") == "keep"
    assert_nothing_written(apply_world, probe)


# --- directory ops: execution, recording, the report ------------------------------------------


def installed(
    apply_world: aw.ApplyWorld,
    ops: Sequence[PlannedOp],
    tokens: Mapping[GateKey, GateToken],
    **kwargs: Any,
) -> ApplyReport:
    report = run(apply_world, ops, tokens, **kwargs)
    assert report.exit_status == 0, report
    return report


def notes_of(report: ApplyReport, index: int) -> tuple[str, ...]:
    result = report.outcomes[index].result
    assert result is not None
    return result.notes


def test_a_remove_plan_with_a_native_op_deletes_exactly_the_op_s_folder(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify"), ("codex", "other")])
    installed(apply_world, ops, tokens)
    removal = [
        native_op(apply_world, "remove"),
        aw.skill_op(apply_world, "codex", "other", op="remove"),
    ]
    probe = Probe()
    report = run(apply_world, removal, {}, probe, registry_for=ok_registry)
    assert statuses(report) == ["applied", "applied"]
    assert [op.mode for op in probe.seen] == ["native", "skills-dir"]
    assert not canonical(apply_world, "other").exists()
    assert canonical(apply_world, "slugify").is_dir()
    rows = {row.skill: row.status for row in apply_world.db.store.installs()}
    assert rows == {"slugify": "installed", "other": "removed"}


def test_noop_and_skip_ops_never_reach_an_adapter_and_are_recorded_once_each(
    apply_world: aw.ApplyWorld,
) -> None:
    noop = aw.skill_op(apply_world, "codex", "slugify", op="noop")
    skip = aw.skill_op(apply_world, "opencode", "slugify", op="skip")
    recorder = CountingRecorder(apply_world)
    probe = Probe()
    report = run(apply_world, [noop, skip], {}, probe, recorder)
    assert statuses(report) == ["noop", "skipped"]
    assert probe.seen == []
    assert recorder.calls == [noop, skip]
    assert report.state_refreshed
    assert report.exit_status == 0
    assert StateFiles(apply_world.world.yakiire_home).installed_skills_path.is_file()


@pytest.mark.parametrize(
    ("failing", "expected"),
    [("codex", ["failed", "applied"]), ("opencode", ["applied", "failed"])],
)
def test_one_failing_agent_does_not_stop_the_other_and_the_run_exits_4(
    apply_world: aw.ApplyWorld, failing: AgentId, expected: list[str]
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify"), ("opencode", "slugify")])
    report = run(apply_world, ops, tokens, Probe(failing=[failing]))
    assert statuses(report) == expected
    assert report.exit_status == 4
    failed = next(outcome for outcome in report.outcomes if outcome.status == "failed")
    assert failed.error is not None
    assert failed.error.code == "E_AGENT_CMD_FAILED"
    agents = [row.agent for row in apply_world.db.store.installs()]
    assert agents == [agent for agent in ("codex", "opencode") if agent != failing]


def test_a_tampered_copy_fails_the_gate_records_nothing_and_halts_the_later_ops(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify"), ("opencode", "other")])
    tree = Path(tokens[key_of(ops[0])].candidate.tree)
    (tree / "extra.txt").write_text("added after the gate", encoding="utf-8")
    probe = Probe()
    report = run(apply_world, ops, tokens, probe)
    assert statuses(report) == ["failed", "skipped"]
    error = report.outcomes[0].error
    assert error is not None
    assert error.code == "E_SECURITY_GATE"
    assert report.exit_status == 3
    assert HALTED in notes_of(report, 1)
    assert [op.skill for op in probe.seen] == ["slugify"]
    assert count(apply_world, "ins_install") == 0
    assert count(apply_world, "ins_event") == 0
    assert not canonical(apply_world, "slugify").exists()
    assert not canonical(apply_world, "other").exists()


def test_a_path_escape_keeps_exit_1_and_is_not_hidden_by_the_partial_status(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify"), ("codex", "other")])
    escaping = replace(ops[1], scope_root=apply_world.world.root / "elsewhere")
    report = run(apply_world, [ops[0], escaping], tokens)
    assert statuses(report) == ["applied", "failed"]
    error = report.outcomes[1].error
    assert error is not None
    assert error.code == "E_PATH_ESCAPE"
    assert report.exit_status == 1
    assert count(apply_world, "ins_install") == 1
    assert not canonical(apply_world, "other").exists()


def test_each_op_is_recorded_before_the_next_runs_so_the_second_agent_leaves_the_folder_alone(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify"), ("opencode", "slugify")])
    recorder = CountingRecorder(apply_world)
    report = installed(apply_world, ops, tokens, recorder=recorder)
    assert "action:created" in notes_of(report, 0)
    assert "action:noop" in notes_of(report, 1)
    assert recorder.calls == list(ops)
    assert count(apply_world, "ins_install") == 2
    assert len(report.event_ids) == 2
    folder = canonical(apply_world, "slugify")
    assert {row.target_path for row in apply_world.db.store.installs()} == {folder}


def test_a_database_failure_after_the_swap_keeps_the_folder_and_the_rerun_adopts_it(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    report = run(apply_world, ops, tokens, recorder=CountingRecorder(apply_world, fail_times=1))
    outcome = report.outcomes[0]
    assert outcome.status == "failed"
    assert outcome.reason == "record_failed"
    assert outcome.error is None
    assert report.exit_status == 1
    assert (canonical(apply_world, "slugify") / "SKILL.md").is_file()
    assert count(apply_world, "ins_install") == 0
    again = installed(apply_world, ops, tokens)
    assert "action:adopted" in notes_of(again, 0)
    assert count(apply_world, "ins_install") == 1


def test_a_refused_local_edit_marks_the_stored_row_drifted(apply_world: aw.ApplyWorld) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    installed(apply_world, ops, tokens)
    skill_file = canonical(apply_world, "slugify") / "SKILL.md"
    skill_file.write_text(skill_file.read_text(encoding="utf-8") + "\nedited\n", encoding="utf-8")
    report = run(apply_world, [replace(ops[0], op="update")], tokens)
    assert statuses(report) == ["failed"]
    error = report.outcomes[0].error
    assert error is not None
    assert error.code == "E_LOCAL_MODIFICATION"
    assert report.exit_status == 1
    (row,) = apply_world.db.store.installs()
    assert row.status == "drifted"
    assert [r.status for r in report.outcomes[0].rows] == ["drifted"]
    assert count(apply_world, "ins_event") == 2


def test_the_reload_hint_of_each_applied_op_is_collected(apply_world: aw.ApplyWorld) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify"), ("opencode", "other")])
    report = installed(apply_world, ops, tokens)
    hints = [outcome.reload for outcome in report.outcomes]
    assert [hint.agent for hint in hints if hint is not None] == ["codex", "opencode"]


def test_the_plan_order_is_the_apply_order(apply_world: aw.ApplyWorld) -> None:
    specs: list[tuple[AgentId, str]] = [
        ("opencode", "bravo"),
        ("codex", "alpha"),
        ("gemini", "zulu"),
    ]
    ops, tokens = planned(apply_world, specs)
    probe = Probe()
    report = installed(apply_world, ops, tokens, probe=probe)
    assert probe.seen == list(ops)
    assert [outcome.op for outcome in report.outcomes] == list(ops)


# --- fix round 1: leftovers, a failing hook, a passive record failure, the plumbing -----------


def refuse_delete_of(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the jail refuse to delete the folder `name`, the way a read-only parent does."""
    original = FsJail.rmtree_at

    def refuse(self: FsJail, parent_fd: int, folder: str, *, shown: str) -> None:
        if folder != name:
            original(self, parent_fd, folder, shown=shown)
            return
        raise install_error(
            "E_PATH_ESCAPE",
            f"cannot write {shown}: denied",
            {"reason": "not_writable", "path": shown, "errno": errno.EACCES},
        )

    monkeypatch.setattr(FsJail, "rmtree_at", refuse)


def removals(apply_world: aw.ApplyWorld, skills: Sequence[str]) -> list[PlannedOp]:
    return [aw.skill_op(apply_world, "codex", skill, op="remove") for skill in skills]


def test_an_undeletable_leftover_fails_one_op_keeps_its_reason_and_lets_the_later_op_run(
    apply_world: aw.ApplyWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify"), ("codex", "other")])
    installed(apply_world, ops, tokens)
    refuse_delete_of("slugify", monkeypatch)
    probe = Probe()
    report = run(apply_world, removals(apply_world, ["slugify", "other"]), {}, probe)
    assert statuses(report) == ["failed", "applied"]
    error = report.outcomes[0].error
    assert error is not None
    assert error.code == "E_PATH_ESCAPE"
    assert error.details["reason"] == "not_writable"
    assert str(error.details["path"]).endswith("slugify")
    assert error.details["errno"] == errno.EACCES
    assert report.exit_status == 4
    assert [op.skill for op in probe.seen] == ["slugify", "other"]
    assert canonical(apply_world, "slugify").is_dir()
    assert not canonical(apply_world, "other").exists()
    rows = {row.skill: row.status for row in apply_world.db.store.installs()}
    assert rows == {"slugify": "installed", "other": "removed"}


def test_an_undeletable_leftover_alone_exits_1(
    apply_world: aw.ApplyWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    installed(apply_world, ops, tokens)
    refuse_delete_of("slugify", monkeypatch)
    report = run(apply_world, removals(apply_world, ["slugify"]), {})
    assert statuses(report) == ["failed"]
    assert report.exit_status == 1


def test_a_withdraw_hook_that_raises_anything_fails_only_that_op(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify"), ("codex", "other")])
    installed(apply_world, ops, tokens)

    def broken(op: PlannedOp) -> None:
        if op.skill == "slugify":
            raise RuntimeError("the ledger is locked")

    probe = Probe()
    report = run(
        apply_world, removals(apply_world, ["slugify", "other"]), {}, probe, before_remove=broken
    )
    assert statuses(report) == ["failed", "applied"]
    error = report.outcomes[0].error
    assert error is not None
    assert error.code == "E_TARGET_NOT_MANAGED"
    assert error.details["reason"] == "withdraw_failed"
    assert isinstance(error.__cause__, RuntimeError)
    assert report.exit_status == 4
    assert [op.skill for op in probe.seen] == ["other"]
    assert canonical(apply_world, "slugify").is_dir()
    assert not canonical(apply_world, "other").exists()
    rows = {row.skill: row.status for row in apply_world.db.store.installs()}
    assert rows == {"slugify": "installed", "other": "removed"}


def test_a_database_failure_while_recording_a_noop_is_kept_as_a_note(
    apply_world: aw.ApplyWorld,
) -> None:
    noop = aw.skill_op(apply_world, "codex", "slugify", op="noop")
    report = run(apply_world, [noop], {}, recorder=CountingRecorder(apply_world, fail_times=1))
    assert statuses(report) == ["noop"]
    assert "record-failed:OperationalError" in notes_of(report, 0)
    assert not report.state_refreshed


def edit_locally(apply_world: aw.ApplyWorld, skill: str) -> Path:
    skill_file = canonical(apply_world, skill) / "SKILL.md"
    skill_file.write_text(skill_file.read_text(encoding="utf-8") + "\nedited\n", encoding="utf-8")
    return skill_file


def test_the_actor_of_the_options_reaches_the_recorder_for_a_record_and_for_a_drift(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    recorder = CountingRecorder(apply_world)
    options = ApplyOptions(actor="agent_run")
    installed(apply_world, ops, tokens, recorder=recorder, options=options)
    edit_locally(apply_world, "slugify")
    update = [replace(ops[0], op="update")]
    report = run(apply_world, update, tokens, recorder=recorder, options=options)
    assert statuses(report) == ["failed"]
    assert recorder.actors == ["agent_run"]
    assert recorder.drift_actors == ["agent_run"]


def test_the_force_option_lets_an_update_replace_a_locally_edited_folder(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    installed(apply_world, ops, tokens)
    skill_file = edit_locally(apply_world, "slugify")
    update = [replace(ops[0], op="update")]
    report = run(apply_world, update, tokens, options=ApplyOptions(force=True))
    assert statuses(report) == ["applied"]
    assert "edited" not in skill_file.read_text(encoding="utf-8")


def test_the_hooks_of_the_context_reach_the_applier_and_a_copy_tampered_after_the_gate_fails(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    source = Path(tokens[key_of(ops[0])].candidate.tree)

    def tamper() -> None:
        (source / "tampered.md").write_text("changed after the gate\n", encoding="utf-8")

    report = run(apply_world, ops, tokens, hooks=ApplyHooks(after_gate=tamper))
    assert statuses(report) == ["failed"]
    error = report.outcomes[0].error
    assert error is not None
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "scan_to_copy_race"
    assert report.exit_status == 3
    assert count(apply_world, "ins_install") == 0
    assert count(apply_world, "ins_event") == 0
    assert not canonical(apply_world, "slugify").exists()


def test_the_exclude_writer_of_the_context_receives_the_live_project_skills(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    excluded = aw.new_recorder()
    installed(apply_world, ops, tokens, exclude_writer=excluded)
    assert excluded.calls == [(apply_world.roots.scope_root("project"), ("slugify",))]


# --- the withdraw hook and the stubs of part 2 ------------------------------------------------


def test_the_withdraw_hook_runs_before_the_folder_is_deleted(apply_world: aw.ApplyWorld) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    installed(apply_world, ops, tokens)
    folder = canonical(apply_world, "slugify")
    folder_present: list[bool] = []
    remove = aw.skill_op(apply_world, "codex", "slugify", op="remove")
    report = run(
        apply_world, [remove], {}, before_remove=lambda op: folder_present.append(folder.is_dir())
    )
    assert folder_present == [True]
    assert statuses(report) == ["applied"]
    assert not folder.exists()


def test_a_refusing_withdraw_hook_keeps_the_folder_the_row_and_the_adapter_call(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    installed(apply_world, ops, tokens)

    def refuse(op: PlannedOp) -> None:
        raise install_error("E_TARGET_NOT_MANAGED", "the approval could not be withdrawn")

    probe = Probe()
    remove = aw.skill_op(apply_world, "codex", "slugify", op="remove")
    report = run(apply_world, [remove], {}, probe, before_remove=refuse)
    assert statuses(report) == ["failed"]
    error = report.outcomes[0].error
    assert error is not None
    assert error.code == "E_TARGET_NOT_MANAGED"
    assert probe.seen == []
    assert canonical(apply_world, "slugify").is_dir()
    assert [row.status for row in apply_world.db.store.installs()] == ["installed"]


def test_the_dry_run_branch_is_a_stub_until_w8_u6b_and_writes_nothing(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    probe = Probe()
    with pytest.raises(NotImplementedError):
        run(apply_world, ops, tokens, probe, options=ApplyOptions(dry_run=True))
    assert_nothing_written(apply_world, probe)


def test_a_native_install_is_a_stub_until_w8_u6b_and_writes_nothing(
    apply_world: aw.ApplyWorld,
) -> None:
    op = native_op(apply_world, "install")
    tokens = aw.gate_tokens(apply_world, [op])
    hashed = replace(op, source_sha256=tokens[key_of(op)].source_sha256)
    probe = Probe()
    with pytest.raises(NotImplementedError):
        run(apply_world, [hashed], tokens, probe, registry_for=ok_registry)
    assert_nothing_written(apply_world, probe)


# --- misuse -----------------------------------------------------------------------------------


def test_apply_plan_refuses_to_run_inside_an_open_transaction(apply_world: aw.ApplyWorld) -> None:
    connection = apply_world.db.conn
    connection.execute("BEGIN")
    try:
        with pytest.raises(ValueError, match="transaction"):
            run(apply_world, [], {})
    finally:
        connection.rollback()


def test_a_missing_adapter_is_a_value_error_before_any_write(apply_world: aw.ApplyWorld) -> None:
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    ctx = build_ctx(apply_world, tokens)
    with pytest.raises(ValueError, match="codex"):
        apply_plan(InstallPlan(ops), lambda applier: {}, apply_world.db.conn, ctx=ctx)
    assert writes_of(apply_world) == []
    assert count(apply_world, "ins_install") == 0


def test_a_native_remove_without_a_registry_reader_is_a_value_error_before_any_write(
    apply_world: aw.ApplyWorld,
) -> None:
    probe = Probe()
    with pytest.raises(ValueError, match="registry"):
        run(apply_world, [native_op(apply_world, "remove")], {}, probe)
    assert_nothing_written(apply_world, probe)
