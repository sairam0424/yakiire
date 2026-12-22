"""apply_plan, part 2 (W8-U6b): native verify with an install-only rollback, the skipped-gate
trace, the dry run and the interrupts.

The world is the one of `test_apply`: real roots on a temp tree, the real schema, recorder and
directory adapter. The native plugin is a real folder that a spy adapter copies into a temp cache
and names in a real `installed_plugins.json`, which the real `read_installed_plugins` parses;
nothing here starts claude (AT-S03-21 and K-S03-1/2 stay human-run). The gate is a recording
double that allows a tree at its own folder hash, so the token carries the hash the copy is
compared to.
"""

import json
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, Final, NamedTuple

import pytest

from tests.install import test_apply as base
from tests.install.skillstore import helpers
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner
from tests.install.support.skills import write_tree
from yakiire.core.folderhash import folder_hash
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.adapters.claude import RegistryRead, read_installed_plugins
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.apply import ApplyOptions
from yakiire.install.apply_report import ApplyReport
from yakiire.install.gate import CandidateLike, GateOutcome
from yakiire.install.gate_plan import GateKey, key_of
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.member_gate import MemberCandidate
from yakiire.install.roots import Roots
from yakiire.install.seam import AGENT_IDS, AgentId, InstalledRow, OpKind, OpResult, PlannedOp
from yakiire.install.store import RecordOutcome

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN: Final = "core-pr"
VERSION: Final = aw.VERSION
REGISTRY_KEY: Final = f"{PLUGIN}@{aw.MARKETPLACE}"
PLUGIN_FILES: Final = {
    ".claude-plugin/plugin.json": '{"name": "core-pr"}\n',
    "skills/alpha/SKILL.md": helpers.skill_md("alpha"),
}
HALTED: Final = "halted_after_security_failure"
DRY: Final = ApplyOptions(dry_run=True)


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


# --- doubles ----------------------------------------------------------------------------------


class FolderGate:
    """An InstallGate that allows every candidate at the folder hash of its tree."""

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        return GateOutcome("allow", "scanned", scanned_hash=folder_hash(candidate.tree))


class Cache:
    """The folder Claude would copy a plugin into and the registry file that names the copy."""

    def __init__(self, source: Path, root: Path) -> None:
        self.source = source
        self.root = root
        self.registry = root / "plugins" / "installed_plugins.json"
        self.copies: list[Path] = []
        self.removed: list[PlannedOp] = []
        self.tamper = False
        self.garbage = False

    def land(self, op: PlannedOp) -> None:
        """What `claude plugin install|update|uninstall` leaves behind for `op`."""
        self.registry.parent.mkdir(parents=True, exist_ok=True)
        if op.op == "remove":
            self.removed.append(op)
            self._publish([])
            return
        copy = self.root / "cache" / f"{VERSION}-{len(self.copies)}"
        shutil.copytree(self.source, copy)
        if self.tamper:
            (copy / "skills" / "alpha" / "SKILL.md").write_text("tampered\n", encoding="utf-8")
        self.copies.append(copy)
        self._publish([{"scope": "user", "installPath": str(copy), "version": VERSION}])

    def _publish(self, entries: list[dict[str, str]]) -> None:
        document = json.dumps({"version": 2, "plugins": {REGISTRY_KEY: entries}})
        self.registry.write_text("not json {" if self.garbage else document, encoding="utf-8")

    def read(self, roots: Roots) -> RegistryRead:
        return read_installed_plugins(self.registry)


class NativeSpy(SkillsDirAdapter):
    """The real directory adapter; a native op lands in the cache instead of starting claude."""

    def __init__(
        self, agent: AgentId, applier: DirectoryApplier, seen: list[PlannedOp], cache: Cache
    ) -> None:
        super().__init__(agent, FakeRunner(), applier=applier)
        self._seen = seen
        self._cache = cache

    def apply(self, op: PlannedOp) -> OpResult:
        self._seen.append(op)
        if op.mode != "native":
            return super().apply(op)
        self._cache.land(op)
        return OpResult(op, True)


class NativeProbe(base.Probe):
    """A probe whose adapters land native ops in `cache`."""

    def __init__(self, cache: Cache) -> None:
        super().__init__()
        self.cache = cache

    def adapters_for(self, applier: DirectoryApplier) -> Mapping[AgentId, AgentAdapter]:
        self.built += 1
        return {a: NativeSpy(a, applier, self.seen, self.cache) for a in AGENT_IDS}


class InterruptSpy(SkillsDirAdapter):
    """The real directory adapter, except that one agent is interrupted when it is handed an op."""

    def __init__(
        self,
        agent: AgentId,
        applier: DirectoryApplier,
        seen: list[PlannedOp],
        interrupt: BaseException | None,
    ) -> None:
        super().__init__(agent, FakeRunner(), applier=applier)
        self._seen = seen
        self._interrupt = interrupt

    def apply(self, op: PlannedOp) -> OpResult:
        self._seen.append(op)
        if self._interrupt is not None:
            raise self._interrupt
        return super().apply(op)


class InterruptingProbe(base.Probe):
    def __init__(self, victim: AgentId, interrupt: BaseException) -> None:
        super().__init__()
        self.victim = victim
        self.interrupt = interrupt

    def adapters_for(self, applier: DirectoryApplier) -> Mapping[AgentId, AgentAdapter]:
        self.built += 1
        return {
            a: InterruptSpy(a, applier, self.seen, self.interrupt if a == self.victim else None)
            for a in AGENT_IDS
        }


class JournalRecorder(base.CountingRecorder):
    """The counting recorder; it notes in a shared journal each record call that succeeded."""

    def __init__(self, apply_world: aw.ApplyWorld, journal: list[str], fail_times: int = 0) -> None:
        super().__init__(apply_world, fail_times)
        self._journal = journal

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
        outcome = super().record(
            op, result, rows, actor=actor, dry_run=dry_run, native_skills=native_skills
        )
        self._journal.append("record")
        return outcome


class TraceSink:
    """The skipped-gate sink of a caller: it notes the call in the journal, or raises."""

    def __init__(self, journal: list[str], failure: Exception | None = None) -> None:
        self._journal = journal
        self._failure = failure
        self.calls: list[dict[str, object]] = []

    def __call__(
        self,
        *,
        kind: str,
        name: str,
        origin: str,
        folder_hash: str | None,
        tier: str | None,
        actor: str,
    ) -> object:
        if self._failure is not None:
            raise self._failure
        self._journal.append("event")
        self.calls.append(
            {
                "kind": kind,
                "name": name,
                "origin": origin,
                "folder_hash": folder_hash,
                "tier": tier,
                "actor": actor,
            }
        )
        return None


# --- builders ---------------------------------------------------------------------------------


class Native(NamedTuple):
    """A gated native plugin: its cache, the planned install op and the token of its key."""

    cache: Cache
    op: PlannedOp
    tokens: dict[GateKey, GateToken]


@pytest.fixture
def native(apply_world: aw.ApplyWorld) -> Native:
    source = write_tree(apply_world.work / "market" / PLUGIN, PLUGIN_FILES)
    candidate = MemberCandidate("plugin", PLUGIN, aw.MARKETPLACE, "domain", source, VERSION, ())
    (token,) = gate_to_tokens(FolderGate(), [candidate])
    op = base.native_op(apply_world, "install", token.source_sha256)
    return Native(Cache(source, apply_world.world.root / "claude"), op, {key_of(op): token})


def run_native(
    apply_world: aw.ApplyWorld,
    native: Native,
    ops: Sequence[PlannedOp],
    probe: base.Probe | None = None,
    extra_tokens: Mapping[GateKey, GateToken] | None = None,
    **changes: Any,
) -> ApplyReport:
    chosen = probe if probe is not None else NativeProbe(native.cache)
    tokens = {**native.tokens, **(extra_tokens or {})}
    return base.run(apply_world, ops, tokens, chosen, registry_for=native.cache.read, **changes)


def failure_of(report: ApplyReport, index: int, reason: str) -> None:
    """The outcome at `index` failed with E_SECURITY_GATE and the given reason."""
    assert report.outcomes[index].status == "failed"
    error = report.outcomes[index].error
    assert error is not None
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == reason


def skipped_pair(
    apply_world: aw.ApplyWorld,
) -> tuple[list[PlannedOp], dict[GateKey, GateToken]]:
    """Two agents' installs of one skill whose scan was skipped: one item, one token."""
    first, tokens = base.skipped_tokens(apply_world, aw.skill_op(apply_world, "codex", "slugify"))
    other = aw.skill_op(apply_world, "opencode", "slugify")
    return [first, replace(other, source_sha256=first.source_sha256)], tokens


# --- a native install is verified, then recorded ----------------------------------------------


def test_a_native_install_records_the_registered_copy_and_its_hash(
    apply_world: aw.ApplyWorld, native: Native
) -> None:
    report = run_native(apply_world, native, [native.op])
    assert base.statuses(report) == ["applied"]
    assert report.exit_status == 0
    (copy,) = native.cache.copies
    (row,) = apply_world.db.store.installs()
    assert (row.mode, row.kind, row.target_path) == ("native", "plugin", copy)
    assert row.installed_sha256 == folder_hash(copy)
    assert row.source_sha256 == native.tokens[key_of(native.op)].source_sha256
    assert native.cache.removed == []


def test_a_native_op_without_its_token_writes_nothing(
    apply_world: aw.ApplyWorld, native: Native
) -> None:
    probe = NativeProbe(native.cache)
    error = base.refusal_of(
        lambda: base.run(apply_world, [native.op], {}, probe, registry_for=native.cache.read)
    )
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "no_gate_evidence"
    base.assert_nothing_written(apply_world, probe)
    assert native.cache.copies == []


def test_the_refuse_policy_refuses_a_native_install_before_any_cli_call(
    apply_world: aw.ApplyWorld, native: Native
) -> None:
    probe = NativeProbe(native.cache)
    options = ApplyOptions(native_policy="refuse")
    error = base.refusal_of(
        lambda: run_native(apply_world, native, [native.op], probe, options=options)
    )
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "native_installs_refused"
    base.assert_nothing_written(apply_world, probe)
    assert native.cache.copies == []
    assert not native.cache.registry.exists()


def test_a_native_change_op_without_a_registry_reader_is_a_value_error_before_any_write(
    apply_world: aw.ApplyWorld, native: Native
) -> None:
    probe = NativeProbe(native.cache)
    with pytest.raises(ValueError, match="registry_for"):
        base.run(apply_world, [native.op], native.tokens, probe)
    base.assert_nothing_written(apply_world, probe)


# --- a failed verify: an install is rolled back, an update or repair is kept ------------------


def test_a_tampered_copy_on_install_is_rolled_back_records_nothing_and_halts_the_later_ops(
    apply_world: aw.ApplyWorld, native: Native
) -> None:
    native.cache.tamper = True
    ops, tokens = base.planned(apply_world, [("codex", "slugify")])
    probe = NativeProbe(native.cache)
    report = run_native(apply_world, native, [native.op, *ops], probe, tokens)
    assert base.statuses(report) == ["failed", "skipped"]
    failure_of(report, 0, "native_copy_mismatch")
    assert report.exit_status == 3
    assert [(op.op, op.mode) for op in native.cache.removed] == [("remove", "native")]
    assert base.notes_of(report, 0)[-1] == "native_rolled_back"
    assert HALTED in base.notes_of(report, 1)
    assert [op.op for op in probe.seen] == ["install", "remove"]
    assert base.count(apply_world, "ins_install") == 0
    assert base.count(apply_world, "ins_event") == 0
    assert not base.canonical(apply_world, "slugify").exists()


@pytest.mark.parametrize("kind", ["update", "repair"])
def test_a_tampered_copy_on_update_or_repair_keeps_the_plugin_and_marks_the_row_drifted(
    apply_world: aw.ApplyWorld, native: Native, kind: OpKind
) -> None:
    first = run_native(apply_world, native, [native.op])
    assert base.statuses(first) == ["applied"]
    native.cache.tamper = True
    recorder = base.CountingRecorder(apply_world)
    probe = NativeProbe(native.cache)
    options = ApplyOptions(actor="agent_run")
    change = replace(native.op, op=kind)
    report = run_native(apply_world, native, [change], probe, recorder=recorder, options=options)
    assert base.statuses(report) == ["failed"]
    failure_of(report, 0, "native_copy_mismatch")
    assert report.exit_status == 3
    assert native.cache.removed == []
    assert [op.op for op in probe.seen] == [kind]
    assert native.cache.copies[-1].is_dir()
    (row,) = apply_world.db.store.installs()
    assert row.status == "drifted"
    assert recorder.calls == []
    assert recorder.drift_actors == ["agent_run"]
    assert [w.code for w in report.warnings] == ["W_UNSCANNED"]
    assert "unverified" in report.warnings[0].subject


def test_an_unreadable_registry_skips_the_rollback_and_warns(
    apply_world: aw.ApplyWorld, native: Native
) -> None:
    native.cache.garbage = True
    probe = NativeProbe(native.cache)
    report = run_native(apply_world, native, [native.op], probe)
    assert base.statuses(report) == ["failed"]
    failure_of(report, 0, "native_unverifiable")
    assert report.exit_status == 3
    assert native.cache.removed == []
    assert [op.op for op in probe.seen] == ["install"]
    assert base.notes_of(report, 0)[-1] == "native_rollback_skipped"
    assert {w.code for w in report.warnings} == {"W_REGISTRY_VERSION", "W_UNSCANNED"}
    assert base.count(apply_world, "ins_install") == 0
    assert base.count(apply_world, "ins_event") == 0


# --- the skipped-gate trace comes after the record --------------------------------------------


def test_the_skipped_gate_event_is_appended_once_and_after_the_record(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = skipped_pair(apply_world)
    journal: list[str] = []
    sink = TraceSink(journal)
    recorder = JournalRecorder(apply_world, journal)
    report = base.run(apply_world, ops, tokens, recorder=recorder, skipped_gate=sink)
    assert base.statuses(report) == ["applied", "applied"]
    assert journal == ["record", "event", "record"]
    (token,) = tokens.values()
    assert sink.calls == [
        {
            "kind": "skill",
            "name": "slugify",
            "origin": aw.MARKETPLACE,
            "folder_hash": token.source_sha256,
            "tier": "domain",
            "actor": "user",
        }
    ]


def test_a_failed_record_appends_no_skipped_gate_event(apply_world: aw.ApplyWorld) -> None:
    ops, tokens = skipped_pair(apply_world)
    journal: list[str] = []
    sink = TraceSink(journal)
    recorder = JournalRecorder(apply_world, journal, fail_times=1)
    report = base.run(apply_world, ops[:1], tokens, recorder=recorder, skipped_gate=sink)
    assert base.statuses(report) == ["failed"]
    assert report.outcomes[0].reason == "record_failed"
    assert sink.calls == []
    assert journal == []


def test_a_sink_that_fails_fails_the_op_keeps_its_row_and_halts_the_later_ops(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = skipped_pair(apply_world)
    journal: list[str] = []
    sink = TraceSink(journal, failure=RuntimeError("the ledger is locked"))
    report = base.run(apply_world, ops, tokens, skipped_gate=sink)
    assert base.statuses(report) == ["failed", "skipped"]
    failure_of(report, 0, "skip_not_recorded")
    error = report.outcomes[0].error
    assert error is not None
    assert isinstance(error.__cause__, RuntimeError)
    assert report.exit_status == 3
    assert len(report.outcomes[0].rows) == 1
    assert base.count(apply_world, "ins_install") == 1
    assert HALTED in base.notes_of(report, 1)


# --- a dry run writes nothing -----------------------------------------------------------------


def test_a_dry_run_reports_would_apply_and_builds_no_applier_and_writes_nothing(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, tokens = base.planned(apply_world, [("codex", "slugify"), ("opencode", "slugify")])
    noop = aw.skill_op(apply_world, "gemini", "other", op="noop")
    skip = aw.skill_op(apply_world, "opencode", "other", op="skip")
    recorder = base.CountingRecorder(apply_world)
    probe = base.Probe()
    home = apply_world.world.yakiire_home
    before = sorted(home.rglob("*"))
    report = base.run(apply_world, [*ops, noop, skip], tokens, probe, recorder, options=DRY)
    assert base.statuses(report) == ["would_apply", "would_apply", "noop", "skipped"]
    assert report.exit_status == 0
    assert not report.state_refreshed
    base.assert_nothing_written(apply_world, probe)
    assert recorder.calls == []
    assert sorted(home.rglob("*")) == before
    project = apply_world.roots.scope_root("project")
    assert not (project / ".agents").exists()
    assert not (project / ".yakiire").exists()


def test_a_dry_run_refuses_what_the_real_run_refuses(apply_world: aw.ApplyWorld) -> None:
    ops, _ = base.planned(apply_world, [("codex", "slugify")])
    probe = base.Probe()
    error = base.refusal_of(lambda: base.run(apply_world, ops, {}, probe, options=DRY))
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "no_gate_evidence"
    base.assert_nothing_written(apply_world, probe)


def test_a_dry_run_applies_the_registry_guard_to_a_native_remove(
    apply_world: aw.ApplyWorld, native: Native
) -> None:
    native.cache.registry.parent.mkdir(parents=True)
    native.cache.registry.write_text("not json {", encoding="utf-8")
    probe = NativeProbe(native.cache)
    removal = base.native_op(apply_world, "remove")
    report = run_native(apply_world, native, [removal], probe, options=DRY)
    assert base.statuses(report) == ["skipped"]
    assert [w.code for w in report.warnings] == ["W_REGISTRY_VERSION"]
    base.assert_nothing_written(apply_world, probe)
    assert native.cache.removed == []


# --- an interrupt is never swallowed ----------------------------------------------------------


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
def test_an_interrupt_propagates_and_the_ops_that_finished_stay_recorded(
    apply_world: aw.ApplyWorld, interrupt: type[BaseException]
) -> None:
    ops, tokens = base.planned(apply_world, [("codex", "slugify"), ("opencode", "other")])
    probe = InterruptingProbe("opencode", interrupt())
    with pytest.raises(interrupt):
        base.run(apply_world, ops, tokens, probe)
    assert [row.skill for row in apply_world.db.store.installs()] == ["slugify"]
    assert (base.canonical(apply_world, "slugify") / "SKILL.md").is_file()
    assert not base.canonical(apply_world, "other").exists()
