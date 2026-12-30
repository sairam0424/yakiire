"""remove, prune and purge (W8-U8): the destructive verbs, the withdraw writer and the jail.

D-7a: this file tests the writer of the `remove` ledger event, and every "asks again" test below is
proven against a recording gate double. The reader is `Ledger.approvals_for`;
`test_remove_withdraws_the_approval.py` proves the same against the real gate.

The world is the real one of the gated applier tests (real roots on a temp tree, the real schema,
the real recorder and the real directory adapter); the only doubles are the withdraw sinks.
"""

import inspect
import os
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, Final

import pytest

from tests.install.skillstore.persist_helpers import row
from tests.install.support import apply_scenarios as sc
from tests.install.support import apply_world as aw
from tests.install.support import fixtures, pure_reconcile
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from yakiire.install.adapters.base import AGENTS_SKILLS
from yakiire.install.adapters.claude import RegistryRead
from yakiire.install.apply import ApplyContext
from yakiire.install.apply_report import ApplyReport
from yakiire.install.errors import InstallError
from yakiire.install.gate_plan import key_of
from yakiire.install.remove import RemoveOptions, prune_items, purge_scope, remove_items
from yakiire.install.roots import Scope
from yakiire.install.seam import (
    AgentId,
    InstalledState,
    InstallMode,
    ItemRequest,
    PlannedOp,
)
from yakiire.install.withdraw import (
    EVENT_REMOVE,
    LedgerAppender,
    LedgerWithdrawSink,
    WithdrawSink,
    subject_key_of,
)
from yakiire.supplychain.ledger import Ledger

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SKILL: Final = "slugify"
SUBJECT: Final = f"skill:{SKILL}@{aw.MARKETPLACE}"
FAR_FUTURE: Final = 4_000_000_000.0  # every stage leftover of the temp world is older than this


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


# --- doubles ----------------------------------------------------------------------------------


class RecordingSink:
    """A withdraw sink that notes each call and whether the watched folder still existed."""

    def __init__(self, watch: Path | None = None, *, failing: bool = False) -> None:
        self.calls: list[tuple[str, str, str | None, str, str | None]] = []
        self.present: list[bool] = []
        self._watch = watch
        self._failing = failing

    def withdraw(
        self,
        subject_key: str,
        source_sha256: str,
        tier: str | None,
        actor: str,
        *,
        agent: str | None = None,
    ) -> None:
        if self._failing:
            raise RuntimeError("the ledger is down")
        self.calls.append((subject_key, source_sha256, tier, actor, agent))
        if self._watch is not None:
            self.present.append(self._watch.is_dir())


class GateDouble(RecordingSink):
    """A recording gate double: it holds approvals, and a withdrawal takes one away."""

    def __init__(self, approved: set[tuple[str, str]]) -> None:
        super().__init__()
        self._approved = approved

    def asks_again(self, subject_key: str, folder_hash: str) -> bool:
        return (subject_key, folder_hash) not in self._approved

    def withdraw(
        self,
        subject_key: str,
        source_sha256: str,
        tier: str | None,
        actor: str,
        *,
        agent: str | None = None,
    ) -> None:
        super().withdraw(subject_key, source_sha256, tier, actor, agent=agent)
        self._approved.discard((subject_key, source_sha256))


class RecordingAppender:
    """A ledger double that keeps the arguments of each append."""

    def __init__(self) -> None:
        self.events: list[tuple[str, str, str | None, str | None, str, dict[str, object]]] = []

    def append(
        self,
        event: str,
        subject_key: str,
        *,
        folder_hash: str | None,
        tier: str | None,
        actor: str,
        detail: dict[str, object] | object,
    ) -> object:
        assert isinstance(detail, dict)
        self.events.append((event, subject_key, folder_hash, tier, actor, dict(detail)))
        return object()


# --- builders ---------------------------------------------------------------------------------


def mode_of(agent: AgentId) -> InstallMode:
    return "symlink" if agent == "claude-code" else "skills-dir"


def install(
    apply_world: aw.ApplyWorld,
    specs: Sequence[tuple[AgentId, str]],
    *,
    scope: Scope = "project",
    declared: tuple[str, ...] = ("manual",),
) -> tuple[PlannedOp, ...]:
    """Install the (agent, skill) pairs through the real applier and return their ops."""
    label = "-".join(f"{agent}-{skill}-{scope}" for agent, skill in specs)
    gate_world = replace(apply_world, work=apply_world.work / label)
    planned = [aw.skill_op(apply_world, a, s, scope=scope, mode=mode_of(a)) for a, s in specs]
    tokens = aw.gate_tokens(gate_world, planned)
    ops = tuple(
        replace(op, source_sha256=tokens[key_of(op)].source_sha256, declared_by=declared)
        for op in planned
    )
    sc.require_applied(sc.run_plan(apply_world, ops, tokens))
    return ops


def remove_ctx(apply_world: aw.ApplyWorld, **changes: Any) -> ApplyContext:
    base = ApplyContext(
        roots=apply_world.roots,
        tokens={},
        store=apply_world.db.store,
        recorder=sc.make_recorder(apply_world),
        ids=apply_world.ids,
        jail_for=aw.jail_factory(apply_world.audit),
        exclude_writer=aw.new_recorder(),
    )
    return replace(base, **changes)


def state_of(apply_world: aw.ApplyWorld) -> InstalledState:
    return InstalledState(rows=apply_world.db.store.installs())


def remove_named(
    apply_world: aw.ApplyWorld,
    sink: WithdrawSink,
    *names: str,
    state: InstalledState | None = None,
    options: RemoveOptions | None = None,
    **changes: Any,
) -> ApplyReport:
    return remove_items(
        [ItemRequest("skill", name) for name in names],
        cfg=pure_reconcile.build_config(),
        state=state if state is not None else state_of(apply_world),
        adapters_for=sc.adapters_for,
        db=apply_world.db.conn,
        ctx=remove_ctx(apply_world, **changes),
        withdraw=sink,
        options=options if options is not None else RemoveOptions(),
    )


def canonical(apply_world: aw.ApplyWorld, skill: str, scope: Scope = "project") -> Path:
    return apply_world.roots.scope_root(scope) / AGENTS_SKILLS / skill


def link_of(apply_world: aw.ApplyWorld, skill: str, scope: Scope = "project") -> Path:
    return apply_world.roots.scope_root(scope) / ".claude" / "skills" / skill


def statuses_by_agent(apply_world: aw.ApplyWorld) -> dict[tuple[str, str | None], str]:
    return {(r.agent, r.skill): r.status for r in apply_world.db.store.installs()}


def seed(apply_world: aw.ApplyWorld, **fields: Any) -> None:
    """Store a row the way a recorded install would be there (committed, no open transaction)."""
    apply_world.db.store.upsert_install(row(id=apply_world.ids.new(), **fields))
    apply_world.db.conn.commit()


def plant_poisoned_row(apply_world: aw.ApplyWorld, victim: Path) -> None:
    """A stored row whose target_path points at a folder outside the store."""
    victim.mkdir()
    (victim / "keep.txt").write_text("keep", encoding="utf-8")
    seed(
        apply_world,
        scope="project",
        scope_root=apply_world.roots.scope_root("project"),
        agent="codex",
        kind="skill",
        marketplace=aw.MARKETPLACE,
        skill=SKILL,
        mode="skills-dir",
        target_path=victim,
        status="installed",
    )


def kept(victim: Path) -> bool:
    return (victim / "keep.txt").read_text(encoding="utf-8") == "keep"


def audited_writes(apply_world: aw.ApplyWorld, since: int) -> list[Path]:
    return list(apply_world.audit.writes()[since:])


def assert_inside(paths: Sequence[Path], *roots: Path) -> None:
    real = [Path(os.path.realpath(root)) for root in roots]
    outside = [p for p in paths if not any(p.is_relative_to(r) for r in real)]
    assert outside == []


# --- remove: the withdraw comes first ---------------------------------------------------------


def test_the_approval_is_withdrawn_before_the_folder_is_deleted_and_the_row_is_recorded(
    apply_world: aw.ApplyWorld,
) -> None:
    (op,) = install(apply_world, [("codex", SKILL)])
    folder = canonical(apply_world, SKILL)
    sink = RecordingSink(watch=folder)
    before = len(apply_world.audit.writes())
    report = remove_named(apply_world, sink, SKILL)
    assert report.exit_status == 0
    assert sc.statuses(report) == ("applied",)
    assert sink.calls == [(SUBJECT, op.source_sha256, None, "user", "codex")]
    assert sink.present == [True]  # the folder was still there when the approval was withdrawn
    assert not folder.exists()
    assert statuses_by_agent(apply_world) == {("codex", SKILL): "removed"}
    assert len(report.event_ids) == 1
    assert_inside(audited_writes(apply_world, before), apply_world.roots.scope_root("project"))


def test_a_sink_that_fails_leaves_the_item_installed_and_its_folder_present(
    apply_world: aw.ApplyWorld,
) -> None:
    install(apply_world, [("codex", SKILL)])
    events_before = sc.count_rows(apply_world.db.conn, "ins_event")
    report = remove_named(apply_world, RecordingSink(failing=True), SKILL)
    (outcome,) = report.outcomes
    assert outcome.status == "failed"
    assert outcome.error is not None
    assert outcome.error.details["reason"] == "withdraw_failed"
    assert report.exit_status != 0
    assert canonical(apply_world, SKILL).is_dir()
    assert statuses_by_agent(apply_world) == {("codex", SKILL): "installed"}
    assert sc.count_rows(apply_world.db.conn, "ins_event") == events_before


def test_a_later_install_asks_again_against_a_recording_gate_double(
    apply_world: aw.ApplyWorld,
) -> None:
    """Proven against a recording double; the real gate has its own test file (D-7a)."""
    (op,) = install(apply_world, [("codex", SKILL)])
    assert op.source_sha256 is not None
    double = GateDouble({(subject_key_of(op), op.source_sha256)})
    assert not double.asks_again(SUBJECT, op.source_sha256)
    remove_named(apply_world, double, SKILL)
    assert double.asks_again(SUBJECT, op.source_sha256)


def test_a_dry_run_withdraws_nothing_and_deletes_nothing(apply_world: aw.ApplyWorld) -> None:
    install(apply_world, [("codex", SKILL)])
    sink = RecordingSink()
    events_before = sc.count_rows(apply_world.db.conn, "ins_event")
    report = remove_named(apply_world, sink, SKILL, options=RemoveOptions(dry_run=True))
    assert sc.statuses(report) == ("would_apply",)
    assert sink.calls == []
    assert canonical(apply_world, SKILL).is_dir()
    assert sc.count_rows(apply_world.db.conn, "ins_event") == events_before


def test_a_context_that_already_has_a_remove_hook_is_refused(apply_world: aw.ApplyWorld) -> None:
    install(apply_world, [("codex", SKILL)])
    with pytest.raises(ValueError, match="before_remove"):
        remove_named(apply_world, RecordingSink(), SKILL, before_remove=lambda op: None)
    assert canonical(apply_world, SKILL).is_dir()


# --- remove: refusals before any write --------------------------------------------------------


def test_a_poisoned_row_is_refused_and_nothing_is_deleted_recorded_or_withdrawn(
    apply_world: aw.ApplyWorld,
) -> None:
    victim = apply_world.world.root / "victim"
    plant_poisoned_row(apply_world, victim)
    sink = RecordingSink()
    with pytest.raises(InstallError) as caught:
        remove_named(apply_world, sink, SKILL)
    assert caught.value.code == "E_PATH_ESCAPE"
    assert kept(victim)
    assert sink.calls == []
    assert sc.count_rows(apply_world.db.conn, "ins_event") == 0
    assert statuses_by_agent(apply_world) == {("codex", SKILL): "installed"}


def test_a_layer_required_item_is_refused_before_any_write(apply_world: aw.ApplyWorld) -> None:
    install(apply_world, [("codex", SKILL)])
    sink = RecordingSink()
    cfg = pure_reconcile.build_config(skills=[pure_reconcile.want("skill", SKILL)])
    events_before = sc.count_rows(apply_world.db.conn, "ins_event")
    with pytest.raises(InstallError) as caught:
        remove_items(
            [ItemRequest("skill", SKILL)],
            cfg=cfg,
            state=state_of(apply_world),
            adapters_for=sc.adapters_for,
            db=apply_world.db.conn,
            ctx=remove_ctx(apply_world),
            withdraw=sink,
        )
    assert caught.value.code == "E_REQUIRED_BY_LAYER"
    assert sink.calls == []
    assert canonical(apply_world, SKILL).is_dir()
    assert sc.count_rows(apply_world.db.conn, "ins_event") == events_before


def test_an_unknown_skill_is_refused_before_any_write(apply_world: aw.ApplyWorld) -> None:
    install(apply_world, [("codex", SKILL)])
    sink = RecordingSink()
    with pytest.raises(InstallError) as caught:
        remove_named(apply_world, sink, SKILL, "never-installed")
    assert caught.value.code == "E_UNKNOWN_SKILL"
    assert sink.calls == []
    assert canonical(apply_world, SKILL).is_dir()
    assert statuses_by_agent(apply_world) == {("codex", SKILL): "installed"}


# --- the shared directory ---------------------------------------------------------------------


@pytest.mark.parametrize("reverse", [False, True])
def test_a_shared_directory_is_deleted_only_with_its_last_row_in_either_order(
    apply_world: aw.ApplyWorld, reverse: bool
) -> None:
    install(apply_world, [("codex", SKILL), ("claude-code", SKILL)])
    folder = canonical(apply_world, SKILL)
    rows = apply_world.db.store.installs()
    state = InstalledState(rows=tuple(reversed(rows)) if reverse else rows)
    sink = RecordingSink(watch=folder)
    report = remove_named(apply_world, sink, SKILL, state=state)
    assert report.exit_status == 0
    assert sc.statuses(report) == ("applied", "applied")
    assert sink.present == [True, True]  # the first remove did not take the folder away
    assert not folder.exists()
    assert not link_of(apply_world, SKILL).is_symlink()


def test_a_shared_directory_survives_the_first_batch_and_goes_with_the_second(
    apply_world: aw.ApplyWorld,
) -> None:
    install(apply_world, [("codex", SKILL), ("claude-code", SKILL)])
    folder = canonical(apply_world, SKILL)
    codex_only = InstalledState(
        rows=tuple(r for r in state_of(apply_world).rows if r.agent == "codex")
    )
    first = remove_named(apply_world, RecordingSink(), SKILL, state=codex_only)
    assert first.exit_status == 0
    assert folder.is_dir()
    assert link_of(apply_world, SKILL).is_symlink()
    assert statuses_by_agent(apply_world) == {
        ("codex", SKILL): "removed",
        ("claude-code", SKILL): "installed",
    }
    second = remove_named(apply_world, RecordingSink(), SKILL)
    assert second.exit_status == 0
    assert not folder.exists()
    assert not link_of(apply_world, SKILL).is_symlink()


# --- the native remove with an unreadable registry --------------------------------------------


def test_a_native_remove_with_an_unreadable_registry_is_skipped_and_withdraws_nothing(
    apply_world: aw.ApplyWorld,
) -> None:
    home = apply_world.roots.scope_root("user")
    seed(
        apply_world,
        scope="user",
        scope_root=home,
        agent="claude-code",
        kind="plugin",
        marketplace=aw.MARKETPLACE,
        plugin="core-pr",
        skill=None,
        mode="native",
        target_path=home / ".claude" / "plugins" / "core-pr",
        status="installed",
    )
    sink = RecordingSink()
    report = remove_items(
        [ItemRequest("plugin", "core-pr")],
        cfg=pure_reconcile.build_config(),
        state=state_of(apply_world),
        adapters_for=sc.adapters_for,
        db=apply_world.db.conn,
        ctx=remove_ctx(
            apply_world, registry_for=lambda roots: RegistryRead((), "unreadable", None)
        ),
        withdraw=sink,
    )
    assert sc.statuses(report) == ("skipped",)
    assert [w.code for w in report.warnings] == ["W_REGISTRY_VERSION"]
    assert sink.calls == []
    assert statuses_by_agent(apply_world) == {("claude-code", None): "installed"}


# --- prune ------------------------------------------------------------------------------------


def test_prune_removes_only_the_rows_a_layer_dropped_and_manual_did_not_declare(
    apply_world: aw.ApplyWorld,
) -> None:
    install(apply_world, [("codex", "manual-one")], declared=("manual",))
    install(apply_world, [("codex", "dropped-one")], declared=("persona:gone",))
    sink = RecordingSink()
    report = prune_items(
        pure_reconcile.build_config(),
        pure_reconcile.build_catalog(apply_world.world.root / "market"),
        pure_reconcile.hosts_for("codex"),
        state_of(apply_world),
        sc.adapters_for,
        apply_world.db.conn,
        remove_ctx(apply_world),
        sink,
    )
    assert report.exit_status == 0
    assert [call[0] for call in sink.calls] == [f"skill:dropped-one@{aw.MARKETPLACE}"]
    assert canonical(apply_world, "manual-one").is_dir()
    assert not canonical(apply_world, "dropped-one").exists()
    assert statuses_by_agent(apply_world) == {
        ("codex", "manual-one"): "installed",
        ("codex", "dropped-one"): "removed",
    }


# --- purge ------------------------------------------------------------------------------------


def purge(apply_world: aw.ApplyWorld, sink: WithdrawSink, scope: Scope = "project") -> ApplyReport:
    return purge_scope(
        scope,
        state=state_of(apply_world),
        adapters_for=sc.adapters_for,
        db=apply_world.db.conn,
        ctx=remove_ctx(apply_world),
        withdraw=sink,
        now=lambda: FAR_FUTURE,
    )


def test_purge_empties_the_scope_sweeps_its_leftovers_and_leaves_the_other_scope(
    apply_world: aw.ApplyWorld,
) -> None:
    install(apply_world, [("codex", "one"), ("claude-code", "two")])
    install(apply_world, [("codex", "elsewhere")], scope="user")
    project = apply_world.roots.scope_root("project")
    leftover = project / ".yakiire" / "tmp" / apply_world.ids.new()
    leftover.mkdir()
    sink = RecordingSink()
    before = len(apply_world.audit.writes())
    report = purge(apply_world, sink)
    assert report.exit_status == 0
    assert sc.statuses(report) == ("applied", "applied")
    assert len(sink.calls) == 2
    assert not canonical(apply_world, "one").exists()
    assert not canonical(apply_world, "two").exists()
    assert not link_of(apply_world, "two").is_symlink()
    assert not leftover.exists()
    assert canonical(apply_world, "elsewhere", "user").is_dir()
    assert statuses_by_agent(apply_world) == {
        ("codex", "one"): "removed",
        ("claude-code", "two"): "removed",
        ("codex", "elsewhere"): "installed",
    }
    assert_inside(audited_writes(apply_world, before), project)


def test_purge_refuses_a_poisoned_row_before_deleting_anything(apply_world: aw.ApplyWorld) -> None:
    install(apply_world, [("codex", "one")])
    victim = apply_world.world.root / "victim"
    plant_poisoned_row(apply_world, victim)
    sink = RecordingSink()
    with pytest.raises(InstallError) as caught:
        purge(apply_world, sink)
    assert caught.value.code == "E_PATH_ESCAPE"
    assert kept(victim)
    assert canonical(apply_world, "one").is_dir()
    assert sink.calls == []


def test_a_purge_dry_run_changes_nothing(apply_world: aw.ApplyWorld) -> None:
    install(apply_world, [("codex", "one")])
    sink = RecordingSink()
    report = purge_scope(
        "project",
        state=state_of(apply_world),
        adapters_for=sc.adapters_for,
        db=apply_world.db.conn,
        ctx=remove_ctx(apply_world),
        withdraw=sink,
        options=RemoveOptions(dry_run=True),
    )
    assert sc.statuses(report) == ("would_apply",)
    assert sink.calls == []
    assert canonical(apply_world, "one").is_dir()


# --- the ledger writer ------------------------------------------------------------------------


def test_the_ledger_sink_appends_a_remove_event_with_the_documented_subject() -> None:
    ledger = RecordingAppender()
    sink = LedgerWithdrawSink(ledger)
    sink.withdraw(SUBJECT, "a" * 64, "domain", "user", agent="codex")
    sink.withdraw(SUBJECT, "b" * 64, None, "sync")
    assert ledger.events == [
        (
            EVENT_REMOVE,
            SUBJECT,
            "a" * 64,
            "domain",
            "user",
            {"reason": "withdrawn_on_remove", "agent": "codex"},
        ),
        (EVENT_REMOVE, SUBJECT, "b" * 64, None, "sync", {"reason": "withdrawn_on_remove"}),
    ]
    assert EVENT_REMOVE == "remove"


def as_appender(ledger: Ledger) -> LedgerAppender:
    """mypy proves the real ledger satisfies the protocol: the install package never imports it."""
    return ledger


def test_the_real_ledger_append_has_the_signature_the_protocol_names() -> None:
    real = inspect.signature(Ledger.append).parameters
    wanted = inspect.signature(LedgerAppender.append).parameters
    assert list(real) == list(wanted)
    assert as_appender.__name__ == "as_appender"


def test_the_subject_of_a_withdrawal_is_the_one_the_install_gate_keys_on(
    apply_world: aw.ApplyWorld,
) -> None:
    (op,) = install(apply_world, [("codex", SKILL)])
    native = PlannedOp(
        "remove",
        "claude-code",
        "plugin",
        "core-pr",
        aw.MARKETPLACE,
        aw.VERSION,
        "native",
        "user",
        apply_world.roots.scope_root("user"),
        plugin="core-pr",
    )
    assert subject_key_of(op) == SUBJECT
    assert subject_key_of(native) == f"plugin:core-pr@{aw.MARKETPLACE}"
