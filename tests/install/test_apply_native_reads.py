"""apply_plan and the published plugin folder (S03 lead-1, unit H5b).

With `ApplyContext.native_root` set, a native install, update or repair publishes the gated tree
before the CLI runs, keeps it only once the op is recorded and restores the previous copy on every
other exit; a plugin is unpublished when its last live native row is removed. The Claude double
here copies the published folder into a temp cache and names the copy in a real
`installed_plugins.json`. Nothing here starts claude.
"""

import json
import shutil
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any, Final, NamedTuple

import pytest

from tests.install import test_apply as base
from tests.install import test_apply_native as applying
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support.runner import FakeRunner
from tests.install.support.skills import write_tree
from yakiire.core.folderhash import folder_hash
from yakiire.install import native_source
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.adapters.claude import CLAUDE_SCOPES, RegistryRead, read_installed_plugins
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.apply import ApplyOptions
from yakiire.install.apply_report import ApplyReport
from yakiire.install.errors import install_error
from yakiire.install.gate_plan import GateKey, key_of
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.member_gate import MemberCandidate
from yakiire.install.roots import Roots
from yakiire.install.seam import (
    AGENT_IDS,
    AgentId,
    InstalledRow,
    OpKind,
    OpResult,
    PlannedOp,
)

# conftest.py is a judge file the guards refuse, so the fixtures are bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
apply_world = applying.apply_world
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN: Final = applying.PLUGIN
V1: Final = "1.0.0"
V2: Final = "2.0.0"
HOOK: Final = "hooks/run.sh"
ONE: Final = "echo one\n"
TWO: Final = "echo two\n"


def hook_of(folder: Path) -> str | None:
    hook = folder / HOOK
    return hook.read_text(encoding="utf-8") if hook.is_file() else None


class Claude:
    """What `claude plugin` does for a native op: it copies the published folder into its cache."""

    def __init__(self, native_root: Path, root: Path) -> None:
        self.folder = native_root / aw.MARKETPLACE / "plugins" / PLUGIN
        self.root = root
        self.registry = root / "plugins" / "installed_plugins.json"
        self.installs: dict[tuple[str, Path], dict[str, str]] = {}
        self.ran: list[str | None] = []  # the published hook at the time of each CLI call
        self.copies = 0
        self.in_place = True
        self.elsewhere: Path | None = None
        self.listed = True
        self.fail = False
        self.tamper = False
        self.interrupt: BaseException | None = None

    def run(self, op: PlannedOp) -> OpResult:
        self.ran.append(hook_of(self.folder))
        if self.interrupt is not None:
            raise self.interrupt
        if self.fail:
            return OpResult(op, False, error_code="E_AGENT_CMD_FAILED", notes=("cli said no",))
        key = (CLAUDE_SCOPES[op.scope], op.scope_root)
        if op.op == "remove":
            self.installs.pop(key, None)
            self._save()
            return OpResult(op, True)
        self.copies += 1
        copy = self.root / "cache" / str(self.copies)
        shutil.copytree(self.folder, copy)
        if self.tamper:
            (copy / HOOK).write_text("tampered\n", encoding="utf-8")
        entry = {"scope": key[0], "installPath": str(copy), "version": op.version or ""}
        self.installs[key] = entry
        self._save()
        read_from = self.elsewhere or (self.folder if self.in_place else None)
        return OpResult(op, True, listed=self.listed, read_from=read_from)

    def _save(self) -> None:
        self.registry.parent.mkdir(parents=True, exist_ok=True)
        plugins = {f"{PLUGIN}@{aw.MARKETPLACE}": list(self.installs.values())}
        self.registry.write_text(json.dumps({"version": 2, "plugins": plugins}), encoding="utf-8")

    def read(self, roots: Roots) -> RegistryRead:
        return read_installed_plugins(self.registry)


class ClaudeSpy(SkillsDirAdapter):
    def __init__(
        self, agent: AgentId, applier: DirectoryApplier, seen: list[PlannedOp], claude: Claude
    ) -> None:
        super().__init__(agent, FakeRunner(), applier=applier)
        self._seen = seen
        self._claude = claude

    def apply(self, op: PlannedOp) -> OpResult:
        self._seen.append(op)
        return self._claude.run(op)


class ClaudeProbe(base.Probe):
    def __init__(self, claude: Claude) -> None:
        super().__init__()
        self.claude = claude

    def adapters_for(self, applier: DirectoryApplier) -> Mapping[AgentId, AgentAdapter]:
        self.built += 1
        return {a: ClaudeSpy(a, applier, self.seen, self.claude) for a in AGENT_IDS}


class Release(NamedTuple):
    """One gated tree of the plugin, the install op planned for it and its token."""

    source: Path
    op: PlannedOp
    tokens: dict[GateKey, GateToken]


class Rig:
    def __init__(self, apply_world: aw.ApplyWorld) -> None:
        self.world = apply_world
        self.native_root = apply_world.world.yakiire_home / "native" / "claude"
        self.claude = Claude(self.native_root, apply_world.world.root / "claude")
        self.project = apply_world.roots.scope_root("project")

    def release(self, version: str = V1, body: str = "one") -> Release:
        files = {**applying.PLUGIN_FILES, HOOK: f"echo {body}\n"}
        source = write_tree(self.world.work / "releases" / body / PLUGIN, files)
        candidate = MemberCandidate("plugin", PLUGIN, aw.MARKETPLACE, "domain", source, version, ())
        (token,) = gate_to_tokens(applying.FolderGate(), [candidate])
        op = replace(base.native_op(self.world, "install", token.source_sha256), version=version)
        return Release(source, op, {key_of(op): token})

    def run(
        self,
        op: PlannedOp,
        release: Release,
        probe: base.Probe | None = None,
        **changes: Any,
    ) -> ApplyReport:
        chosen = probe if probe is not None else ClaudeProbe(self.claude)
        wired = {"native_root": self.native_root, "registry_for": self.claude.read, **changes}
        return base.run(self.world, [op], release.tokens, chosen, **wired)

    def install(self, release: Release, op: PlannedOp | None = None) -> None:
        report = self.run(release.op if op is None else op, release)
        assert base.statuses(report) == ["applied"]

    def manifest(self) -> list[tuple[str, str]]:
        path = self.native_root / aw.MARKETPLACE / ".claude-plugin" / "marketplace.json"
        if not path.exists():
            return []
        return [(e["name"], e["version"]) for e in json.loads(path.read_bytes())["plugins"]]

    def row_at(self, scope_root: Path) -> InstalledRow:
        (row,) = [r for r in self.world.db.store.installs() if r.scope_root == scope_root]
        return row


@pytest.fixture
def rig(apply_world: aw.ApplyWorld) -> Rig:
    return Rig(apply_world)


def in_project(release: Release, root: Path) -> PlannedOp:
    return replace(release.op, scope="project", scope_root=root)


# --- publish comes before the CLI ---------------------------------------------------------------


def test_the_tree_is_published_before_the_first_cli_call_and_kept(rig: Rig) -> None:
    rig.install(rig.release())
    assert rig.claude.ran == [ONE]
    assert hook_of(rig.claude.folder) == ONE
    assert rig.manifest() == [(PLUGIN, V1)]
    assert not (rig.claude.folder.parent / f".prev-{PLUGIN}").exists()


def test_a_refused_publish_reaches_no_adapter(rig: Rig) -> None:
    first = rig.release()
    (first.source / HOOK).write_text("changed after the gate\n", encoding="utf-8")
    probe = ClaudeProbe(rig.claude)
    report = rig.run(first.op, first, probe)
    applying.failure_of(report, 0, "scan_to_copy_race")
    assert report.exit_status == 3
    assert probe.seen == []
    assert hook_of(rig.claude.folder) is None
    assert base.count(rig.world, "ins_install") == 0


def test_a_publish_the_disk_refuses_is_an_ordinary_failure_with_no_cli_call(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*args: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("yakiire.install.native_apply.publish", refuse)
    first = rig.release()
    probe = ClaudeProbe(rig.claude)
    report = rig.run(first.op, first, probe)
    assert base.statuses(report) == ["failed"]
    error = report.outcomes[0].error
    assert error is not None
    assert (error.code, error.details["reason"]) == ("E_PATH_ESCAPE", "write_failed")
    assert report.exit_status != 3
    assert probe.seen == []


def test_a_gate_refusal_publishes_nothing_and_reaches_no_adapter(rig: Rig) -> None:
    first = rig.release()
    probe = ClaudeProbe(rig.claude)
    error = base.refusal_of(lambda: rig.run(first.op, first._replace(tokens={}), probe))
    assert error.details["reason"] == "no_gate_evidence"
    assert probe.seen == []
    assert not rig.native_root.exists()


# --- verify hears the list, the published folder is what is recorded ----------------------------


def test_the_folder_claude_reads_is_recorded_as_the_target(rig: Rig) -> None:
    rig.install(rig.release())
    (row,) = rig.world.db.store.installs()
    assert row.target_path == rig.claude.folder
    assert row.installed_sha256 == folder_hash(rig.claude.folder)


@pytest.mark.parametrize("said", ["unlisted", "read_elsewhere"])
def test_a_list_that_does_not_confirm_the_published_folder_is_refused(rig: Rig, said: str) -> None:
    first = rig.release()
    if said == "unlisted":
        rig.claude.listed = False
    else:
        rig.claude.elsewhere = first.source
    report = rig.run(first.op, first)
    applying.failure_of(report, 0, "native_unverifiable")
    assert not rig.claude.folder.exists()
    assert rig.manifest() == []
    assert base.count(rig.world, "ins_install") == 0


# --- every failure restores the previous copy ---------------------------------------------------


@pytest.mark.parametrize("kind", ["install", "update"])
@pytest.mark.parametrize("breaks", ["cli", "verify"])
def test_a_failed_change_leaves_the_previous_published_copy_and_manifest(
    rig: Rig, breaks: str, kind: OpKind
) -> None:
    rig.install(rig.release())
    second = rig.release(V2, "two")
    if breaks == "cli":
        rig.claude.fail = True
    else:
        rig.claude.tamper = True
        rig.claude.in_place = False
    report = rig.run(replace(second.op, op=kind), second)
    assert base.statuses(report) == ["failed"]
    assert rig.claude.ran[-1] == TWO  # published for the CLI and for any rollback
    assert hook_of(rig.claude.folder) == ONE
    assert rig.manifest() == [(PLUGIN, V1)]


def test_a_record_that_fails_restores_the_previous_copy(rig: Rig) -> None:
    rig.install(rig.release())
    second = rig.release(V2, "two")
    recorder = applying.JournalRecorder(rig.world, [], fail_times=1)
    report = rig.run(second.op, second, recorder=recorder)
    assert report.outcomes[0].reason == "record_failed"
    assert hook_of(rig.claude.folder) == ONE
    assert rig.manifest() == [(PLUGIN, V1)]


def test_an_interrupt_during_the_cli_restores_the_previous_copy(rig: Rig) -> None:
    rig.install(rig.release())
    second = rig.release(V2, "two")
    rig.claude.interrupt = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        rig.run(second.op, second)
    assert hook_of(rig.claude.folder) == ONE
    assert rig.manifest() == [(PLUGIN, V1)]


def test_a_restore_that_fails_is_noted_on_the_failed_op(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(handle: object) -> None:
        raise OSError(30, "Read-only file system")

    monkeypatch.setattr(native_source.Published, "restore", refuse)
    first = rig.release()
    rig.claude.fail = True
    report = rig.run(first.op, first)
    assert base.statuses(report) == ["failed"]
    assert base.notes_of(report, 0)[-1] == "native_restore_failed"


# --- one published folder, many rows ------------------------------------------------------------


def test_a_second_project_never_rewrites_the_first_ones_row_or_fails_into_its_bytes(
    rig: Rig,
) -> None:
    other = rig.world.work / "other-project"
    other.mkdir(parents=True)
    first = rig.release()
    rig.install(first, in_project(first, rig.project))
    before = rig.row_at(rig.project)
    second = rig.release(V2, "two")
    rig.claude.fail = True
    assert base.statuses(rig.run(in_project(second, other), second)) == ["failed"]
    assert hook_of(rig.claude.folder) == ONE
    rig.claude.fail = False
    rig.install(second, in_project(second, other))
    after = rig.row_at(rig.project)
    assert (after.installed_sha256, after.version, after.source_sha256) == (
        before.installed_sha256,
        V1,
        before.source_sha256,
    )
    assert rig.row_at(other).installed_sha256 == folder_hash(rig.claude.folder)


def test_only_the_last_live_row_takes_the_published_plugin_with_it(rig: Rig) -> None:
    first = rig.release()
    rig.install(first)
    rig.install(first, in_project(first, rig.project))
    removal = base.native_op(rig.world, "remove")
    rig.install(first, removal)
    assert hook_of(rig.claude.folder) == ONE
    assert rig.manifest() == [(PLUGIN, V1)]
    rig.install(first, replace(removal, scope="project", scope_root=rig.project))
    assert not rig.claude.folder.exists()
    assert rig.manifest() == []


def test_a_failed_unpublish_keeps_the_remove_and_says_so(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = rig.release()
    rig.install(first)

    def refuse(*args: object) -> None:
        raise install_error("E_PATH_ESCAPE", "not writable", {"reason": "write_failed"})

    monkeypatch.setattr("yakiire.install.native_apply.unpublish", refuse)
    report = rig.run(base.native_op(rig.world, "remove"), first)
    assert base.statuses(report) == ["applied"]
    assert base.notes_of(report, 0)[-1] == "native_unpublish_failed"
    assert [r.status for r in rig.world.db.store.installs()] == ["removed"]


def test_a_release_flip_leaves_the_bytes_at_the_recorded_path_unchanged(rig: Rig) -> None:
    first = rig.release()
    current = rig.world.work / "current"
    current.symlink_to(first.source.parent)
    rig.install(first)
    (row,) = rig.world.db.store.installs()
    second = rig.release(V2, "two")
    current.unlink()
    current.symlink_to(second.source.parent)
    (first.source / HOOK).write_text("edited release\n", encoding="utf-8")
    assert row.target_path.is_relative_to(rig.native_root)
    assert folder_hash(row.target_path) == row.installed_sha256
    assert hook_of(row.target_path) == ONE


# --- dry run, shipped policy, a spent handle ----------------------------------------------------


def test_a_dry_run_creates_nothing_under_the_native_root(rig: Rig) -> None:
    first = rig.release()
    report = rig.run(first.op, first, options=ApplyOptions(dry_run=True))
    assert base.statuses(report) == ["would_apply"]
    assert not rig.native_root.exists()
    assert rig.claude.ran == []


def test_the_shipped_policy_refuses_a_native_install_before_any_cli_call(rig: Rig) -> None:
    from yakiire.install.native_apply import SHIPPED_NATIVE_POLICY

    assert SHIPPED_NATIVE_POLICY == "refuse"
    first = rig.release()
    probe = ClaudeProbe(rig.claude)
    options = ApplyOptions(native_policy=SHIPPED_NATIVE_POLICY)
    error = base.refusal_of(lambda: rig.run(first.op, first, probe, options=options))
    assert error.details["reason"] == "native_installs_refused"
    base.assert_nothing_written(rig.world, probe)
    assert not rig.native_root.exists()


@pytest.mark.parametrize("spend", ["keep", "restore"])
def test_a_spent_publish_refuses_a_restore_before_it_removes_anything(rig: Rig, spend: str) -> None:
    first, second = rig.release(), rig.release(V2, "two")
    (one,), (two,) = first.tokens.values(), second.tokens.values()
    with native_source.publish_lock(rig.native_root):
        native_source.publish(rig.native_root, aw.MARKETPLACE, PLUGIN, V1, one).keep()
        handle = native_source.publish(rig.native_root, aw.MARKETPLACE, PLUGIN, V2, two)
        getattr(handle, spend)()
        left = hook_of(rig.claude.folder)
        with pytest.raises(RuntimeError, match="nothing was removed"):
            handle.restore()
    assert left is not None
    assert hook_of(rig.claude.folder) == left


def test_a_previous_copy_that_cannot_be_dropped_is_noted_on_the_applied_op(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(handle: object) -> None:
        raise OSError(30, "Read-only file system")

    monkeypatch.setattr(native_source.Published, "keep", refuse)
    first = rig.release()
    report = rig.run(first.op, first)
    assert base.statuses(report) == ["applied"]
    assert base.notes_of(report, 0)[-1] == "native_previous_copy_left"
    assert hook_of(rig.claude.folder) == ONE
