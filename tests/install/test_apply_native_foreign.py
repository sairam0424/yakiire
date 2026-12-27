"""A native install never takes over a plugin yakiire did not install (S03 config-2, gate-6) and
leaves none of what it added behind when it fails (gate-2).

The real `ClaudeAdapter` runs against a runner double that keeps `installed_plugins.json` the way
the CLI is described to: it may install a dependency by itself, and it leaves a plugin that is
already installed as it is. Nothing here starts claude.
"""

import json
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install import test_apply as base
from tests.install import test_apply_native as applying
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support.runner import FakeRunner, RunResult
from tests.install.support.skills import write_tree
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.adapters.claude import ClaudeAdapter, RegistryRead, read_installed_plugins
from yakiire.install.apply_report import ApplyReport
from yakiire.install.gate_plan import GateKey, key_of
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.member_gate import MemberCandidate
from yakiire.install.native_source import marketplace_folder
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentId, PlannedOp, Scope

# conftest.py is a judge file the guards refuse, so the fixtures are bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
apply_world = applying.apply_world
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN: Final = applying.PLUGIN
KEY: Final = f"{PLUGIN}@{aw.MARKETPLACE}"
DEPENDENCY: Final = "helper-dep"
SIBLING: Final = "sibling"
FOREIGN: Final = "foreign_native_install"


class FakeClaude:
    """The `claude plugin` commands over one registry file (a runner double)."""

    def __init__(self, market: Path, config: Path) -> None:
        self.market = market
        self.config = config
        self.registry = config / "plugins" / "installed_plugins.json"
        self.calls: list[tuple[tuple[str, ...], Path | None]] = []
        self.entries: list[tuple[str, dict[str, str]]] = []
        self.adds: tuple[str, ...] = ()  # what the CLI installs by itself
        self.fails = False
        self.tampers = False
        self.version = 2
        self.copies = 0

    def seed(
        self,
        plugin: str,
        scope: str,
        *,
        marketplace: str = aw.MARKETPLACE,
        project: Path | None = None,
    ) -> Path:
        """One install of `plugin`, a copy of its gated tree, as an install leaves it."""
        self.copies += 1
        copy = self.config / "cache" / str(self.copies)
        source = self.market / plugin
        if source.is_dir():
            shutil.copytree(source, copy)
        else:
            write_tree(copy, {"README.md": plugin})
        entry = {"scope": scope, "installPath": str(copy), "version": aw.VERSION}
        if project is not None:
            entry["projectPath"] = str(project)
        self.entries = [*self.entries, (f"{plugin}@{marketplace}", entry)]
        self._save()
        return copy

    def forget(self) -> None:
        self.entries = []
        self._save()

    def installed(self) -> list[tuple[str, str]]:
        return sorted((key, entry["scope"]) for key, entry in self.entries)

    def uninstalled(self) -> list[tuple[str, str]]:
        return [(argv[3], argv[5]) for argv, _ in self.calls if argv[2] == "uninstall"]

    def read(self, roots: Roots) -> RegistryRead:
        return read_installed_plugins(self.registry)

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> RunResult:
        self.calls.append((tuple(argv), cwd))
        if argv[2] == "install":
            return self._install(argv[3], argv[5], cwd)
        if argv[2] == "uninstall":
            self.entries = [
                (key, entry)
                for key, entry in self.entries
                if not self._is(key, entry, argv[3], argv[5], cwd)
            ]
            self._save()
        if argv[2] == "list":
            rows = [{"id": key, "enabled": True, **entry} for key, entry in self.entries]
            return RunResult(stdout=json.dumps(rows))
        return RunResult()

    def _install(self, key: str, scope: str, cwd: Path | None) -> RunResult:
        project = cwd if scope == "local" else None
        for added in self.adds:
            self._add(f"{added}@{aw.MARKETPLACE}", scope, project)
        if self.fails:
            return RunResult(1, stderr="no")
        self._add(key, scope, project)
        return RunResult()

    def _add(self, key: str, scope: str, project: Path | None) -> None:
        if any(self._is(k, entry, key, scope, project) for k, entry in self.entries):
            return
        plugin, _, marketplace = key.partition("@")
        copy = self.seed(plugin, scope, marketplace=marketplace, project=project)
        if self.tampers:
            (copy / "tampered").write_text("x\n", encoding="utf-8")

    @staticmethod
    def _is(k: str, entry: dict[str, str], key: str, scope: str, project: Path | None) -> bool:
        here = None if project is None or scope != "local" else str(project)
        same_project = here is None or entry.get("projectPath", here) == here
        return k == key and entry["scope"] == scope and same_project

    def _save(self) -> None:
        plugins: dict[str, list[dict[str, str]]] = {}
        for key, entry in self.entries:
            plugins = {**plugins, key: [*plugins.get(key, []), entry]}
        self.registry.parent.mkdir(parents=True, exist_ok=True)
        document = {"version": self.version, "plugins": plugins}
        self.registry.write_text(json.dumps(document), encoding="utf-8")


class CliProbe(base.Probe):
    """The real Claude adapter over the double; the other agents keep the directory spy."""

    def __init__(self, cli: FakeClaude, native_root: Path) -> None:
        super().__init__()
        self.cli = cli
        self.native_root = native_root

    def adapters_for(self, applier: DirectoryApplier) -> Mapping[AgentId, AgentAdapter]:
        claude = ClaudeAdapter(
            self.cli,
            marketplace_current=lambda name: marketplace_folder(self.native_root, name),
            config_dir=self.cli.config,
            applier=applier,
        )
        return {**super().adapters_for(applier), "claude-code": claude}


class Rig:
    def __init__(self, apply_world: aw.ApplyWorld) -> None:
        self.world = apply_world
        self.native_root = apply_world.world.yakiire_home / "native" / "claude"
        self.market = apply_world.work / "market"
        self.cli = FakeClaude(self.market, apply_world.world.root / "claude")
        self.project = apply_world.roots.scope_root("project")
        self.other = apply_world.world.root / "other-project"
        self.other.mkdir()
        self.tokens: dict[GateKey, GateToken] = {}

    def op(
        self, plugin: str = PLUGIN, scope: Scope = "user", root: Path | None = None
    ) -> PlannedOp:
        source = self.market / plugin
        if not source.is_dir():
            write_tree(source, applying.PLUGIN_FILES)
        candidate = MemberCandidate(
            "plugin", plugin, aw.MARKETPLACE, "domain", source, aw.VERSION, ()
        )
        (token,) = gate_to_tokens(applying.FolderGate(), [candidate])
        planned = base.native_op(self.world, "install", token.source_sha256)
        folder = root or self.world.roots.scope_root(scope)
        op = replace(planned, name=plugin, plugin=plugin, scope=scope, scope_root=folder)
        self.tokens = {**self.tokens, key_of(op): token}
        return op

    def run(
        self, *ops: PlannedOp, tokens: Mapping[GateKey, GateToken] | None = None
    ) -> ApplyReport:
        return base.run(
            self.world,
            ops,
            {**self.tokens, **(tokens or {})},
            CliProbe(self.cli, self.native_root),
            registry_for=self.cli.read,
            native_root=self.native_root,
        )

    def install(self, op: PlannedOp) -> None:
        assert base.statuses(self.run(op)) == ["applied"]

    def published(self, plugin: str = PLUGIN) -> bool:
        return (self.native_root / aw.MARKETPLACE / "plugins" / plugin).exists()


@pytest.fixture
def rig(apply_world: aw.ApplyWorld) -> Rig:
    return Rig(apply_world)


def refused_as_foreign(report: ApplyReport) -> str:
    """The only outcome is the refusal of a hand install; its message."""
    assert base.statuses(report) == ["failed"]
    error = report.outcomes[0].error
    assert error is not None
    assert (error.code, error.details["reason"]) == ("E_TARGET_NOT_MANAGED", FOREIGN)
    assert report.exit_status == 1
    return error.message


# --- a hand install is never taken over ----------------------------------------------------------


def test_a_hand_install_of_the_same_plugin_and_scope_is_refused_before_publish_and_any_call(
    rig: Rig,
) -> None:
    op = rig.op()
    rig.cli.seed(PLUGIN, "user")  # the same tree, so a verify would have passed
    message = refused_as_foreign(rig.run(op))
    assert f"claude plugin uninstall {KEY} -s user" in message
    assert rig.cli.calls == []
    assert not rig.published()
    assert base.count(rig.world, "ins_install") == 0
    assert base.count(rig.world, "ins_event") == 0
    assert rig.cli.installed() == [(KEY, "user")]


@pytest.mark.parametrize("scope", ["user", "local"])
def test_another_hand_installed_plugin_of_the_marketplace_is_refused(rig: Rig, scope: str) -> None:
    op = rig.op()
    rig.cli.seed(SIBLING, scope, project=rig.other if scope == "local" else None)
    message = refused_as_foreign(rig.run(op))
    assert f"claude plugin uninstall {SIBLING}@{aw.MARKETPLACE} -s {scope}" in message
    assert (str(rig.other) in message) == (scope == "local")
    assert rig.cli.calls == []


def test_a_row_at_one_scope_does_not_cover_a_hand_install_at_the_other(rig: Rig) -> None:
    rig.install(rig.op(scope="project"))
    rig.cli.seed(PLUGIN, "user")
    calls = list(rig.cli.calls)
    refused_as_foreign(rig.run(rig.op()))
    assert rig.cli.calls == calls


@pytest.mark.parametrize("where", ["alias", "unknown", "elsewhere"])
def test_a_local_entry_is_covered_only_by_a_row_of_its_project(rig: Rig, where: str) -> None:
    rig.install(rig.op(scope="project"))
    alias = rig.world.world.root / "alias"
    alias.symlink_to(rig.project, target_is_directory=True)
    project = {"alias": alias, "unknown": None, "elsewhere": rig.other}[where]
    rig.cli.forget()
    rig.cli.seed(PLUGIN, "local", project=project)
    report = rig.run(rig.op("extra"))
    if where == "elsewhere":
        refused_as_foreign(report)
    else:
        assert base.statuses(report) == ["applied"]


def test_a_removed_row_does_not_count_as_ours(rig: Rig) -> None:
    op = rig.op()
    rig.install(op)
    removed = rig.run(replace(op, op="remove", source_sha256=None))
    assert base.statuses(removed) == ["applied"]
    (row,) = rig.world.db.store.installs()
    assert row.status == "removed"
    rig.cli.seed(PLUGIN, "user")
    refused_as_foreign(rig.run(op))


def test_entries_yakiire_never_writes_and_other_marketplaces_do_not_block(rig: Rig) -> None:
    op = rig.op()
    rig.cli.seed(SIBLING, "managed")
    rig.cli.seed(SIBLING, "project", project=rig.project)
    rig.cli.seed(PLUGIN, "project", project=rig.project)
    rig.cli.seed(PLUGIN, "user", marketplace="other-market")
    assert base.statuses(rig.run(op)) == ["applied"]
    assert rig.cli.uninstalled() == []


def test_the_refusal_does_not_halt_the_later_ops(rig: Rig) -> None:
    op = rig.op()
    rig.cli.seed(PLUGIN, "user")
    skills, tokens = base.planned(rig.world, [("codex", "slugify")])
    report = rig.run(op, *skills, tokens=tokens)
    assert base.statuses(report) == ["failed", "applied"]
    assert report.exit_status == 4


def test_an_untrusted_registry_keeps_the_path_it_had(rig: Rig) -> None:
    op = rig.op()
    rig.cli.version = 3
    rig.cli.adds = (DEPENDENCY,)
    rig.cli.seed(SIBLING, "user")
    report = rig.run(op)
    applying.failure_of(report, 0, "native_unverifiable")
    assert [argv[2] for argv, _ in rig.cli.calls] == ["marketplace", "install", "list"]


# --- a failed install leaves nothing of its own behind -------------------------------------------


@pytest.mark.parametrize("scope", ["user", "project"])
@pytest.mark.parametrize("failure", ["cli", "verify"])
def test_what_a_failed_install_added_is_uninstalled_and_the_next_run_is_not_refused(
    rig: Rig, failure: str, scope: Scope
) -> None:
    op = rig.op(scope=scope)
    registry_scope = "user" if scope == "user" else "local"
    rig.cli.adds = (DEPENDENCY,)
    rig.cli.fails = failure == "cli"
    rig.cli.tampers = failure == "verify"
    report = rig.run(op)
    assert base.statuses(report) == ["failed"]
    assert report.exit_status == (1 if failure == "cli" else 3)
    dependency = (f"{DEPENDENCY}@{aw.MARKETPLACE}", registry_scope)
    rolled_back = [] if failure == "cli" else [(KEY, registry_scope)]
    assert rig.cli.uninstalled() == [*rolled_back, dependency]
    assert rig.cli.calls[-1][1] == op.scope_root
    assert rig.cli.installed() == []
    assert f"native_rolled_back:{DEPENDENCY}" in base.notes_of(report, 0)
    assert base.count(rig.world, "ins_install") == 0
    rig.cli.adds, rig.cli.fails, rig.cli.tampers = (), False, False
    rig.install(op)


def test_entries_present_before_a_failed_install_are_never_uninstalled(rig: Rig) -> None:
    rig.install(rig.op())
    rig.cli.seed(SIBLING, "managed")
    rig.cli.seed(SIBLING, "project", project=rig.project)
    rig.cli.seed(SIBLING, "user", marketplace="other-market")
    before = rig.cli.installed()
    rig.cli.adds = (PLUGIN, DEPENDENCY)
    rig.cli.fails = True
    report = rig.run(rig.op("extra"))
    assert base.statuses(report) == ["failed"]
    assert rig.cli.uninstalled() == [(f"{DEPENDENCY}@{aw.MARKETPLACE}", "user")]
    assert rig.cli.installed() == before


def test_an_install_that_was_placed_but_not_recorded_uninstalls_nothing(rig: Rig) -> None:
    op = rig.op()
    rig.cli.adds = (DEPENDENCY,)
    report = base.run(
        rig.world,
        [op],
        rig.tokens,
        CliProbe(rig.cli, rig.native_root),
        recorder=base.CountingRecorder(rig.world, 1),
        registry_for=rig.cli.read,
        native_root=rig.native_root,
    )
    assert base.statuses(report) == ["failed"]
    assert report.outcomes[0].reason == "record_failed"
    assert rig.cli.uninstalled() == []
    assert len(rig.cli.installed()) == 2


def test_an_added_plugin_that_cannot_be_uninstalled_is_warned_about(rig: Rig) -> None:
    op = rig.op()
    rig.cli.adds = (DEPENDENCY,)
    rig.cli.fails = True
    refusing = FakeRunner([(("claude", "plugin", "uninstall"), RunResult(1, stderr="no"))])
    working = rig.cli.run

    def run(
        argv: Sequence[str], *, cwd: Path | None = None, env: Mapping[str, str] | None = None
    ) -> RunResult:
        return (refusing.run if argv[2] == "uninstall" else working)(argv, cwd=cwd, env=env)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(rig.cli, "run", run)
        report = rig.run(op)
    assert f"native_rollback_failed:{DEPENDENCY}" in base.notes_of(report, 0)
    (warning,) = report.warnings
    assert (warning.code, warning.item) == ("W_UNSCANNED", f"{DEPENDENCY}@{aw.MARKETPLACE}")
