"""The three security fixes of `agent run` (W9-G4): the ephemeral folder list is gated, a path
that holds the list separator is refused, and the installed items are checked against the
revocation feed before the agent is started.

* EPHEMERAL: `agent run claude --no-exec --ephemeral` prints `CLAUDE_CODE_PLUGIN_DIRS`. Every
  plugin whose folder would be printed goes through the read-only gate first (a preview can
  approve nothing), the noop ones too; the ops are selected by an allowlist, so a skip op and a
  remove op never reach the list.
* SEPARATOR: a plugin folder that holds `os.pathsep` would split into two entries of the list; it is
  refused (E_PATH_ESCAPE) before anything is printed or started.
* REVOCATION: after the reconcile, every item that is already installed (the noop ops, drifted
  ones included, whose on-disk copy is what is hashed) is asked of the gate, with no approval
  prompt; a hit is E_SECURITY_GATE (exit 3) and the exec double is never called.

The gate double decides by the HASH of the candidate tree (and of its member folders), as the real
revocation hook does, so a name table could not stand in for it. No test can replace the test run:
the same autouse fixture as `test_cli_agent_run` turns every real exec path into the sentinel.
"""

import ast
import os
import shutil
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any, Final, NoReturn

import pytest

from tests.install.support import cli_world as cw
from tests.install.support import fixtures
from tests.install.support import flow_world as flow
from tests.install.support.agent_cli import AgentRig, make_rig, run_agent_app
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_install_rig import live
from tests.install.support.cli_world import ExecSentinel
from tests.install.support.env import TempWorld
from yakiire.core import proc
from yakiire.core.folderhash import folder_hash
from yakiire.install import cli_agent
from yakiire.install.cli_deps import EngineParts
from yakiire.install.errors import InstallError
from yakiire.install.gate import (
    CandidateLike,
    GateOutcome,
    ScanFacts,
    ScanGate,
    installer_source_hash,
)
from yakiire.install.member_gate import members_of
from yakiire.install.plan_model import InstallPlan
from yakiire.install.seam import AgentId, InstalledRow, InstalledState, OpKind, PlannedOp
from yakiire.install.skillstore.hashroles import strict_folder_hash

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN_DIRS: Final = "CLAUDE_CODE_PLUGIN_DIRS"
PLUGIN: Final = "tracing"
AGENT_SOURCE: Final = Path(cli_agent.__file__)
REAL_EXEC_NAMES: Final = (
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "execl",
    "execle",
    "execlp",
    "execlpe",
)


def _refuse_real_exec(*args: Any, **kwargs: Any) -> NoReturn:
    raise ExecSentinel("a real exec function was reached")


@pytest.fixture(autouse=True)
def no_real_exec(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Every real exec path of this process stops with the sentinel instead of replacing the run."""
    for name in REAL_EXEC_NAMES:
        monkeypatch.setattr(os, name, _refuse_real_exec)
    defaults = proc.exec_replace.__kwdefaults__
    assert defaults is not None
    monkeypatch.setitem(defaults, "execvpe", _refuse_real_exec)
    yield


class HashRevokingGate(cw.RecordingGate):
    """Allows everything, except a candidate whose tree hash or member hash is in `revoked`."""

    def __init__(self) -> None:
        super().__init__()
        self.revoked: set[str] = set()
        self.asked: list[str] = []

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        allowed = super().decide(candidate)
        seen = {installer_source_hash(candidate), *getattr(candidate, "member_hashes", ())}
        hit = sorted(seen & self.revoked)
        if hit:
            return GateOutcome("deny", "revoked", observed={"revoked": hit[0]})
        return allowed


def _rig(world: TempWorld, audit: WriteAudit, agent: AgentId) -> AgentRig:
    gate = HashRevokingGate()
    return make_rig(world, audit, (agent,), plugins=(PLUGIN,), gate=gate)


def _start(rig: AgentRig, *argv: str) -> None:
    with pytest.raises(ExecSentinel):
        run_agent_app(rig.deps, "run", *argv)


def _gate_of(rig: AgentRig) -> HashRevokingGate:
    assert isinstance(rig.gate, HashRevokingGate)
    return rig.gate


def _skill_rows(rig: AgentRig) -> list[Any]:
    rows = [row for row in live(rig.chain) if row.mode == "skills-dir" and row.skill is not None]
    assert rows, "the codex run installs the skill folders of the plugin as copies"
    return rows


def _member_hashes(rig: AgentRig) -> tuple[str, ...]:
    plugin = rig.chain.catalog.plugin(PLUGIN)
    assert plugin is not None
    hashes = members_of(plugin)
    assert hashes, "the plugin ships at least one skill folder"
    return hashes


def _native_op(rig: AgentRig, world: TempWorld, op: OpKind) -> PlannedOp:
    return PlannedOp(
        op=op,
        agent="claude-code",
        kind="plugin",
        name=PLUGIN,
        marketplace=rig.chain.catalog.name,
        version=None,
        mode="native",
        scope="user",
        scope_root=world.root,
    )


def _roots_of(rig: AgentRig) -> Any:
    return rig.deps.roots_for(None, None)


def _native_row(rig: AgentRig) -> InstalledRow:
    """An installed native plugin row of claude, declared by hand (not by any layer)."""
    roots = _roots_of(rig)
    return InstalledRow(
        id="row-native",
        scope="user",
        scope_root=roots.home,
        agent="claude-code",
        kind="plugin",
        marketplace=rig.chain.catalog.name,
        version="1",
        source_sha256="a" * 64,
        installed_sha256="a" * 64,
        mode="native",
        target_path=roots.home / "native-plugin",
        status="installed",
        declared_by=("manual",),
        plugin=PLUGIN,
    )


def _plan_of(rig: AgentRig, world: TempWorld, *ops: OpKind) -> InstallPlan:
    return InstallPlan(tuple(_native_op(rig, world, op) for op in ops), ())


def _deps_of(rig: AgentRig) -> Any:
    return replace(flow.deps_of(rig.chain), gate=rig.gate)


# --- 1. the ephemeral folder list is gated -----------------------------------------------------


def test_a_revoked_plugin_behind_a_noop_op_is_not_emitted(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "claude-code")
    _gate_of(rig).revoked = {_member_hashes(rig)[0]}
    plan = _plan_of(rig, world, "noop")
    with pytest.raises(InstallError) as caught:
        cli_agent._ephemeral_env(plan, _deps_of(rig), ())
    assert str(caught.value).startswith("E_SECURITY_GATE:")


def test_a_plugin_that_the_gate_allows_is_emitted_for_every_allowlisted_op(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "claude-code")
    plugin = rig.chain.catalog.plugin(PLUGIN)
    assert plugin is not None
    allowed: tuple[OpKind, ...] = ("install", "update", "repair", "noop")
    for op in allowed:
        env = cli_agent._ephemeral_env(_plan_of(rig, world, op), _deps_of(rig), ())
        assert env[PLUGIN_DIRS] == str(plugin.path)


@pytest.mark.parametrize("op", ["skip", "remove"])
def test_a_skip_or_remove_op_is_not_emitted(
    world: TempWorld, write_audit: WriteAudit, op: OpKind
) -> None:
    rig = _rig(world, write_audit, "claude-code")
    env = cli_agent._ephemeral_env(_plan_of(rig, world, op), _deps_of(rig), ())
    assert PLUGIN_DIRS not in env
    assert rig.gate.decided == []


def test_an_ask_cannot_be_answered_by_a_preview(world: TempWorld, write_audit: WriteAudit) -> None:
    gate = cw.RecordingGate(default=cw.ORDINARY_ASK)
    rig = make_rig(world, write_audit, ("claude-code",), plugins=(PLUGIN,), gate=gate)
    with pytest.raises(InstallError) as caught:
        cli_agent._ephemeral_env(_plan_of(rig, world, "noop"), _deps_of(rig), ())
    assert str(caught.value).startswith("E_SECURITY_GATE:")


def test_the_preview_of_a_revoked_plugin_prints_no_folder_and_exits_3(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "claude-code")
    _gate_of(rig).revoked = {_member_hashes(rig)[0]}
    result = run_agent_app(rig.deps, "run", "claude", "--no-exec", "--ephemeral")
    assert result.exit_code == 3, result.output
    assert "error: E_SECURITY_GATE:" in result.stderr
    assert PLUGIN_DIRS not in result.stdout
    assert rig.exec_double.calls == []
    assert live(rig.chain) == []


# --- 2. a path that holds the list separator ---------------------------------------------------


def test_a_plugin_folder_with_the_separator_is_refused_before_anything_is_printed(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "claude-code")
    plugin = rig.chain.catalog.plugin(PLUGIN)
    assert plugin is not None
    twisted = world.root / f"twisted{os.pathsep}plugin"
    shutil.copytree(plugin.path, twisted)
    patched = replace(
        rig.chain.catalog,
        plugins=tuple(
            replace(p, path=twisted) if p.name == PLUGIN else p for p in rig.chain.catalog.plugins
        ),
    )

    def engine_for(roots: Any, choice: Any) -> EngineParts:
        parts = rig.deps.engine_for(roots, choice)
        return replace(
            parts, install_deps=replace(parts.install_deps, catalog_for=lambda _: patched)
        )

    deps = replace(rig.deps, engine_for=engine_for)
    result = run_agent_app(deps, "run", "claude", "--no-exec", "--ephemeral")
    assert result.exit_code == 1, result.output
    assert "error: E_PATH_ESCAPE:" in result.stderr
    assert PLUGIN_DIRS not in result.stdout
    assert str(twisted) not in result.output
    assert rig.exec_double.calls == []
    assert live(rig.chain) == []


def test_the_separator_check_names_the_os_list_separator() -> None:
    tree = ast.parse(AGENT_SOURCE.read_text(encoding="utf-8"))
    sources = [ast.unparse(node) for node in ast.walk(tree) if isinstance(node, ast.Compare)]
    assert any("os.pathsep in" in text for text in sources)


# --- 3. the installed items are checked before the start ---------------------------------------


def test_the_run_starts_when_nothing_installed_is_revoked(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "codex")
    _start(rig, "codex")
    _start(rig, "codex")
    assert len(rig.exec_double.calls) == 2


def test_a_revoked_installed_skill_behind_a_noop_op_stops_the_start(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "codex")
    _start(rig, "codex")
    [first, *_] = _skill_rows(rig)
    _gate_of(rig).revoked = {strict_folder_hash(first.target_path)}
    result = run_agent_app(rig.deps, "run", "codex")
    assert result.exit_code == 3, result.output
    assert "error: E_SECURITY_GATE:" in result.stderr
    assert len(rig.exec_double.calls) == 1


def test_a_drifted_row_is_judged_by_the_hash_on_disk(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "codex")
    _start(rig, "codex")
    [first, *_] = _skill_rows(rig)
    (first.target_path / "tampered.txt").write_text("changed after the install\n", encoding="utf-8")
    on_disk = strict_folder_hash(first.target_path)
    assert on_disk != first.installed_sha256
    _gate_of(rig).revoked = {on_disk}
    result = run_agent_app(rig.deps, "run", "codex")
    assert result.exit_code == 3, result.output
    assert "error: E_SECURITY_GATE:" in result.stderr
    assert len(rig.exec_double.calls) == 1


def test_a_revoked_member_of_an_installed_plugin_stops_the_start(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "claude-code")
    _gate_of(rig).revoked = {_member_hashes(rig)[-1]}
    plan = _plan_of(rig, world, "noop")
    with pytest.raises(InstallError) as caught:
        cli_agent._require_installed_not_revoked(plan, _deps_of(rig), "claude-code", _roots_of(rig))
    assert str(caught.value).startswith("E_SECURITY_GATE:")


def test_an_installed_item_that_the_gate_only_asks_about_does_not_stop_the_start(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "codex")
    _start(rig, "codex")
    rig.gate.default = cw.ORDINARY_ASK
    _start(rig, "codex")
    assert len(rig.exec_double.calls) == 2


def test_a_preview_checks_no_installed_item(world: TempWorld, write_audit: WriteAudit) -> None:
    rig = _rig(world, write_audit, "codex")
    _start(rig, "codex")
    seen = len(rig.gate.decided)
    result = run_agent_app(rig.deps, "run", "codex", "--no-exec")
    assert result.exit_code == 0, result.output
    assert len(rig.gate.decided) == seen


# --- 4. the revocation answer must not depend on the scan verdict ------------------------------


class RealScanGate(cw.RecordingGate):
    """The library `ScanGate` behind the recording gate.

    The library asks its revocation hook only for a scan that would allow, so a scan that denies
    never reaches the hook: the case the run must not take for "not revoked".
    """

    def __init__(self) -> None:
        super().__init__()
        self.level = "SAFE"
        self.revoked: set[str] = set()
        self.real = ScanGate(load_scanner=lambda: self._scan, revoked=self._listed)

    def _scan(self, kind: str, tree: Path) -> ScanFacts:
        digest = strict_folder_hash(tree) if kind == "skill" else folder_hash(tree)
        return ScanFacts(
            level=self.level, is_complete=True, folder_hash=digest, score=0, findings=0
        )

    def _listed(self, candidate: CandidateLike, digest: str) -> str | None:
        return digest if digest in self.revoked else None

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        self.decided.append(candidate.name)
        return self.real.decide(candidate)


def _real_gate_rig(world: TempWorld, audit: WriteAudit) -> tuple[AgentRig, RealScanGate]:
    gate = RealScanGate()
    return make_rig(world, audit, ("codex",), plugins=(PLUGIN,), gate=gate), gate


@pytest.mark.parametrize("level", ["DO_NOT_INSTALL", "CAUTIONARY"])
def test_a_revoked_installed_skill_stops_the_start_whatever_the_scan_says(
    world: TempWorld, write_audit: WriteAudit, level: str
) -> None:
    rig, gate = _real_gate_rig(world, write_audit)
    _start(rig, "codex")
    [first, *_] = _skill_rows(rig)
    gate.revoked = {strict_folder_hash(first.target_path)}
    gate.level = level
    result = run_agent_app(rig.deps, "run", "codex")
    assert result.exit_code == 3, result.output
    assert "error: E_SECURITY_GATE:" in result.stderr
    assert len(rig.exec_double.calls) == 1


@pytest.mark.parametrize("reason", ["scan_failed", "scanner_broken", "scan_incomplete"])
def test_any_deny_of_an_installed_item_stops_the_start(
    world: TempWorld, write_audit: WriteAudit, reason: str
) -> None:
    rig = _rig(world, write_audit, "codex")
    _start(rig, "codex")
    rig.gate.default = GateOutcome("deny", reason)
    result = run_agent_app(rig.deps, "run", "codex")
    assert result.exit_code == 3, result.output
    assert "error: E_SECURITY_GATE:" in result.stderr
    assert len(rig.exec_double.calls) == 1


def test_the_real_gate_that_allows_every_installed_item_lets_the_run_start(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig, _gate = _real_gate_rig(world, write_audit)
    _start(rig, "codex")
    _start(rig, "codex")
    assert len(rig.exec_double.calls) == 2


# --- 5. every installed row of the agent is checked, not only the ops of this plan -------------


def _deps_with_rows(rig: AgentRig, rows: tuple[Any, ...]) -> Any:
    return replace(_deps_of(rig), state_for=lambda: InstalledState(rows))


def _empty_plan_check(rig: AgentRig, rows: tuple[Any, ...], agent: AgentId) -> None:
    deps = _deps_with_rows(rig, rows)
    cli_agent._require_installed_not_revoked(InstallPlan((), ()), deps, agent, _roots_of(rig))


def _revoked_first_row(rig: AgentRig) -> Any:
    [first, *_] = _skill_rows(rig)
    _gate_of(rig).revoked = {strict_folder_hash(first.target_path)}
    return first


def test_a_revoked_manual_row_that_the_plan_does_not_name_stops_the_start(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "codex")
    _start(rig, "codex")
    manual = replace(_revoked_first_row(rig), declared_by=("manual",))
    with pytest.raises(InstallError) as caught:
        _empty_plan_check(rig, (manual,), "codex")
    assert str(caught.value).startswith("E_SECURITY_GATE:")


def test_a_row_of_another_agent_scope_or_state_is_not_asked(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "codex")
    _start(rig, "codex")
    first = _revoked_first_row(rig)
    elsewhere = _roots_of(rig).home / "another-project"
    # a gemini row in a folder only gemini reads: a gemini row under the shared `.agents/skills`
    # folder is codex's business too (test_cli_agent_run_shared_rows).
    gemini_only = _roots_of(rig).home / ".gemini" / "skills" / first.target_path.name
    harmless = (
        replace(first, status="removed"),
        replace(first, status="missing"),
        replace(first, scope_root=elsewhere),
        replace(first, agent="gemini", target_path=gemini_only),
    )
    for row in harmless:
        _empty_plan_check(rig, (row,), "codex")
    with pytest.raises(InstallError):
        _empty_plan_check(rig, (first,), "codex")
    with pytest.raises(InstallError):
        _empty_plan_check(rig, (replace(first, status="drifted"),), "codex")


def test_a_revoked_native_plugin_row_that_the_plan_does_not_name_stops_the_start(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "claude-code")
    _gate_of(rig).revoked = {_member_hashes(rig)[0]}
    native = _native_row(rig)
    with pytest.raises(InstallError) as caught:
        _empty_plan_check(rig, (native,), "claude-code")
    assert str(caught.value).startswith("E_SECURITY_GATE:")


def test_an_installed_row_that_cannot_be_named_to_the_gate_stops_the_start(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = _rig(world, write_audit, "codex")
    _start(rig, "codex")
    [first, *_] = _skill_rows(rig)
    with pytest.raises(InstallError) as caught:
        _empty_plan_check(rig, (replace(first, skill=None),), "codex")
    assert str(caught.value).startswith("E_SECURITY_GATE:")
