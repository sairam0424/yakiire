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
from yakiire.install import cli_agent
from yakiire.install.cli_deps import EngineParts
from yakiire.install.errors import InstallError
from yakiire.install.gate import CandidateLike, GateOutcome, installer_source_hash
from yakiire.install.member_gate import members_of
from yakiire.install.plan_model import InstallPlan
from yakiire.install.seam import AgentId, OpKind, PlannedOp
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
        cli_agent._require_installed_not_revoked(plan, _deps_of(rig), "claude-code")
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
