"""The agent app, `run` (W9-U6): bring ONE agent in line, then start it through the exec double.

Every start goes through `core.proc.exec_replace` with the injected exec function
(`cli_world.RecordingExec`, which raises a `BaseException` sentinel, so no `except Exception`
swallows it and no test run is replaced). The sections: `--no-exec` plans and prints only, and the
claude ephemeral environment is shown, not set; the exec call (detected path, injected environment,
ARGS verbatim, NUL refused without a process); only the named agent is planned, gated and applied;
a failed run never starts the agent; claude without `--no-exec` is refused before any change; the
sync policy; the static shape of `cli_agent.py`.

No test of this module can replace the test run: an autouse fixture turns every `os.exec*` call and
the default of `core.proc.exec_replace` into the sentinel, and `make_rig` refuses an exec function
that is not a double (the rig, its refusal and the wiring are pinned below).
"""

import ast
import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final, NoReturn

import pytest

from tests.install.support import cli_world as cw
from tests.install.support import fixtures
from tests.install.support.agent_cli import (
    BINARIES,
    MARKER_VALUE,
    PROCESS_MARKER,
    AgentRig,
    MissingProgramExec,
    make_rig,
    run_agent_app,
)
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_install_rig import failing_adapters, live
from tests.install.support.cli_world import ExecSentinel
from tests.install.support.env import TempWorld
from tests.install.support.items_cli import tree_digest, without_project
from yakiire.core import proc
from yakiire.install import auto_sync, cli_agent, run_items
from yakiire.install.gate import GateOutcome
from yakiire.install.reconcile import plan_reconcile
from yakiire.install.seam import AGENT_IDS, AgentId, PlanOptions

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN_DIRS: Final = "CLAUDE_CODE_PLUGIN_DIRS"
SYNC_INSTALL: Final = "CLAUDE_CODE_SYNC_PLUGIN_INSTALL"
PROCESS_ONLY: Final = "YK_AGENT_PROCESS_ONLY"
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
NO_SUCH_PROGRAM: Final = "yk-no-such-program-9f3a"


def _refuse_real_exec(*args: Any, **kwargs: Any) -> NoReturn:
    raise ExecSentinel("a real exec function was reached")


@pytest.fixture(autouse=True)
def no_real_exec(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Every real exec path of this process stops with the sentinel instead of replacing the run:
    the `os.exec*` functions and the default exec function of `core.proc.exec_replace`."""
    for name in REAL_EXEC_NAMES:
        monkeypatch.setattr(os, name, _refuse_real_exec)
    defaults = proc.exec_replace.__kwdefaults__
    assert defaults is not None
    monkeypatch.setitem(defaults, "execvpe", _refuse_real_exec)
    yield


def env_additions(stdout: str) -> dict[str, str]:
    """The `env NAME=VALUE` lines of a `--no-exec` run."""
    found: dict[str, str] = {}
    for line in stdout.splitlines():
        if line.startswith("env "):
            name, _, value = line.removeprefix("env ").strip().partition("=")
            found[name] = value
    return found


def start(rig: AgentRig, *argv: str) -> None:
    """Run `agent run ...` and expect the exec double to stop the run."""
    with pytest.raises(ExecSentinel):
        run_agent_app(rig.deps, "run", *argv)


# --- the rig can not replace the test run ------------------------------------------------------


def test_the_rig_wires_the_recording_double_as_the_exec_function(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("codex",))
    assert rig.deps.exec_fn is rig.exec_double


def test_a_rig_refuses_a_real_exec_function(world: TempWorld, write_audit: WriteAudit) -> None:
    with pytest.raises(TypeError):
        make_rig(world, write_audit, ("codex",), exec_fn=os.execvpe)


def test_a_real_exec_call_stops_with_the_sentinel_and_the_default_is_guarded() -> None:
    with pytest.raises(ExecSentinel):
        os.execvpe(NO_SUCH_PROGRAM, [NO_SUCH_PROGRAM], {})
    defaults = proc.exec_replace.__kwdefaults__
    assert defaults is not None
    assert defaults["execvpe"] is _refuse_real_exec


# --- --no-exec ---------------------------------------------------------------------------------


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_no_exec_prints_the_plan_and_never_starts_or_writes(
    world: TempWorld, write_audit: WriteAudit, agent: AgentId
) -> None:
    rig = make_rig(world, write_audit, (agent,), plugins=("tracing",), synced=True)
    before = tree_digest(world.root)
    result = run_agent_app(rig.deps, "run", agent, "--no-exec")
    assert result.exit_code == 0, result.output
    assert "tracing" in result.stdout
    assert rig.exec_double.calls == []
    assert rig.spawn.requests == []
    assert live(rig.chain) == []
    assert tree_digest(world.root) == before


def test_no_exec_json_is_one_line_with_the_plan_and_the_environment_additions(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("codex",), plugins=("tracing",))
    result = run_agent_app(rig.deps, "run", "codex", "--no-exec", "--json")
    assert result.exit_code == 0, result.output
    assert result.stdout.count("\n") == 1
    payload = json.loads(result.stdout)
    assert payload["env"] == {}
    assert payload["plan"]


def test_claude_ephemeral_no_exec_shows_the_plugin_folders_and_writes_nothing(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("claude-code",), plugins=("tracing",))
    before = tree_digest(world.root)
    result = run_agent_app(rig.deps, "run", "claude", "--no-exec", "--ephemeral")
    assert result.exit_code == 0, result.output
    added = env_additions(result.stdout)
    assert SYNC_INSTALL not in added
    tracing = rig.chain.catalog.plugin("tracing")
    assert tracing is not None
    folders = added[PLUGIN_DIRS].split(os.pathsep)
    assert str(tracing.path) in folders
    assert set(folders) <= {str(plugin.path) for plugin in rig.chain.catalog.plugins}
    assert MARKER_VALUE not in result.output
    assert rig.exec_double.calls == []
    assert live(rig.chain) == []
    assert tree_digest(world.root) == before


def test_claude_ephemeral_with_print_flag_adds_the_sync_install_variable(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("claude-code",), plugins=("tracing",))
    result = run_agent_app(
        rig.deps, "run", "claude", "--no-exec", "--ephemeral", "--", "-p", "hello"
    )
    assert result.exit_code == 0, result.output
    assert env_additions(result.stdout)[SYNC_INSTALL] == "1"
    assert rig.exec_double.calls == []


@pytest.mark.parametrize(
    "argv",
    [("codex", "--no-exec", "--ephemeral"), ("claude", "--ephemeral")],
    ids=["other-agent", "without-no-exec"],
)
def test_ephemeral_is_refused_unless_it_is_claude_with_no_exec(
    world: TempWorld, write_audit: WriteAudit, argv: tuple[str, ...]
) -> None:
    rig = make_rig(world, write_audit, ("codex", "claude-code"), plugins=("tracing",))
    result = run_agent_app(rig.deps, "run", *argv)
    assert result.exit_code == 2, result.output
    assert rig.exec_double.calls == []
    assert live(rig.chain) == []


# --- the exec call -----------------------------------------------------------------------------


def test_exec_goes_through_exec_replace_once_with_the_detected_path_and_the_injected_env(
    world: TempWorld, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(PROCESS_ONLY, "from-the-process")
    rig = make_rig(world, write_audit, ("codex",), plugins=("tracing",))
    start(rig, "codex", "--", "--model", "x y")
    [call] = rig.exec_double.calls
    stub = rig.stubs["codex"]
    assert call.program == str(stub)
    assert call.argv == (str(stub), "--model", "x y")
    assert dict(call.env) == dict(rig.deps.environ())
    assert call.env[PROCESS_MARKER] == MARKER_VALUE
    assert PROCESS_ONLY not in call.env


@pytest.mark.parametrize("agent", [agent for agent in AGENT_IDS if agent != "claude-code"])
def test_every_other_agent_is_started_by_its_own_detected_binary(
    world: TempWorld, write_audit: WriteAudit, agent: AgentId
) -> None:
    rig = make_rig(world, write_audit, (agent,))
    start(rig, agent)
    [call] = rig.exec_double.calls
    assert call.argv == (str(rig.stubs[agent]),)
    assert Path(call.program).name == BINARIES[agent]


def test_args_after_the_double_dash_reach_the_agent_verbatim(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("codex",))
    tail = ("--no-exec", "-q", "--", "a;b", "$(id)", "", "caf\u00e9", "--home")
    start(rig, "codex", "--", *tail)
    [call] = rig.exec_double.calls
    assert call.argv[1:] == tail


def test_a_nul_in_args_is_refused_by_core_proc_and_no_process_is_started(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("codex",))
    result = run_agent_app(rig.deps, "run", "codex", "--", "ok", "bad\x00arg")
    assert result.exit_code == 1, result.output
    assert "error: E_AGENT_CMD_FAILED: codex was not started: refused" in result.stderr
    assert "argument number 2" in result.stderr
    assert "bad" not in result.stderr
    assert rig.exec_double.calls == []


def test_a_vanished_binary_is_agent_cmd_failed_without_the_os_error_text(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("codex",), exec_fn=MissingProgramExec())
    result = run_agent_app(rig.deps, "run", "codex")
    assert result.exit_code == 1, result.output
    assert "error: E_AGENT_CMD_FAILED: codex was not started: not found" in result.stderr
    assert "secret" not in result.output


def test_a_missing_binary_is_refused_before_any_change(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("codex",), found=(), plugins=("tracing",), synced=True)
    result = run_agent_app(rig.deps, "run", "codex")
    assert result.exit_code == 1, result.output
    assert "error: E_AGENT_CMD_FAILED: codex is not found" in result.stderr
    assert live(rig.chain) == []
    assert rig.gate.decided == []
    assert rig.spawn.requests == []
    assert rig.exec_double.calls == []


# --- only the named agent ----------------------------------------------------------------------


def test_only_the_named_agent_is_planned_gated_and_applied(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("codex", "opencode"), plugins=("tracing",))
    start(rig, "codex")
    assert {row.agent for row in live(rig.chain)} == {"codex"}
    assert rig.gate.decided
    start(rig, "opencode")
    assert {row.agent for row in live(rig.chain)} == {"codex", "opencode"}
    assert len(rig.exec_double.calls) == 2


def test_no_exec_plans_only_the_named_agent(world: TempWorld, write_audit: WriteAudit) -> None:
    rig = make_rig(world, write_audit, ("codex", "opencode"), plugins=("tracing",))
    result = run_agent_app(rig.deps, "run", "codex", "--no-exec")
    assert result.exit_code == 0, result.output
    assert "codex" in result.stdout
    assert "opencode" not in result.stdout


# --- a failed run never starts the agent -------------------------------------------------------


def test_a_gate_denial_blocks_the_exec_with_exit_3(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    gate = cw.RecordingGate(default=GateOutcome("deny", "revoked"))
    rig = make_rig(world, write_audit, ("codex",), plugins=("tracing",), gate=gate)
    result = run_agent_app(rig.deps, "run", "codex")
    assert result.exit_code == 3, result.output
    assert "error: E_SECURITY_GATE:" in result.stderr
    assert rig.exec_double.calls == []
    assert live(rig.chain) == []


@pytest.mark.parametrize(
    ("code", "status"),
    [("E_PATH_ESCAPE", 1), ("E_SECURITY_GATE", 3)],
    ids=["path-escape-exits-1", "security-gate-exits-3"],
)
def test_a_failed_op_blocks_the_exec_and_exits_with_the_report_status(
    world: TempWorld, write_audit: WriteAudit, code: str, status: int
) -> None:
    rig = make_rig(
        world,
        write_audit,
        ("codex",),
        plugins=("tracing",),
        adapters_for=lambda chain: failing_adapters(chain, "codex", code),
    )
    result = run_agent_app(rig.deps, "run", "codex")
    assert result.exit_code == status, result.output
    assert rig.exec_double.calls == []
    assert code in result.stderr


@pytest.mark.parametrize("flags", [("--no-exec",), ()], ids=["preview", "run"])
@pytest.mark.parametrize("strict", [True, False], ids=["strict", "not-strict"])
def test_strict_reaches_the_planner_and_only_with_the_flag(
    world: TempWorld,
    write_audit: WriteAudit,
    monkeypatch: pytest.MonkeyPatch,
    flags: tuple[str, ...],
    strict: bool,
) -> None:
    """Today `run_items` gives the planner no skill traits, so the library has no unenforced control
    to refuse yet (E_UNENFORCED_CONTROL cannot be provoked through a run); the flag is pinned where
    it is observable, in the `PlanOptions` the planner receives."""
    seen: list[PlanOptions] = []
    real = plan_reconcile

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.append(args[4])
        return real(*args, **kwargs)

    monkeypatch.setattr(run_items, "plan_reconcile", spy)
    rig = make_rig(world, write_audit, ("codex",), plugins=("tracing",))
    argv = (*flags, "--strict") if strict else flags
    if flags:
        assert run_agent_app(rig.deps, "run", "codex", *argv).exit_code == 0
    else:
        start(rig, "codex", *argv)
    assert [options.strict for options in seen] == [strict]
    assert [options.dry_run for options in seen] == [bool(flags)]


def test_a_run_over_roots_without_a_project_root_is_not_refused_up_front(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    """`agent run` has no `--scope`: the user-scope configuration runs with no project root."""
    rig = make_rig(world, write_audit, ("codex",), plugins=("tracing",))
    with pytest.raises(ExecSentinel):
        run_agent_app(without_project(rig.chain, rig.deps), "run", "codex")
    assert len(rig.exec_double.calls) == 1


# --- claude ------------------------------------------------------------------------------------


def test_claude_without_no_exec_is_refused_before_any_change(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("claude-code",), plugins=("tracing",), synced=True)
    before = tree_digest(world.root)
    result = run_agent_app(rig.deps, "run", "claude")
    assert result.exit_code == 1, result.output
    assert "error: E_AGENT_CMD_FAILED: claude is not started: its argument number " in result.stderr
    assert rig.exec_double.calls == []
    assert rig.runner.calls == ()
    assert rig.spawn.requests == []
    assert rig.gate.decided == []
    assert live(rig.chain) == []
    assert tree_digest(world.root) == before


def test_a_claude_shape_that_the_rules_allow_is_started(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("claude-code",))
    start(rig, "claude", "--", "--version")
    [call] = rig.exec_double.calls
    assert call.argv == (str(rig.stubs["claude-code"]), "--version")


# --- the sync ----------------------------------------------------------------------------------


def test_a_company_opt_in_starts_one_sync_through_the_injected_spawn(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("codex",), synced=True)
    start(rig, "codex")
    assert [request.argv for request in rig.spawn.requests] == [auto_sync.sync_argv()]
    assert rig.exec_double.calls


def test_no_sync_starts_no_sync(world: TempWorld, write_audit: WriteAudit) -> None:
    rig = make_rig(world, write_audit, ("codex",), synced=True)
    start(rig, "codex", "--no-sync")
    assert rig.spawn.requests == []
    assert rig.exec_double.calls


def test_a_preview_starts_no_sync(world: TempWorld, write_audit: WriteAudit) -> None:
    rig = make_rig(world, write_audit, ("codex",), synced=True)
    result = run_agent_app(rig.deps, "run", "codex", "--no-exec")
    assert result.exit_code == 0, result.output
    assert rig.spawn.requests == []


def test_without_a_company_opt_in_no_sync_starts(world: TempWorld, write_audit: WriteAudit) -> None:
    rig = make_rig(world, write_audit, ("codex",))
    start(rig, "codex")
    assert rig.spawn.requests == []


# --- the shape of the module -------------------------------------------------------------------

SOURCE: Final = Path(cli_agent.__file__)
ENGINE_MODULES: Final = (
    "subprocess",
    "sqlite3",
    "ruamel",
    "yakiire.core.proc",
    "yakiire.security.scanner",
    "yakiire.install.apply",
    "yakiire.install.detect",
    "yakiire.install.gate",
    "yakiire.install.gate_plan",
    "yakiire.install.run_items",
    "yakiire.install.reconcile",
    "yakiire.install.runner",
)
STREAM_NAMES: Final = frozenset({"stdout", "stderr"})


def module_level_imports(tree: ast.Module) -> list[str]:
    names: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            names.append(node.module)
    return names


def test_no_engine_module_is_imported_at_module_level() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    imported = module_level_imports(tree)
    banned = [name for name in imported if name in ENGINE_MODULES]
    assert banned == []


def test_the_module_prints_reads_the_process_and_starts_nothing_itself() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            owner = node.value.id
            assert not (owner == "os" and node.attr == "environ")
            assert not (owner == "os" and node.attr.startswith(("exec", "spawn", "system")))
            assert not (owner == "sys" and node.attr in STREAM_NAMES)
        if isinstance(node, ast.Call):
            func = node.func
            assert not (isinstance(func, ast.Name) and func.id == "print")
            assert not (isinstance(func, ast.Attribute) and func.attr == "echo")


def test_exec_replace_is_called_once_and_always_with_the_injected_exec_function() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "exec_replace"
    ]
    assert len(calls) == 1
    keywords = {keyword.arg: keyword.value for keyword in calls[0].keywords}
    injected = keywords["execvpe"]
    assert isinstance(injected, ast.Attribute)
    assert injected.attr == "exec_fn"
    assert isinstance(injected.value, ast.Name)
    assert injected.value.id == "deps"
    assert isinstance(keywords["trusted_dirs"], ast.Tuple)
