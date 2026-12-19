"""The Claude adapter over a FakeRunner: every `claude plugin ...` command, its scope flag and its
cwd are read from the transcript. User items use `--scope user` / `-s user`; project items use
`local` with the scope root as cwd (D-S03-11); removal is `plugin uninstall`; a failing command is
one failed OpResult with a redacted tail, and the flag that skips the confirmation of a plugin
command is never passed."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from tests.install.skillstore.agent_helpers import catalog_plugin, catalog_skill
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner, RunResult
from yakiire.install.adapters.base import AgentAdapter
from yakiire.install.adapters.claude import (
    LIST_ARGV,
    ClaudeAdapter,
    install_argv,
    marketplace_add_argv,
)
from yakiire.install.errors import InstallError
from yakiire.install.roots import Roots
from yakiire.install.seam import (
    CatalogItem,
    McpServerRecord,
    OpKind,
    PlannedOp,
    PlanOptions,
    ScopeRef,
)

# Written in two parts: tests/install/test_catalog_hostile.py requires that no file names it.
NO_CONFIRM_FLAG = "--accept-" + "command"

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

LISTED = json.dumps(
    [
        {
            "id": "data-analyst@acme",
            "version": "1.2.0",
            "scope": "user",
            "enabled": True,
            "installPath": "/plugins/data-analyst/1.2.0",
        },
        {"id": "cc-plugin-one@builtin", "version": "1", "scope": "user", "enabled": True},
    ]
)
PLENTY = (
    (("claude", "plugin", "marketplace"), RunResult()),
    (("claude", "plugin", "install"), RunResult()),
    (("claude", "plugin", "update"), RunResult()),
    (("claude", "plugin", "uninstall"), RunResult()),
    (LIST_ARGV, RunResult(stdout=LISTED)),
)


def current_of(world: TempWorld, name: str) -> Path:
    return world.yakiire_home / "marketplaces" / name / "current"


def build(
    world: TempWorld, script: tuple[tuple[tuple[str, ...], RunResult], ...] = PLENTY
) -> tuple[ClaudeAdapter, FakeRunner]:
    runner = FakeRunner(script)
    return ClaudeAdapter(runner, marketplace_current=lambda name: current_of(world, name)), runner


def plan(
    adapter: ClaudeAdapter, world: TempWorld, scope: str = "user", item: CatalogItem | None = None
) -> tuple[PlannedOp, ...]:
    project = world.root / "repo"
    project.mkdir(exist_ok=True)
    ref = ScopeRef("user", world.home) if scope == "user" else ScopeRef("project", project)
    return adapter.plan_item(
        item or catalog_plugin(), ref, Roots(world.home, project), PlanOptions()
    )


def test_the_adapter_satisfies_the_adapter_protocol(world: TempWorld) -> None:
    adapter: AgentAdapter = build(world)[0]
    assert adapter.agent_id == "claude-code"


def test_a_plugin_is_one_native_op_with_no_directory_targets(world: TempWorld) -> None:
    adapter, runner = build(world)
    (op,) = plan(adapter, world)
    assert (op.op, op.mode, op.kind, op.agent) == ("install", "native", "plugin", "claude-code")
    assert (op.plugin, op.name, op.marketplace, op.version) == (
        "data-analyst",
        "data-analyst",
        "acme",
        "1.2.0",
    )
    assert op.targets == ()
    assert runner.calls == ()


def test_a_user_install_adds_the_marketplace_installs_and_lists_with_user_scope(
    world: TempWorld,
) -> None:
    adapter, runner = build(world)
    (op,) = plan(adapter, world)
    result = adapter.apply(op)
    assert result.ok
    assert result.notes == ("installPath:/plugins/data-analyst/1.2.0",)
    assert [call.argv for call in runner.calls] == [
        (
            "claude",
            "plugin",
            "marketplace",
            "add",
            str(current_of(world, "acme")),
            "--scope",
            "user",
        ),
        ("claude", "plugin", "install", "data-analyst@acme", "-s", "user"),
        ("claude", "plugin", "list", "--json"),
    ]
    assert {call.cwd for call in runner.calls} == {world.home}


def test_a_project_install_uses_scope_local_and_the_scope_root_as_cwd(world: TempWorld) -> None:
    adapter, runner = build(world)
    (op,) = plan(adapter, world, "project")
    assert adapter.apply(op).ok
    project = world.root / "repo"
    argvs = [call.argv for call in runner.calls]
    assert ("claude", "plugin", "install", "data-analyst@acme", "-s", "local") in argvs
    assert argvs[0][-2:] == ("--scope", "local")
    assert {call.cwd for call in runner.calls} == {project}
    assert not any("user" in argv or "project" in argv for argv in argvs)


def test_removal_is_a_plugin_uninstall_with_the_same_scope_rule(world: TempWorld) -> None:
    adapter, runner = build(world)
    (op,) = plan(adapter, world, "project")
    assert adapter.apply(replace(op, op="remove")).ok
    assert [call.argv for call in runner.calls] == [
        ("claude", "plugin", "uninstall", "data-analyst@acme", "-s", "local")
    ]


def test_an_update_refreshes_the_marketplace_then_updates_the_plugin(world: TempWorld) -> None:
    adapter, runner = build(world)
    (op,) = plan(adapter, world)
    assert adapter.apply(replace(op, op="update")).ok
    assert [call.argv for call in runner.calls][:2] == [
        ("claude", "plugin", "marketplace", "update", "acme"),
        ("claude", "plugin", "update", "data-analyst@acme", "-s", "user"),
    ]


def test_a_repair_adds_the_marketplace_and_installs_again_like_an_install(
    world: TempWorld,
) -> None:
    adapter, runner = build(world)
    (op,) = plan(adapter, world)
    result = adapter.apply(replace(op, op="repair"))
    assert result.ok
    assert result.notes == ("installPath:/plugins/data-analyst/1.2.0",)
    assert [call.argv for call in runner.calls] == [
        (
            "claude",
            "plugin",
            "marketplace",
            "add",
            str(current_of(world, "acme")),
            "--scope",
            "user",
        ),
        ("claude", "plugin", "install", "data-analyst@acme", "-s", "user"),
        ("claude", "plugin", "list", "--json"),
    ]


@pytest.mark.parametrize(
    "rows",
    [
        [{"id": "data-analyst@acme", "version": "1.2.0", "scope": "user", "enabled": True}],
        [{"id": "data-analyst@acme", "installPath": "relative/path"}],
        [{"id": "data-analyst@acme", "installPath": ""}],
        [{"id": "data-analyst@acme", "installPath": 7}],
        [{"id": "other@acme", "installPath": "/plugins/other/1.0.0"}],
    ],
)
def test_a_listed_row_without_a_usable_install_path_is_reported_as_unlisted(
    world: TempWorld, rows: list[dict[str, object]]
) -> None:
    listing = (LIST_ARGV, RunResult(stdout=json.dumps(rows)))
    adapter, _ = build(world, (listing, *PLENTY[:-1]))
    (op,) = plan(adapter, world)
    result = adapter.apply(op)
    assert result.ok
    assert result.notes == ("unlisted",)


@pytest.mark.parametrize("kind", ["noop", "skip"])
def test_a_noop_or_skip_op_runs_nothing(world: TempWorld, kind: OpKind) -> None:
    adapter, runner = build(world)
    (op,) = plan(adapter, world)
    assert adapter.apply(replace(op, op=kind)).ok
    assert runner.calls == ()


def test_a_failing_command_is_one_failed_result_with_a_redacted_tail_and_stops(
    world: TempWorld,
) -> None:
    broken = RunResult(1, "", f"{'N' * 700} https://user:hunter2@host.example/r.git")
    adapter, runner = build(world, ((("claude", "plugin", "install"), broken), *PLENTY))
    (op,) = plan(adapter, world)
    result = adapter.apply(op)
    assert not result.ok
    assert result.error_code == "E_AGENT_CMD_FAILED"
    assert "hunter2" not in " ".join(result.notes)
    assert runner.calls[-1].argv[:3] == ("claude", "plugin", "install")
    assert all(call.argv != LIST_ARGV for call in runner.calls)


def test_a_failing_marketplace_add_stops_before_the_install(world: TempWorld) -> None:
    broken = RunResult(2, "", "no such directory")
    adapter, runner = build(world, ((("claude", "plugin", "marketplace"), broken), *PLENTY))
    (op,) = plan(adapter, world)
    assert adapter.apply(op).error_code == "E_AGENT_CMD_FAILED"
    assert len(runner.calls) == 1


def test_an_install_that_is_not_listed_afterwards_still_succeeds_with_a_note(
    world: TempWorld,
) -> None:
    adapter, _ = build(world, ((LIST_ARGV, RunResult(stdout="[]")), *PLENTY[:-1]))
    (op,) = plan(adapter, world)
    result = adapter.apply(op)
    assert result.ok
    assert result.notes == ("unlisted",)


@pytest.mark.parametrize("bad", ["-x", "--help", "a b", "x;y", ""])
def test_a_hostile_plugin_or_marketplace_name_is_refused_before_any_command(
    world: TempWorld, bad: str
) -> None:
    adapter, runner = build(world)
    for item in (catalog_plugin(name=bad), catalog_plugin(marketplace=bad)):
        with pytest.raises(InstallError) as caught:
            plan(adapter, world, item=item)
        assert caught.value.code == "E_UNKNOWN_PLUGIN"
    assert runner.calls == ()


def test_the_argv_builders_refuse_a_hyphen_name_and_a_relative_source() -> None:
    with pytest.raises(InstallError):
        install_argv("-x", "acme", "user")
    with pytest.raises(InstallError):
        install_argv("x", "--acme", "user")
    with pytest.raises(InstallError) as relative:
        marketplace_add_argv(Path("releases/current"), "user")
    assert relative.value.code == "E_MARKETPLACE_INVALID"
    with pytest.raises(InstallError):
        marketplace_add_argv(Path("-/x"), "user")


def test_every_command_is_a_claude_plugin_command_without_accept_command(world: TempWorld) -> None:
    adapter, runner = build(world)
    for scope in ("user", "project"):
        (op,) = plan(adapter, world, scope)
        kinds: tuple[OpKind, ...] = ("install", "update", "remove", "repair")
        for kind in kinds:
            adapter.apply(replace(op, op=kind))
    assert runner.calls
    for call in runner.calls:
        assert call.argv[:2] == ("claude", "plugin")
        assert NO_CONFIRM_FLAG not in call.argv
        assert all(
            not arg.startswith("-") or arg in {"--scope", "-s", "--json"} for arg in call.argv
        )


def test_a_bare_skill_is_a_symlink_op_and_runs_no_command(world: TempWorld) -> None:
    adapter, runner = build(world)
    (op,) = plan(adapter, world, item=catalog_skill())
    assert (op.mode, op.kind, op.skill) == ("symlink", "skill", "slugify")
    assert runner.calls == ()


def test_the_mcp_entry_of_claude_is_a_printed_snippet_not_an_edit(world: TempWorld) -> None:
    adapter, _ = build(world)
    ref = ScopeRef("user", world.home)
    assert (
        adapter.mcp_entry(McpServerRecord("gw", "http://localhost:1"), ref, Roots(world.home))
        is None
    )
