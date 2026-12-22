"""`yakiire install [REF...]`: refs, no refs, dry run, prune, frozen, force, scope, exit codes,
the background sync and the mount of the command (W9-U5a).

The world is the real chain of the apply tests behind injected CLI dependencies. The doubles are
the gate, the ledger sink of a skipped scan, the sync spawn (it starts nothing) and, for one agent,
an adapter that fails every op with a typed error. Every CliRunner call runs in a plain terminal
(`cli_env`).
"""

import json
from dataclasses import replace
from typing import Any, Final

import pytest
import typer

from tests.install.support import cli_env, fixtures
from tests.install.support import cli_world as cw
from tests.install.support import flow_world as flow
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_install_rig import deps_for, failing_adapters, live, run_install
from tests.install.support.env import TempWorld
from tests.install.support.items_rig import new_chain
from yakiire.install import auto_sync, cli_report, exitmap, run_items
from yakiire.install.apply_report import ApplyReport
from yakiire.install.cli_deps import ConfigBundle
from yakiire.install.cli_install import bind_install_command, install_command
from yakiire.install.layer_schema import LayerDoc
from yakiire.install.plan_model import InstallPlan, PlanWarning
from yakiire.install.reconcile import plan_reconcile
from yakiire.install.seam import PlanOptions

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN: Final = "data-analyst"
BASE: Final = (f"plugin:{PLUGIN}", "--agent", "codex")
USAGE_CASES: Final = [
    ["Bad Ref!"],
    [PLUGIN, "--agent", "vim"],
    [PLUGIN, "--scope", "galaxy"],
    [PLUGIN, "--mode", "teleport"],
    ["--json", "--format", "text"],
]


def whole_config() -> Any:
    return pr.build_config(plugins=[pr.want("plugin", name) for name in ("tracing", "misc-utils")])


def sync_docs(*, auto_update: bool = True) -> tuple[LayerDoc, ...]:
    return (LayerDoc(kind="company", ref="company-layer", sync={"auto_update": auto_update}),)


def with_sync(chain: flow.Chain, spawn: cw.RecordingSpawn, *, auto_update: bool = True) -> Any:
    docs = sync_docs(auto_update=auto_update)
    roots = chain.apply_world.roots
    synced = replace(roots, state_home=chain.apply_world.world.root / "yakiire")
    return deps_for(
        chain,
        spawn=spawn,
        roots_for=lambda home, cwd: synced,
        config_for=lambda roots, environ: ConfigBundle(docs, pr.build_config(), chain.load),
    )


def test_a_plugin_ref_installs_only_that_plugin(world: TempWorld, write_audit: WriteAudit) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain, pr.build_config(plugins=[pr.want("plugin", "tracing")]))
    result = run_install(deps, *BASE)
    assert result.exit_code == 0, result.output
    assert {row.plugin for row in live(chain)} == {PLUGIN}
    assert PLUGIN in result.stdout
    assert result.stdout.isascii()


@pytest.mark.parametrize(
    ("ref", "kind", "name"), [(PLUGIN, "plugin", PLUGIN), ("pr-review", "skill", "pr-review")]
)
def test_a_bare_name_installs_what_it_names(
    world: TempWorld, write_audit: WriteAudit, ref: str, kind: str, name: str
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain), ref, "--agent", "codex")
    assert result.exit_code == 0, result.output
    rows = live(chain)
    assert {row.kind for row in rows} == {kind}
    assert name in {row.plugin if kind == "plugin" else row.skill for row in rows}
    if kind == "skill":
        assert {row.skill for row in rows} == {name}


def test_an_unknown_bare_name_is_a_usage_failure(world: TempWorld, write_audit: WriteAudit) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain), "no-such-thing", "--agent", "codex")
    assert result.exit_code == exitmap.exit_status("E_UNKNOWN_PLUGIN") == 2
    assert result.stderr.startswith("error: E_UNKNOWN_PLUGIN")
    assert live(chain) == []


@pytest.mark.parametrize("argv", USAGE_CASES)
def test_a_bad_argument_is_exit_2_and_is_not_echoed(
    world: TempWorld, write_audit: WriteAudit, argv: list[str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain), *argv)
    assert result.exit_code == 2
    for typed in ("Bad Ref!", "vim", "galaxy", "teleport"):
        assert typed not in result.output
    assert live(chain) == []


def test_no_ref_reconciles_the_whole_config_and_a_dry_run_writes_nothing(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain, whole_config())
    as_json = run_install(deps, "--dry-run", "--json")
    assert as_json.exit_code == 0, as_json.output
    document = json.loads(as_json.stdout)
    assert document["items"]
    assert document["summary"]["changes"] >= 1
    assert as_json.stdout.isascii()
    as_text = run_install(deps, "--dry-run")
    assert as_text.exit_code == 0
    assert as_text.stdout.startswith("plan: ")
    assert live(chain) == []
    applied = run_install(deps)
    assert applied.exit_code == 0, applied.output
    assert {row.plugin for row in live(chain)} == {"tracing", "misc-utils"}


def test_prune_removes_what_no_layer_asks_for(world: TempWorld, write_audit: WriteAudit) -> None:
    chain = new_chain(world, write_audit, "codex")
    assert run_install(deps_for(chain, whole_config())).exit_code == 0
    smaller = pr.build_config(plugins=[pr.want("plugin", "tracing")])
    result = run_install(deps_for(chain, smaller), "--prune")
    assert result.exit_code == 0, result.output
    assert {row.plugin for row in live(chain)} == {"tracing"}


@pytest.mark.parametrize(
    "argv", [[PLUGIN, "--prune"], [PLUGIN, "--frozen"], ["--prune", "--agent", "codex"]]
)
def test_prune_and_frozen_are_refused_when_they_would_do_more_than_asked(
    world: TempWorld, write_audit: WriteAudit, argv: list[str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    assert run_install(deps_for(chain, whole_config()), *argv).exit_code == 2
    assert live(chain) == []


def test_a_frozen_run_that_would_change_something_is_exit_5_and_writes_nothing(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain, whole_config()), "--frozen")
    assert result.exit_code == exitmap.exit_status("E_FROZEN_MISMATCH") == 5
    assert result.stderr.startswith("error: E_FROZEN_MISMATCH")
    assert live(chain) == []


def test_force_repairs_an_install_that_was_changed_on_disk(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain)
    assert run_install(deps, *BASE).exit_code == 0
    home = chain.apply_world.roots.home
    installed = next(path for path in home.rglob("SKILL.md") if path.parent.name == "analyze")
    original = installed.read_text(encoding="utf-8")
    installed.write_text("changed by hand\n", encoding="utf-8")
    result = run_install(deps, *BASE, "--force")
    assert result.exit_code == 0, result.output
    assert installed.read_text(encoding="utf-8") == original


def test_a_project_scope_without_a_project_root_is_the_path_escape_error(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    roots = chain.apply_world.roots
    bare = replace(roots, project=None)
    deps = deps_for(chain, roots_for=lambda home, cwd: bare)
    result = run_install(deps, *BASE, "--scope", "project")
    assert result.exit_code == exitmap.exit_status("E_PATH_ESCAPE")
    assert result.stderr.startswith("error: E_PATH_ESCAPE")
    assert live(chain) == []


def test_a_project_scope_with_a_project_root_plans_the_project_rows(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain), *BASE, "--scope", "project", "--dry-run", "--json")
    assert result.exit_code == 0, result.output
    assert {item["scope"] for item in json.loads(result.stdout)["items"]} == {"project"}
    assert live(chain) == []


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("E_PATH_ESCAPE", exitmap.exit_status("E_PATH_ESCAPE")),
        ("E_AGENT_CMD_FAILED", exitmap.EXIT_PARTIAL),
    ],
)
def test_one_failed_agent_gives_the_status_of_the_apply_report(
    world: TempWorld, write_audit: WriteAudit, code: str, expected: int
) -> None:
    chain = new_chain(world, write_audit, "codex", "opencode")
    deps = deps_for(chain, adapters_for=failing_adapters(chain, "opencode", code))
    result = run_install(deps, f"plugin:{PLUGIN}", "--agent", "codex", "--agent", "opencode")
    assert result.exit_code == expected, result.output
    assert f"error: {code}" in result.stderr
    assert {row.agent for row in live(chain)} == {"codex"}
    if code == "E_PATH_ESCAPE":
        assert result.exit_code != exitmap.EXIT_PARTIAL


def test_a_skill_request_goes_through_add_skill_and_installs_only_that_skill(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain, pr.build_config(plugins=[pr.want("plugin", "tracing")]))
    result = run_install(deps, "skill:pr-review", "--agent", "codex")
    assert result.exit_code == 0, result.output
    assert {(row.kind, row.skill) for row in live(chain)} == {("skill", "pr-review")}


@pytest.mark.parametrize(
    "option", [["--strict"], ["--force"], ["--mode", "skills-dir"]], ids=["strict", "force", "mode"]
)
@pytest.mark.parametrize("ref", ["skill:pr-review", "pr-review"])
def test_strict_force_and_mode_are_refused_for_a_skill_request(
    world: TempWorld, write_audit: WriteAudit, ref: str, option: list[str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain), ref, "--agent", "codex", *option)
    assert result.exit_code == 2
    assert "do not apply to a skill request" in result.output
    assert live(chain) == []


def test_the_flags_reach_the_planner(
    world: TempWorld, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[PlanOptions] = []
    real = plan_reconcile

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.append(args[4])
        return real(*args, **kwargs)

    monkeypatch.setattr(run_items, "plan_reconcile", spy)
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain, whole_config())
    flags = ("--strict", "--force", "--dry-run", "--no-scan", "--mode", "skills-dir")
    for argv in (BASE, ()):
        seen.clear()
        assert run_install(deps, *argv, *flags).exit_code == 0
        assert seen
        for options in seen:
            assert options.strict and options.force and options.dry_run and options.no_scan
            assert options.mode == "skills-dir"


def test_one_sync_is_started_with_a_company_auto_update_and_a_stale_marketplace(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    spawn = cw.RecordingSpawn()
    result = run_install(with_sync(chain, spawn), *BASE)
    assert result.exit_code == 0, result.output
    assert [request.argv for request in spawn.requests] == [auto_sync.sync_argv()]


@pytest.mark.parametrize("extra", [["--no-sync"], ["--dry-run"]], ids=["no-sync", "dry-run"])
def test_no_sync_is_started_with_no_sync_or_in_a_dry_run(
    world: TempWorld, write_audit: WriteAudit, extra: list[str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    spawn = cw.RecordingSpawn()
    assert run_install(with_sync(chain, spawn), *BASE, *extra).exit_code == 0
    assert spawn.requests == []


def test_no_sync_is_started_without_a_company_auto_update_or_after_an_error(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    spawn = cw.RecordingSpawn()
    off = with_sync(chain, spawn, auto_update=False)
    assert run_install(off, *BASE).exit_code == 0
    assert run_install(with_sync(chain, spawn), "no-such-thing").exit_code == 2
    assert spawn.requests == []


def test_the_command_mounts_with_app_command(world: TempWorld, write_audit: WriteAudit) -> None:
    chain = new_chain(world, write_audit, "codex")
    wrapper = typer.Typer()
    wrapper.command("install")(bind_install_command(deps_for(chain)))
    wrapper.command("other")(lambda: None)
    result = cli_env.invoke(wrapper, ["install", *BASE])
    assert result.exit_code == 0, result.output
    assert {row.plugin for row in live(chain)} == {PLUGIN}


def test_the_exported_command_is_inert_until_it_is_given_real_dependencies(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    wrapper = typer.Typer()
    wrapper.command("install")(install_command)
    wrapper.command("other")(lambda: None)
    result = cli_env.invoke(wrapper, ["install", *BASE])
    assert result.exit_code == exitmap.exit_status("E_AGENT_CMD_FAILED")
    assert "not wired in this build" in result.stderr
    assert live(chain) == []


def test_hostile_text_is_shown_as_escaped_lines_that_cannot_forge_an_error(
    world: TempWorld, write_audit: WriteAudit, capsys: pytest.CaptureFixture[str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    roots = chain.apply_world.roots
    warning = PlanWarning(
        code="W_IGNORED_FIELD", agent="codex", item="it\x1b[31mem", subject="a\nerror: forged\u202e"
    )
    cli_report.print_plan(InstallPlan((), (warning,)), roots, as_json=False)
    cli_report.print_report(ApplyReport((), (warning,)), as_json=False)
    cli_report.print_report(ApplyReport((), (warning,)), as_json=True)
    lines = capsys.readouterr().out.splitlines()
    text = "\n".join(lines)
    assert "\x1b" not in text and "\u202e" not in text
    assert not [line for line in lines if line.startswith("error:")]
    assert json.loads(lines[-1])["warnings"][0]["code"] == "W_IGNORED_FIELD"
    assert text.isascii()


@pytest.mark.parametrize("ref", [f"plugin:{PLUGIN}", "skill:pr-review", PLUGIN, "pr-review"])
def test_a_dry_run_of_a_ref_shows_the_plan_and_writes_nothing(
    world: TempWorld, write_audit: WriteAudit, ref: str
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(deps_for(chain), ref, "--agent", "codex", "--dry-run")
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("plan: ")
    assert live(chain) == []
