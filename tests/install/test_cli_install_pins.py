"""Pins of `yakiire install` found open by the verifier of unit U5a (fix round 1).

Each test fails against one named mutant of `cli_install.py` or `cli_report.py`:

* the `--agent` and `--scope` pass-through of a skill and of a plugin REF (dropping `--agent`, or
  forcing the user scope, plans and applies MORE than the one item asked for);
* the text of the warnings of a plan and of a report (dry run and apply), in text and in JSON;
* `-q`, and the results shown before the error of a later REF;
* the clock unit of the sync policy (the injected clock is in milliseconds) and the record of the
  configured marketplace;
* the sync policy after an apply with a failed op (PROPOSAL, see `cli_install`).

Every CliRunner call runs in a plain terminal (`cli_env`, through `run_install`).
"""

import json
from dataclasses import replace
from typing import Any, Final

import pytest

from tests.install.support import cli_world as cw
from tests.install.support import fixtures
from tests.install.support import flow_world as flow
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_install_rig import deps_for, failing_adapters, live, run_install
from tests.install.support.env import TempWorld
from tests.install.support.items_rig import new_chain
from yakiire.core.clock import format_utc_seconds
from yakiire.install import auto_sync, cli_report, exitmap
from yakiire.install.apply_report import ApplyReport
from yakiire.install.cli_deps import ConfigBundle, InstallCliDeps
from yakiire.install.layer_schema import LayerDoc
from yakiire.install.layers import EffectiveConfig, MarketplaceRef
from yakiire.install.plan_model import InstallPlan, PlanWarning
from yakiire.install.state_file import StateFiles, SyncStatusInput, sync_status_document

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN: Final = "data-analyst"
BASE: Final = (f"plugin:{PLUGIN}", "--agent", "codex")
SECONDS_PER_MINUTE: Final = 60
FRESH_AGE_SECONDS: Final = 1
MARKETPLACE: Final = "main"
WARNING: Final = PlanWarning(
    code="W_IGNORED_FIELD", agent="codex", item="analyze", subject="allowed-tools"
)


def configured() -> EffectiveConfig:
    """The base config with a NAMED marketplace (the default config names none)."""
    return replace(pr.build_config(), marketplace=MarketplaceRef(name=MARKETPLACE))


def synced(chain: flow.Chain, spawn: cw.RecordingSpawn, **extra: Any) -> InstallCliDeps:
    """Dependencies with a company sync opt-in and a state folder inside the temp world."""
    docs = (
        LayerDoc(
            kind="company",
            ref="company-layer",
            sync={"auto_update": True},
            marketplace={"name": MARKETPLACE},
        ),
    )
    roots = replace(chain.apply_world.roots, state_home=chain.apply_world.world.root / "yakiire")
    return deps_for(
        chain,
        spawn=spawn,
        roots_for=lambda home, cwd: roots,
        config_for=lambda _roots, environ: ConfigBundle(docs, configured(), chain.load),
        **extra,
    )


def write_sync_status(chain: flow.Chain, age_seconds: int) -> None:
    """The record of the configured marketplace, `age_seconds` old at the injected clock."""
    cfg = configured()
    stamp = format_utc_seconds(cw.FIXED_NOW_MS - age_seconds * auto_sync.MS_PER_SECOND)
    record = SyncStatusInput(MARKETPLACE, stamp, "ok", "abc123", cfg.sync.interval_minutes)
    state = StateFiles(chain.apply_world.world.root / "yakiire").state_dir
    state.mkdir(parents=True, exist_ok=True)
    document = json.dumps(sync_status_document([record]))
    (state / auto_sync.SYNC_STATUS_NAME).write_text(document, encoding="utf-8")


@pytest.mark.parametrize("ref", [f"plugin:{PLUGIN}", "skill:pr-review"])
def test_agent_narrows_a_request_to_that_agent_when_two_are_detected(
    world: TempWorld, write_audit: WriteAudit, ref: str
) -> None:
    chain = new_chain(world, write_audit, "codex", "opencode")
    narrowed = run_install(deps_for(chain), ref, "--agent", "codex")
    assert narrowed.exit_code == 0, narrowed.output
    assert {row.agent for row in live(chain)} == {"codex"}
    everyone = run_install(deps_for(chain), ref)
    assert everyone.exit_code == 0, everyone.output
    assert {row.agent for row in live(chain)} == {"codex", "opencode"}


def test_a_skill_request_keeps_the_project_scope(world: TempWorld, write_audit: WriteAudit) -> None:
    chain = new_chain(world, write_audit, "codex")
    argv = ("skill:pr-review", "--agent", "codex", "--scope", "project", "--dry-run", "--json")
    result = run_install(deps_for(chain), *argv)
    assert result.exit_code == 0, result.output
    items = json.loads(result.stdout)["items"]
    assert items
    assert {item["scope"] for item in items} == {"project"}
    assert live(chain) == []


def test_the_warnings_of_a_plan_are_shown_in_text_and_json(
    world: TempWorld, write_audit: WriteAudit, capsys: pytest.CaptureFixture[str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    roots = chain.apply_world.roots
    plan = InstallPlan((), (WARNING,))
    cli_report.print_plan(plan, roots, as_json=False)
    assert "W_IGNORED_FIELD" in capsys.readouterr().out
    cli_report.print_plan(plan, roots, as_json=True)
    document = json.loads(capsys.readouterr().out)
    assert [warning["code"] for warning in document["warnings"]] == ["W_IGNORED_FIELD"]


def test_the_warnings_of_a_report_are_shown_in_text_and_json(
    capsys: pytest.CaptureFixture[str],
) -> None:
    report = ApplyReport((), (WARNING,))
    assert cli_report.print_report(report, as_json=False) == 0
    assert "W_IGNORED_FIELD" in capsys.readouterr().out
    assert cli_report.print_report(report, as_json=True) == 0
    document = json.loads(capsys.readouterr().out)
    assert [warning["code"] for warning in document["warnings"]] == ["W_IGNORED_FIELD"]


def test_several_plans_and_reports_keep_every_warning_in_order() -> None:
    other = replace(WARNING, agent="opencode")
    plans = [InstallPlan((), (WARNING,)), InstallPlan((), (other,))]
    reports = [ApplyReport((), (WARNING,)), ApplyReport((), (other,))]
    assert cli_report.merge_plans(plans).warnings == (WARNING, other)
    assert cli_report.merge_reports(reports).warnings == (WARNING, other)


def test_quiet_hides_the_lines_of_ops_that_went_well(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    deps = deps_for(chain)
    quiet = run_install(deps, *BASE, "-q")
    assert quiet.exit_code == 0, quiet.output
    assert "done:" not in quiet.stdout
    assert "applied" not in quiet.stdout
    assert {row.plugin for row in live(chain)} == {PLUGIN}
    plain = run_install(deps, *BASE)
    assert plain.exit_code == 0, plain.output
    assert "done:" in plain.stdout


def test_what_was_done_is_shown_before_the_error_of_a_later_reference(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    result = run_install(
        deps_for(chain), f"plugin:{PLUGIN}", "skill:no-such-skill", "--agent", "codex"
    )
    assert result.exit_code == exitmap.exit_status("E_UNKNOWN_SKILL") == 2
    assert "done:" in result.stdout
    assert result.stderr.startswith("error: E_UNKNOWN_SKILL")
    assert {row.plugin for row in live(chain)} == {PLUGIN}


@pytest.mark.parametrize(("record", "starts"), [("fresh", 0), ("stale", 1)])
def test_the_sync_waits_for_the_record_of_the_configured_marketplace(
    world: TempWorld, write_audit: WriteAudit, record: str, starts: int
) -> None:
    chain = new_chain(world, write_audit, "codex")
    spawn = cw.RecordingSpawn()
    interval = configured().sync.interval_minutes
    stale_age = (interval + 1) * SECONDS_PER_MINUTE
    write_sync_status(chain, FRESH_AGE_SECONDS if record == "fresh" else stale_age)
    result = run_install(synced(chain, spawn), *BASE)
    assert result.exit_code == 0, result.output
    assert len(spawn.requests) == starts


def test_the_sync_policy_still_runs_after_an_apply_with_a_failed_op(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex", "opencode")
    spawn = cw.RecordingSpawn()
    failing = failing_adapters(chain, "opencode", "E_AGENT_CMD_FAILED")
    deps = synced(chain, spawn, adapters_for=failing)
    result = run_install(deps, f"plugin:{PLUGIN}", "--agent", "codex", "--agent", "opencode")
    assert result.exit_code == exitmap.EXIT_PARTIAL, result.output
    assert [request.argv for request in spawn.requests] == [auto_sync.sync_argv()]
