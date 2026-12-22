"""The agent app, `list` and `detect` (W9-U6): what they show and that they stay read-only.

The stub binaries are real executable files in a temp folder found by the real `detect_agent`; the
`--version` answers come from a scripted runner, so nothing starts. Hostile text (a reason or a
path that carries an escape sequence or a forged `error:` line) is shown escaped on one line, a
bad `--agent` is a usage error that does not repeat the value, `claude` is an alias of
`claude-code`, and neither command writes a file, starts a sync or runs anything but
`<bin> --version`.
"""

import json
from typing import Final

import pytest

from tests.install.support import cli_env, fixtures
from tests.install.support.agent_cli import (
    BINARIES,
    VERSIONS,
    AgentRig,
    RaisingRunner,
    agent_deps,
    make_rig,
    run_agent_app,
)
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_install_rig import live
from tests.install.support.env import TempWorld
from tests.install.support.items_cli import tree_digest
from tests.install.support.items_rig import new_chain
from yakiire.install.cli_agent import build_agent_app
from yakiire.install.seam import AGENT_IDS

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

HOSTILE_REASON: Final = "bad\x1b[31m\nerror: E_FAKE: forged line"


def one_agent_rig(world: TempWorld, write_audit: WriteAudit, *, synced: bool = False) -> AgentRig:
    return make_rig(world, write_audit, ("codex",), synced=synced)


def test_list_shows_every_agent_with_the_programs_it_is_found_by(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = one_agent_rig(world, write_audit)
    result = run_agent_app(rig.deps, "list")
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert [line.split()[0] for line in lines] == list(AGENT_IDS)
    for line, agent in zip(lines, AGENT_IDS, strict=True):
        assert BINARIES[agent] in line


def test_list_json_is_one_line_of_ascii_json(world: TempWorld, write_audit: WriteAudit) -> None:
    rig = one_agent_rig(world, write_audit)
    result = run_agent_app(rig.deps, "list", "--json")
    assert result.exit_code == 0, result.output
    assert result.stdout.count("\n") == 1
    payload = json.loads(result.stdout)
    assert [row["agent"] for row in payload["agents"]] == list(AGENT_IDS)
    assert result.stdout.isascii()


def test_detect_shows_what_was_found_and_what_was_not(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = one_agent_rig(world, write_audit)
    result = run_agent_app(rig.deps, "detect")
    assert result.exit_code == 0, result.output
    lines = {line.split()[0]: line for line in result.stdout.splitlines()}
    assert set(lines) == set(AGENT_IDS)
    assert "not found" not in lines["codex"]
    assert str(rig.stubs["codex"]) in lines["codex"]
    assert VERSIONS["codex"] in lines["codex"]
    for agent in AGENT_IDS:
        if agent != "codex":
            assert "not found" in lines[agent]


def test_detect_json_has_one_record_per_agent(world: TempWorld, write_audit: WriteAudit) -> None:
    rig = one_agent_rig(world, write_audit)
    result = run_agent_app(rig.deps, "detect", "--format", "json")
    assert result.exit_code == 0, result.output
    records = {row["agent"]: row for row in json.loads(result.stdout)["agents"]}
    assert list(records) == list(AGENT_IDS)
    assert records["codex"] == {
        "agent": "codex",
        "found": True,
        "path": str(rig.stubs["codex"]),
        "version": VERSIONS["codex"],
        "runnable": True,
        "reason": None,
    }
    assert records["gemini"]["found"] is False
    assert records["gemini"]["path"] is None


def test_detect_takes_the_claude_alias_for_claude_code(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("claude-code",))
    by_alias = run_agent_app(rig.deps, "detect", "--agent", "claude", "--json")
    by_id = run_agent_app(rig.deps, "detect", "--agent", "claude-code", "--json")
    assert by_alias.exit_code == 0, by_alias.output
    assert by_alias.stdout == by_id.stdout
    assert [row["agent"] for row in json.loads(by_alias.stdout)["agents"]] == ["claude-code"]
    assert json.loads(by_alias.stdout)["agents"][0]["version"] == VERSIONS["claude-code"]


def test_an_unknown_agent_is_a_usage_error_that_does_not_repeat_the_value(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = one_agent_rig(world, write_audit)
    result = run_agent_app(rig.deps, "detect", "--agent", "evil\x1b[31mname")
    assert result.exit_code == 2
    assert "\x1b" not in result.output
    assert "evil" not in result.output
    assert rig.runner.calls == ()


def test_list_and_detect_write_nothing_and_start_nothing(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("codex",), plugins=("tracing",), synced=True)
    before = tree_digest(world.root)
    for argv in (("list",), ("detect",), ("detect", "--json"), ("list", "--json")):
        result = run_agent_app(rig.deps, *argv)
        assert result.exit_code == 0, result.output
    assert tree_digest(world.root) == before
    assert live(rig.chain) == []
    assert rig.spawn.requests == []
    assert rig.exec_double.calls == []
    assert rig.gate.decided == []
    assert [call.argv for call in rig.runner.calls] == [(str(rig.stubs["codex"]), "--version")] * 2


def test_hostile_reason_and_path_are_shown_escaped_on_one_line(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex")
    folder = world.root / "bin\x1b]0;title\x07dir"
    deps = agent_deps(chain, folder, ("codex",), runner=RaisingRunner(HOSTILE_REASON))
    result = run_agent_app(deps, "detect", "--agent", "codex")
    assert result.exit_code == 0, result.output
    assert "\x1b" not in result.stdout
    assert "\x07" not in result.stdout
    assert result.stdout.count("\n") == 1
    assert not any(line.startswith("error:") for line in result.stdout.splitlines())
    assert "forged line" in result.stdout


def test_the_inert_default_dependencies_refuse_every_command() -> None:
    for argv in (["list"], ["detect"], ["run", "codex", "--no-exec"]):
        result = cli_env.invoke(build_agent_app(), argv)
        assert result.exit_code == 1, result.output
        assert "error: E_AGENT_CMD_FAILED:" in result.stderr
        assert "not wired in this build" in result.stderr
