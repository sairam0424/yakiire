"""Detection: `<bin> --version` through the runner, the version regex of each agent, the killed
binary (exit 137 or SIGKILL) and the programs that hang or flood. The AT-S03-22 id is claimed in
step 12, where the opencode adapter exists; this file tests the shared code."""

import pytest

from tests.install.skillstore.agent_helpers import (
    BIG_BODY,
    NEVER_BODY,
    read_calls,
    recording_stub,
    write_stub,
)
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.stubs import Behaviour, StubSpec, install_stubs
from yakiire.install.detect import NOT_FOUND, detect_agent, parse_version
from yakiire.install.runner import VERSION_TIMEOUT_S, Runner
from yakiire.install.seam import AGENT_IDS, AgentDetection, AgentId

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


def runner_for(world: TempWorld, *, version_timeout_s: float = VERSION_TIMEOUT_S) -> Runner:
    return Runner(env=world.env, cwd=world.home, version_timeout_s=version_timeout_s)


def detect(
    world: TempWorld, agent: AgentId, *, version_timeout_s: float = VERSION_TIMEOUT_S
) -> AgentDetection:
    return detect_agent(agent, world.env, runner_for(world, version_timeout_s=version_timeout_s))


def test_an_empty_path_finds_no_agent_at_all(world: TempWorld) -> None:
    install_stubs(world)
    env = {**world.env, "PATH": ""}
    for agent in AGENT_IDS:
        assert detect_agent(agent, env, runner_for(world)) == NOT_FOUND
    assert AgentDetection(False, None, None, False) == NOT_FOUND


def test_a_missing_path_key_is_not_the_ambient_path(world: TempWorld) -> None:
    install_stubs(world)
    env = {name: value for name, value in world.env.items() if name != "PATH"}
    assert detect_agent("claude-code", env, runner_for(world)) == NOT_FOUND


def link_agent_to_cursor_agent(world: TempWorld) -> None:
    """Move the `agent` stub to a `cursor-agent` in another folder and link `agent` to it."""
    folder = world.root / "cursor-install"
    folder.mkdir()
    alias = world.bin_dir / "agent"
    alias.symlink_to(alias.rename(folder / "cursor-agent"))


CASES = [
    ("claude-code", "claude", "2.1.332 (Claude Code)", "2.1.332"),
    ("codex", "codex", "codex-cli 0.167.1", "0.167.1"),
    ("cursor", "cursor-agent", "2026.04.17-787b533", "2026.04.17-787b533"),
    ("cursor", "agent", "2026.04.17-787b533", "2026.04.17-787b533"),
    ("opencode", "opencode", "1.14.33", "1.14.33"),
    ("opencode", "opencode", "2.0.1", "2.0.1"),
    ("gemini", "gemini", "0.30.0", "0.30.0"),
]


@pytest.mark.parametrize(("agent", "binary", "line", "version"), CASES)
def test_each_agent_version_line_is_read_by_its_own_regex(
    world: TempWorld, agent: AgentId, binary: str, line: str, version: str
) -> None:
    install_stubs(world, [StubSpec(binary, line)])
    if binary == "agent":
        link_agent_to_cursor_agent(world)
    found = detect(world, agent)
    assert found == AgentDetection(True, world.bin_dir / binary, version, True, None)


@pytest.mark.parametrize(
    ("agent", "line"),
    [
        ("claude-code", "v2.1.332"),
        ("claude-code", "version 2.1.332"),
        ("codex", "0.167.1"),
        ("codex", "codex 0.167.1"),
        ("codex", "x codex-cli 1.2.3"),
        ("codex", " v codex-cli 1.2.3"),
        ("cursor", "2026.04.17"),
        ("cursor", "2026.04.17-ZZZ"),
        ("opencode", "1.14.33 (build)"),
        ("opencode", "1.14"),
        ("gemini", "no digits"),
    ],
)
def test_a_line_the_regex_does_not_match_is_found_and_runnable_without_a_version(
    agent: AgentId, line: str
) -> None:
    assert parse_version(agent, line) is None


@pytest.mark.parametrize(
    ("agent", "output", "version"),
    [
        ("claude-code", "banner line\n2.1.332 (Claude Code)\n", None),
        ("claude-code", "\n  \n2.1.332 (Claude Code)\nsecond line\n9.9.9\n", "2.1.332"),
        ("claude-code", "2.1.332 (Claude Code)\n9.9.9\n", "2.1.332"),
        ("codex", "codex-cli 0.167.1\ncodex-cli 9.9.9", "0.167.1"),
        ("codex", "WARNING: stale config\ncodex-cli 0.167.1", None),
        ("gemini", "0.30.0\n0.99.0\n", "0.30.0"),
        ("claude-code", "", None),
        ("claude-code", " \n\t\n", None),
    ],
)
def test_only_the_first_non_blank_line_of_the_output_is_read(
    agent: AgentId, output: str, version: str | None
) -> None:
    assert parse_version(agent, output) == version


def test_the_detection_environment_reaches_the_command_the_runner_starts(
    world: TempWorld,
) -> None:
    log = world.root / "calls.jsonl"
    recording_stub(world, "claude", log)
    runner = Runner(env={**world.env, "YK_RUNNER_ONLY": "1"}, cwd=world.home)
    env = {**world.env, "YK_DETECTION_ONLY": "1"}
    found = detect_agent("claude-code", env, runner)
    assert found.found
    (call,) = read_calls(log)
    names = call["env"]
    assert isinstance(names, list)
    assert "YK_DETECTION_ONLY" in names
    assert "YK_RUNNER_ONLY" not in names
    assert call["argv"] == ["--version"]


def test_a_version_the_regex_cannot_read_is_reported_as_unparsed(world: TempWorld) -> None:
    install_stubs(world, [StubSpec("codex", "something else")])
    found = detect(world, "codex")
    assert (found.found, found.runnable, found.version) == (True, True, None)
    assert found.reason == "version-unparsed"


@pytest.mark.parametrize("behaviour", ["exit137", "selfkill"])
def test_a_killed_binary_is_found_but_not_runnable(world: TempWorld, behaviour: Behaviour) -> None:
    install_stubs(world, [StubSpec("opencode", "1.14.33", behaviour)])
    found = detect(world, "opencode")
    assert found == AgentDetection(True, world.bin_dir / "opencode", None, False, "killed")


def test_any_other_nonzero_exit_names_the_status(world: TempWorld) -> None:
    write_stub(world, "gemini", "import sys\nsys.exit(3)\n")
    found = detect(world, "gemini")
    assert (found.found, found.runnable, found.reason) == (True, False, "exit-3")


def test_cursor_tries_cursor_agent_first_then_agent(world: TempWorld) -> None:
    install_stubs(
        world,
        [StubSpec("cursor-agent", "2026.04.17-787b533"), StubSpec("agent", "2026.05.01-abcdef0")],
    )
    assert detect(world, "cursor").version == "2026.04.17-787b533"


def test_cursor_falls_through_to_agent_when_cursor_agent_gives_no_version(
    world: TempWorld,
) -> None:
    install_stubs(
        world,
        [
            StubSpec("cursor-agent", "2026.04.17-787b533", "exit137"),
            StubSpec("agent", "2026.05.01-abcdef0"),
        ],
    )
    link_agent_to_cursor_agent(world)
    found = detect(world, "cursor")
    assert found == AgentDetection(True, world.bin_dir / "agent", "2026.05.01-abcdef0", True, None)


@pytest.mark.slow
def test_a_binary_that_never_exits_is_found_but_not_runnable(world: TempWorld) -> None:
    write_stub(world, "opencode", NEVER_BODY)
    found = detect(world, "opencode", version_timeout_s=0.4)
    assert (found.found, found.runnable, found.reason) == (True, False, "timeout")


@pytest.mark.slow
def test_a_binary_that_prints_a_megabyte_is_found_but_not_runnable(world: TempWorld) -> None:
    write_stub(world, "opencode", BIG_BODY)
    found = detect(world, "opencode")
    assert (found.found, found.runnable, found.reason) == (True, False, "output-too-large")


def test_the_found_path_is_the_one_on_the_given_path(world: TempWorld) -> None:
    other = world.root / "other-bin"
    other.mkdir()
    install_stubs(world, [StubSpec("codex", "codex-cli 0.1.0")])
    env = {**world.env, "PATH": str(other)}
    assert detect_agent("codex", env, runner_for(world)) == NOT_FOUND
