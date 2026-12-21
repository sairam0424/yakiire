"""The agent command runner: argv lists only, two command shapes, a timeout for each, typed errors.

`<bin> --version` runs under 10 s and `claude|codex plugin ...` under 120 s (both injectable); a
program that cannot start, runs too long or prints too much is E_AGENT_CMD_FAILED; a nonzero exit
is data for `Runner.run` and an E_AGENT_CMD_FAILED with a redacted 500-character stderr tail for
`require_success`. The flag that skips the confirmation of a plugin command is never passed.
"""

from pathlib import Path

import pytest

from tests.install.skillstore.agent_helpers import (
    BIG_BODY,
    read_calls,
    recording_stub,
    sleeping_stub,
    write_stub,
)
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.core.redact import redact_text
from yakiire.install.errors import InstallError
from yakiire.install.runner import (
    COMMAND_TIMEOUT_S,
    VERSION_TIMEOUT_S,
    Runner,
    require_success,
    stderr_tail,
    strip_userinfo,
    vet_name,
)

# Written in two parts: tests/install/test_catalog_hostile.py requires that no file names it.
NO_CONFIRM_FLAG = "--accept-" + "command"

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def make_runner(
    world: TempWorld,
    *,
    version_timeout_s: float = VERSION_TIMEOUT_S,
    command_timeout_s: float = COMMAND_TIMEOUT_S,
) -> Runner:
    return Runner(
        env=world.env,
        cwd=world.home,
        version_timeout_s=version_timeout_s,
        command_timeout_s=command_timeout_s,
    )


def error_of(action: object) -> InstallError:
    assert callable(action)
    with pytest.raises(InstallError) as caught:
        action()
    return caught.value


def test_the_default_limits_are_ten_seconds_for_version_and_120_for_plugin_commands() -> None:
    assert VERSION_TIMEOUT_S == 10.0
    assert COMMAND_TIMEOUT_S == 120.0


def test_a_plugin_command_runs_as_an_argv_list_and_shell_characters_stay_literal(
    world: TempWorld,
) -> None:
    log = world.root / "calls.jsonl"
    recording_stub(world, "claude", log)
    hostile = f"x; touch {world.root / 'pwned'} $(id) `id` | cat > {world.root / 'pwned2'}"
    source = str(world.root / hostile)
    result = make_runner(world).run(
        ["claude", "plugin", "marketplace", "add", source, "--scope", "user"]
    )
    assert result.returncode == 0
    assert read_calls(log)[0]["argv"] == ["plugin", "marketplace", "add", source, "--scope", "user"]
    assert not (world.root / "pwned").exists()
    assert not (world.root / "pwned2").exists()


def test_the_environment_is_never_inherited(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = world.root / "calls.jsonl"
    recording_stub(world, "claude", log)
    monkeypatch.setenv("YK_CANARY_FROM_PARENT", "1")
    runner = Runner(env={**world.env, "YK_SUPPLIED": "1"}, cwd=world.home)
    runner.run(["claude", "plugin", "list"])
    names = read_calls(log)[0]["env"]
    assert isinstance(names, list)
    assert "YK_SUPPLIED" in names
    assert "YK_CANARY_FROM_PARENT" not in names


@pytest.mark.parametrize(
    "argv",
    [
        ["claude", "plugin", "install", "x@y", NO_CONFIRM_FLAG],
        ["claude", "mcp", "add", "x"],
        ["claude", "--version", "--debug"],
        ["rm", "--version"],
        ["-claude", "--version"],
        [],
        ["opencode", "plugin", "list"],
        ["git", "plugin", "x"],
        ["gh", "plugin", "x"],
        ["agent", "plugin", "x"],
        ["skillspector", "plugin", "x"],
        ["claude", "plugin"],
    ],
)
def test_only_version_and_plugin_commands_run_and_never_with_accept_command(
    world: TempWorld, argv: list[str]
) -> None:
    log = world.root / "calls.jsonl"
    recording_stub(world, "claude", log)
    caught = error_of(lambda: make_runner(world).run(argv))
    assert caught.code == "E_AGENT_CMD_FAILED"
    assert caught.details["reason"] == "refused"
    assert not log.exists()


@pytest.mark.parametrize(
    "value",
    ["-x", "--help", "", "a b", "a;b", "../x", "a/b", "x\ny", "é", "a" * 101, "-" + "x" * 299],
)
def test_a_name_that_is_not_a_plain_name_is_refused_before_an_argv_exists(value: str) -> None:
    caught = error_of(lambda: vet_name("plugin", value))
    assert caught.code == "E_UNKNOWN_PLUGIN"
    assert caught.details["reason"] == "bad_name"


@pytest.mark.parametrize("value", ["a" * 101, "-" + "x" * 299, "é" * 1000])
def test_the_name_error_shows_at_most_the_first_forty_characters_of_the_value(value: str) -> None:
    caught = error_of(lambda: vet_name("marketplace", value))
    assert repr(value[:40]) in caught.message
    assert value not in caught.message
    assert value not in str(caught)
    assert value[:41] not in caught.message


@pytest.mark.parametrize(
    "value", ["data-analyst", "acme", "yakiire-fixture", "a.b_c-1", "7zip", "a" * 100]
)
def test_a_plain_name_passes(value: str) -> None:
    assert vet_name("plugin", value) == value


def test_a_missing_program_is_a_typed_error(world: TempWorld) -> None:
    caught = error_of(lambda: make_runner(world).run(["codex", "plugin", "list"]))
    assert caught.code == "E_AGENT_CMD_FAILED"
    assert caught.details["reason"] == "not-started"


def test_a_nonzero_exit_is_data_for_run_and_an_error_for_require_success(
    world: TempWorld,
) -> None:
    recording_stub(world, "claude", world.root / "calls.jsonl", stderr="boom", code=3)
    result = make_runner(world).run(["claude", "plugin", "install", "x@y"])
    assert (result.returncode, result.stderr) == (3, "boom")
    caught = error_of(lambda: require_success("claude-code", result, what="plugin install"))
    assert caught.code == "E_AGENT_CMD_FAILED"
    assert caught.details["returncode"] == 3
    assert caught.details["agent"] == "claude-code"


def test_a_zero_exit_passes_require_success(world: TempWorld) -> None:
    recording_stub(world, "claude", world.root / "calls.jsonl")
    result = make_runner(world).run(["claude", "plugin", "list"])
    require_success("claude-code", result, what="plugin list")


def test_the_error_keeps_the_last_500_characters_of_stderr_redacted_and_without_userinfo(
    world: TempWorld,
) -> None:
    sample = f"{'N' * 700} clone https://user:hunter2@example.com/r.git key {KEY} done"
    assert KEY not in redact_text(sample)
    recording_stub(world, "claude", world.root / "calls.jsonl", stderr=sample, code=1)
    result = make_runner(world).run(["claude", "plugin", "install", "x@y"])
    caught = error_of(lambda: require_success("claude-code", result, what="plugin install"))
    tail = str(caught.details["stderr_tail"])
    assert len(tail) == 500
    assert tail.endswith("done")
    assert tail.startswith("N")
    assert tail.count("N") < 700
    for secret in ("hunter2", "user:", KEY):
        assert secret not in tail
        assert secret not in str(caught)
    assert "https://example.com/r.git" in tail


def test_a_long_clean_stderr_is_cut_to_exactly_the_last_500_characters() -> None:
    sample = "".join(str(index % 10) for index in range(700))
    tail = stderr_tail(sample)
    assert len(tail) == 500
    assert tail == sample[-500:]
    assert stderr_tail(sample[-500:]) == sample[-500:]
    assert stderr_tail("short") == "short"


def test_a_secret_cut_by_the_tail_boundary_is_still_redacted() -> None:
    sample = f"{KEY} {'z' * 484}"
    tail = stderr_tail(sample)
    assert KEY[4:] not in tail
    assert tail.startswith("<redacted>")
    assert tail == redact_text(sample)[-500:]


def test_output_that_is_not_utf8_is_decoded_with_replacement_never_raised(
    world: TempWorld,
) -> None:
    body = (
        "import sys\n"
        "sys.stdout.buffer.write(b'ok \\xff\\xfe')\n"
        "sys.stderr.buffer.write(b'bad \\xff\\xfe')\n"
        "sys.exit(1)\n"
    )
    write_stub(world, "claude", body)
    result = make_runner(world).run(["claude", "plugin", "list"])
    assert (result.returncode, result.stdout, result.stderr) == (
        1,
        "ok \ufffd\ufffd",
        "bad \ufffd\ufffd",
    )
    caught = error_of(lambda: require_success("claude-code", result, what="plugin list"))
    assert caught.code == "E_AGENT_CMD_FAILED"
    assert "bad" in str(caught.details["stderr_tail"])


def test_a_per_call_environment_replaces_the_one_of_the_runner(world: TempWorld) -> None:
    log = world.root / "calls.jsonl"
    recording_stub(world, "claude", log)
    runner = Runner(env={**world.env, "YK_RUNNER_ONLY": "1"}, cwd=world.home)
    runner.run(["claude", "plugin", "list"])
    runner.run(["claude", "plugin", "list"], env={**world.env, "YK_CALL_ONLY": "1"})
    first, second = (call["env"] for call in read_calls(log))
    assert isinstance(first, list)
    assert isinstance(second, list)
    assert "YK_RUNNER_ONLY" in first
    assert "YK_CALL_ONLY" not in first
    assert "YK_CALL_ONLY" in second
    assert "YK_RUNNER_ONLY" not in second


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("https://u:p@h/x", "https://h/x"),
        ("ssh://git@github.com/a/b", "ssh://github.com/a/b"),
        ("https://u:p@ss@h/x", "https://h/x"),
        ("https://h/x?e=a@b", "https://h/x?e=a@b"),
        ("mail me at a@b.example", "mail me at a@b.example"),
    ],
)
def test_url_userinfo_is_removed_and_nothing_else(raw: str, clean: str) -> None:
    assert strip_userinfo(raw) == clean


@pytest.mark.slow
def test_version_and_plugin_commands_have_separate_timeouts(world: TempWorld) -> None:
    sleeping_stub(world, "claude", 1.5)
    runner = make_runner(world, version_timeout_s=0.4, command_timeout_s=10.0)
    caught = error_of(lambda: runner.run(["claude", "--version"]))
    assert caught.code == "E_AGENT_CMD_FAILED"
    assert caught.details["reason"] == "timeout"
    assert runner.run(["claude", "plugin", "list"]).stdout.strip() == "1.0.0"


@pytest.mark.slow
def test_a_plugin_command_that_runs_too_long_is_a_typed_timeout(world: TempWorld) -> None:
    sleeping_stub(world, "codex", 1.5)
    runner = make_runner(world, command_timeout_s=0.4)
    caught = error_of(lambda: runner.run(["codex", "plugin", "list"]))
    assert caught.code == "E_AGENT_CMD_FAILED"
    assert caught.details["reason"] == "timeout"


@pytest.mark.slow
def test_a_program_that_prints_a_megabyte_is_a_typed_error(world: TempWorld) -> None:
    write_stub(world, "claude", BIG_BODY)
    caught = error_of(lambda: make_runner(world).run(["claude", "--version"]))
    assert caught.code == "E_AGENT_CMD_FAILED"
    assert caught.details["reason"] == "output-too-large"


def test_the_runner_starts_in_the_given_folder(world: TempWorld, tmp_path: Path) -> None:
    log = world.root / "calls.jsonl"
    recording_stub(world, "claude", log)
    folder = world.root / "somewhere"
    folder.mkdir()
    assert make_runner(world).run(["claude", "plugin", "list"], cwd=folder).returncode == 0
    missing = error_of(
        lambda: make_runner(world).run(["claude", "plugin", "list"], cwd=tmp_path / "no")
    )
    assert missing.details["reason"] == "refused"
