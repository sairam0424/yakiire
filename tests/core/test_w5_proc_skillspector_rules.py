"""W5-U16: the arguments and the environment of `skillspector` through `core.proc` (D-8 stage 2).

Wave 1 fixed the command line that yakiire starts: `build_argv` returns exactly
`skillspector scan ABS --no-llm --format json --fail-on-incomplete --output ABS`, and
`run_skillspector` starts it with an environment of PATH and the real HOME only. Before this unit
proc allowed the program name and nothing more, so `skillspector scan /x --llm` or a SkillSpector
started with a token in its environment reached the child. `core.proc_rules` now holds the one
shape and the one environment rule, and `run`, `spawn_detached` and `exec_replace` refuse everything
else as `skillspector is refused: argument number N ...` (or `... env ...`): the program and the
index, never an argument, a variable name or a value.

The rule table lives in core, which must not import supplychain, so it is a second copy of the
argv that `build_argv` builds. The agreement tests below read both and turn red when one moves
without the other. Every refusal goes through the real `proc.run` and a stub `skillspector` on an
absolute PATH that records its argv, so a refusal is shown to have started nothing.

PROPOSAL, decided by the unit (the contract text is silent): HOME may be absent (it must be
absolute when present), because `pick_env` leaves a variable out when the real environment does not
have it and a refusal there would stop every scan on such a machine.
"""

import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from yakiire.core import proc, proc_rules
from yakiire.core.proc import ProcRefused
from yakiire.supplychain.skillspector import PROGRAM, build_argv

TIMEOUT_S: Final = 30.0
CAP: Final = 1_048_576
TARGET: Final = "/tmp/yk-w5-u16/the skill folder"
OUTPUT: Final = "/tmp/yk-w5-u16/work/report.json"
NEEDLE: Final = "NEEDLE-u16-4c1e"
RECORDER: Final = """
import json, sys
with open(__LOG__, "a") as handle:
    handle.write(json.dumps(sys.argv[1:]) + "\\n")
print("ran")
"""


@dataclass(frozen=True)
class World:
    home: Path
    log: Path
    env: dict[str, str]


@pytest.fixture
def world(tmp_path: Path) -> World:
    folder = tmp_path / "bin"
    folder.mkdir()
    log = tmp_path / "calls.jsonl"
    stub = folder / PROGRAM
    stub.write_text(
        f"#!{sys.executable}\n{RECORDER.replace('__LOG__', repr(str(log)))}\n", encoding="utf-8"
    )
    stub.chmod(0o755)
    return World(tmp_path, log, {"PATH": str(folder), "HOME": str(tmp_path)})


def calls(world: World) -> list[list[str]]:
    if not world.log.exists():
        return []
    return [json.loads(line) for line in world.log.read_text(encoding="utf-8").splitlines()]


def start(
    world: World, argv: Sequence[str], env: Mapping[str, str] | None = None
) -> proc.RunResult:
    return proc.run(
        list(argv),
        cwd=world.home,
        env=world.env if env is None else env,
        timeout_s=TIMEOUT_S,
        max_output_bytes=CAP,
    )


GOOD_PATHS = [
    pytest.param(TARGET, OUTPUT, id="plain"),
    pytest.param("/tmp/a b/c", "/tmp/o u t/report.json", id="spaces"),
    pytest.param(
        "/tmp/x; touch p $(id) `id` | cat & y", '/tmp/r \'"q".json', id="shell-characters"
    ),
    pytest.param("/tmp/\u00e9\u4e2d/x", "/tmp/\u00e9/report.json", id="non-ascii"),
]


@pytest.mark.parametrize(("target", "output"), GOOD_PATHS)
def test_the_argv_of_build_argv_passes_the_vet_without_starting_anything(
    target: str, output: str
) -> None:
    argv = build_argv(target, output)
    assert argv[0] == PROGRAM
    assert proc_rules.argument_violation(PROGRAM, argv[1:]) is None
    assert proc_rules.skillspector_violation(argv[1:]) is None


def test_the_rule_and_build_argv_agree_on_every_fixed_token() -> None:
    argv = build_argv(TARGET, OUTPUT)
    assert PROGRAM == proc_rules.SKILLSPECTOR_PROGRAM
    assert proc_rules.SKILLSPECTOR_PROGRAM in proc.PROGRAM_NAMES
    assert argv[1] == proc_rules.SKILLSPECTOR_SUBCOMMAND
    assert argv[2] == TARGET
    assert argv[3:-1] == proc_rules.SKILLSPECTOR_FLAGS
    assert argv[-1] == OUTPUT
    assert len(argv) == len(proc_rules.SKILLSPECTOR_FLAGS) + 4


def test_a_flag_that_build_argv_gained_would_be_refused_by_the_rule() -> None:
    scratch = list(build_argv(TARGET, OUTPUT))
    assert proc_rules.skillspector_violation(scratch[1:]) is None
    scratch.insert(3, "--llm")
    violation = proc_rules.skillspector_violation(scratch[1:])
    assert violation is not None
    assert violation[0] == 3


@pytest.mark.parametrize(("target", "output"), GOOD_PATHS)
def test_the_real_proc_starts_the_argv_of_build_argv_as_it_is(
    world: World, target: str, output: str
) -> None:
    argv = build_argv(target, output)
    result = start(world, argv)
    assert result.returncode == 0
    assert result.stdout == b"ran\n"
    assert calls(world) == [list(argv[1:])]


FLAGS: Final = list(proc_rules.SKILLSPECTOR_FLAGS)
HOSTILE = [
    pytest.param([], 1, id="no-argument-at-all"),
    pytest.param(["--help"], 1, id="help"),
    pytest.param(["list", TARGET, *FLAGS, OUTPUT], 1, id="another-subcommand"),
    pytest.param(["SCAN", TARGET, *FLAGS, OUTPUT], 1, id="subcommand-in-capitals"),
    pytest.param(["scan"], 2, id="scan-alone"),
    pytest.param(["scan", "relative/dir", *FLAGS, OUTPUT], 2, id="relative-target"),
    pytest.param(["scan", "", *FLAGS, OUTPUT], 2, id="empty-target"),
    pytest.param(["scan", "--llm", *FLAGS, OUTPUT], 2, id="target-is-an-option"),
    pytest.param(["scan", "-x/y", *FLAGS, OUTPUT], 2, id="target-starts-with-a-hyphen"),
    pytest.param(["scan", f"~/{NEEDLE}", *FLAGS, OUTPUT], 2, id="target-with-a-tilde"),
    pytest.param(["scan", TARGET], 3, id="no-flags"),
    pytest.param(["scan", TARGET, "--llm", *FLAGS[1:], OUTPUT], 3, id="llm-for-no-llm"),
    pytest.param(["scan", TARGET, *FLAGS[1:], OUTPUT], 3, id="no-llm-dropped"),
    pytest.param(["scan", TARGET, "--no-llm", "--llm", *FLAGS[1:], OUTPUT], 4, id="llm-added"),
    pytest.param(
        ["scan", TARGET, "--format", "json", "--no-llm", *FLAGS[3:], OUTPUT], 3, id="swap"
    ),
    pytest.param(
        ["scan", TARGET, "--no-llm", "--format", "text", *FLAGS[3:], OUTPUT], 5, id="text"
    ),
    pytest.param(["scan", TARGET, "--no-llm", "--format=json", *FLAGS[3:], OUTPUT], 4, id="eq"),
    pytest.param(
        ["scan", TARGET, "--no-llm", "--format", "json", "--output", OUTPUT], 6, id="no-f"
    ),
    pytest.param(["scan", TARGET, *FLAGS[:-1], OUTPUT], 7, id="output-flag-dropped"),
    pytest.param(["scan", TARGET, *FLAGS], 8, id="output-path-missing"),
    pytest.param(["scan", TARGET, *FLAGS, "relative.json"], 8, id="relative-output"),
    pytest.param(["scan", TARGET, *FLAGS, "--llm"], 8, id="output-is-an-option"),
    pytest.param(["scan", TARGET, *FLAGS, f"-{NEEDLE}"], 8, id="output-starts-with-a-hyphen"),
    pytest.param(["scan", TARGET, *FLAGS[:-1], f"--output={OUTPUT}"], 7, id="output-with-equals"),
    pytest.param(["scan", TARGET, *FLAGS, OUTPUT, "extra"], 9, id="one-extra-trailing-argument"),
    pytest.param(["scan", TARGET, *FLAGS, OUTPUT, "--llm"], 9, id="extra-trailing-option"),
    pytest.param(["scan", TARGET, *FLAGS, OUTPUT, OUTPUT], 9, id="a-second-output-path"),
    pytest.param(["scan", TARGET, TARGET, *FLAGS, OUTPUT], 3, id="a-second-target"),
    pytest.param(["--llm", "scan", TARGET, *FLAGS, OUTPUT], 1, id="option-before-the-subcommand"),
]


@pytest.mark.parametrize(("tail", "number"), HOSTILE)
def test_the_rule_names_the_first_broken_argument_and_never_its_text(
    tail: list[str], number: int
) -> None:
    violation = proc_rules.skillspector_violation(tail)
    assert violation is not None
    assert violation[0] == number
    assert NEEDLE not in violation[1]
    assert proc_rules.argument_violation(PROGRAM, tail) == violation


@pytest.mark.parametrize(("tail", "number"), HOSTILE)
def test_the_real_proc_refuses_every_hostile_argv_and_starts_nothing(
    world: World, tail: list[str], number: int
) -> None:
    with pytest.raises(
        ProcRefused, match=rf"^skillspector is refused: argument number {number} "
    ) as caught:
        start(world, [PROGRAM, *tail])
    assert NEEDLE not in str(caught.value)
    assert calls(world) == []


def test_a_target_with_a_nul_is_refused_by_the_rule_and_by_the_real_proc(world: World) -> None:
    tail = ["scan", f"/tmp/{NEEDLE}\0x", *FLAGS, OUTPUT]
    assert proc_rules.skillspector_violation(tail) == (2, "is not an absolute path")
    with pytest.raises(ProcRefused) as caught:
        start(world, [PROGRAM, *tail])
    assert NEEDLE not in str(caught.value)
    assert calls(world) == []


def test_the_rule_does_not_touch_the_other_programs() -> None:
    assert proc_rules.argument_violation("git", ["anything", "at", "all"]) is None
    assert proc_rules.argument_violation("gemini", ["--yolo"]) is None
    assert proc_rules.argument_violation("claude", ["--version"]) is None
    assert proc_rules.argument_violation("claude", ["--dangerously-skip-permissions"]) == (
        1,
        "is not an allowed claude command",
    )


ENV_OK = [
    pytest.param({"PATH": "/usr/bin"}, id="path-only"),
    pytest.param({"PATH": "/usr/bin", "HOME": "/home/someone"}, id="path-and-home"),
]
ENV_REFUSED = [
    pytest.param({"HOME": "/home/someone"}, id="no-path"),
    pytest.param({}, id="empty"),
    pytest.param({"PATH": "/usr/bin", "HOME": "relative/home"}, id="relative-home"),
    pytest.param({"PATH": "/usr/bin", "HOME": ""}, id="empty-home"),
    pytest.param({"PATH": "/usr/bin", "LANG": "C"}, id="lang"),
    pytest.param({"PATH": "/usr/bin", "PYTHONPATH": "/x"}, id="pythonpath"),
    pytest.param({"PATH": "/usr/bin", "HOME": "/h", "OPENAI_API_KEY": NEEDLE}, id="a-token"),
    pytest.param({"PATH": "/usr/bin", f"YK_{NEEDLE}": NEEDLE}, id="a-variable-named-by-a-token"),
]


@pytest.mark.parametrize("env", ENV_OK)
def test_an_environment_of_path_and_an_absolute_home_passes_the_rule(env: dict[str, str]) -> None:
    assert proc_rules.skillspector_env_violation(env) is None


@pytest.mark.parametrize("env", ENV_REFUSED)
def test_the_environment_rule_holds_no_variable_name_and_no_value(env: dict[str, str]) -> None:
    sentence = proc_rules.skillspector_env_violation(env)
    assert sentence is not None
    assert NEEDLE not in sentence
    assert "/home/someone" not in sentence
    assert "relative/home" not in sentence


@pytest.mark.parametrize("env", ENV_REFUSED)
def test_the_real_proc_refuses_a_bad_environment_and_starts_nothing(
    world: World, env: dict[str, str]
) -> None:
    bound = {
        name: (str(world.env["PATH"]) if name == "PATH" else value) for name, value in env.items()
    }
    with pytest.raises(ProcRefused, match=r"^skillspector is refused: (env |HOME )") as caught:
        start(world, build_argv(TARGET, OUTPUT), bound)
    assert NEEDLE not in str(caught.value)
    assert "relative/home" not in str(caught.value)
    assert calls(world) == []


def test_the_real_proc_starts_skillspector_with_the_environment_of_run_skillspector(
    world: World,
) -> None:
    for env in ({"PATH": world.env["PATH"]}, dict(world.env)):
        result = start(world, build_argv(TARGET, OUTPUT), env)
        assert result.returncode == 0
    assert len(calls(world)) == 2
