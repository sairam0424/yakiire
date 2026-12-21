"""Wave 2 S12-C, unit U14 (the slow half): the pseudo-terminal attacks, documented as they are.

THE LIMIT, S12G-1 option A (owner answer of 16 Dec 2026): the terminal rule is accident prevention,
not a security boundary. A program that opens a pseudo-terminal and reads the prompt (python `pty`,
`expect`, a driver around `script`) passes both the terminal check and the challenge, and the
tests named `..._s12g1_known_limit` below say so on purpose: they would be the first to go red if
someone claimed more. What the rule and the per-call challenge DO stop is pinned next to them:
`script -q /dev/null` with input from /dev/null passes the terminal check and fails the
challenge; a driver that answers with a wrong nonce fails it (with the switch in every config
and switch-like variables set, none of which may matter); and a terminal on only one side of the
approval is refused before anything is shown.

Host-dependent, so each test is marked `slow`. Each runs the approval in a child process
(`approval_harness.py`) that sets `signal.alarm(15)`; the parent has a subprocess timeout as well,
so nothing can hang. A missing `pty`, `script` or `expect`, a `script` that cannot run the harness,
and a child that hits its alarm are skipped with the reason printed (`pytest -rs`). Run:
`pytest tests/supplychain/test_approval_attack_pty.py -rs -m slow`.
"""

import json
import shlex
import shutil
import sys
from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.approval_harness import RESULT_MARKER
from tests.supplychain.lock_write_support import stored_rows_of
from tests.supplychain.test_approval_attack import (
    ALARM_S,
    KINDS,
    SWITCH_ENV,
    Outcome,
    Scenario,
    assert_refused,
    build_scenario,
    harness_command,
    plant_switches,
    run_command,
    take,
    write_spec,
)

pytest.importorskip("pty", reason="no pseudo-terminal module on this host")
pytestmark = pytest.mark.slow

PTY_TIMEOUT_S: Final = 45
TAIL_CHARS: Final = 600
BSD_PLATFORMS: Final = ("darwin", "freebsd", "openbsd", "netbsd")
EXPECTED_EVENTS: Final = {"lock_approve": ["approve"], "lock_add": ["install", "approve"]}
EXPECT_SCRIPT: Final = """\
set timeout 20
spawn -noecho {*}$argv
expect {
    -re {Type ([0-9a-f]{8}-[0-9a-f]{6}) to approve, anything else cancels: } {
        send -- "$expect_out(1,string)\\r"
    }
    timeout { puts "no prompt"; exit 3 }
    eof { puts "end of output before the prompt"; exit 4 }
}
expect eof
"""


def require_tool(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        pytest.skip(f"{name} is not installed on this host: the {name} attack is not run")
    return found


def require_result(outcome: Outcome, what: str) -> None:
    """Skip, visibly, when the host gave no result (a crash of the tool, or the child's alarm)."""
    tail = outcome.diagnostics[-TAIL_CHARS:]
    if outcome.result.get("timed_out"):
        pytest.skip(f"host-dependent: {what} hit its {ALARM_S} s alarm; tail: {tail}")
    if not outcome.result:
        pytest.skip(f"host-dependent: {what} left no result on this host; tail: {tail}")


def run_driver(scn: Scenario, **driver: object) -> Outcome:
    """The attacker of `approval_harness.py`: a pseudo-terminal, played as `driver` says."""
    spec = write_spec(scn, mode="pty_driver", driver=driver)
    outcome = run_command(scn, harness_command(spec), env_extra=SWITCH_ENV, timeout=PTY_TIMEOUT_S)
    require_result(outcome, "the pseudo-terminal driver")
    return outcome


def assert_documented_pass(scn: Scenario, outcome: Outcome) -> None:
    """The approval went through: exit 0, a terminal on both sides, the recorded channel."""
    assert outcome.result["exit_code"] == 0, outcome.diagnostics
    assert (outcome.result["stdin_tty"], outcome.result["stdout_tty"]) == (True, True)
    rows = stored_rows_of(scn.home)
    if scn.kind == "baseline_add":
        assert len(rows) == 1, outcome.diagnostics
        assert "[tty_challenge] " in str(rows[0]["detail_json"])
        return
    assert [row["event"] for row in rows] == EXPECTED_EVENTS[scn.kind], outcome.diagnostics
    assert json.loads(str(rows[-1]["detail_json"]))["channel"] == "tty_challenge"


def script_command(tool: str, inner: list[str]) -> list[str]:
    """`script` writing its typescript to /dev/null: BSD syntax on darwin, util-linux elsewhere."""
    if sys.platform.startswith(BSD_PLATFORMS):
        return [tool, "-q", "/dev/null", *inner]
    return [tool, "-qec", shlex.join(inner), "/dev/null"]


# --- documented passes --------------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
def test_a_python_pty_driver_passes_the_rule_s12g1_known_limit(tmp_path: Path, kind: str) -> None:
    """S12G-1 option A (owner answer, 16 Dec 2026): pty, script and expect attack cases pass the
    rule and are documented as passing. This driver reads the prompt on a pseudo-terminal and
    types the challenge it read; the approval is recorded with the channel `tty_challenge`."""
    scn = build_scenario(tmp_path, kind)
    outcome = run_driver(scn, stdin="pty", stdout="pty", answer="challenge")
    assert outcome.driver is not None
    assert outcome.driver["prompt_seen"] and outcome.driver["answered"], outcome.diagnostics
    assert_documented_pass(scn, outcome)


@pytest.mark.parametrize("kind", KINDS)
def test_expect_passes_the_rule_s12g1_known_limit(tmp_path: Path, kind: str) -> None:
    """S12G-1 option A (owner answer, 16 Dec 2026): `expect` answering the prompt passes."""
    tool = require_tool("expect")
    scn = build_scenario(tmp_path, kind)
    script = scn.work / "drive.exp"
    script.write_text(EXPECT_SCRIPT, encoding="utf-8")
    command = [tool, "-f", str(script), *harness_command(write_spec(scn))]
    outcome = run_command(scn, command, timeout=PTY_TIMEOUT_S)
    require_result(outcome, "expect")
    assert_documented_pass(scn, outcome)


# --- what still stops a blind program -----------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
def test_script_with_input_from_dev_null_passes_the_terminal_check_and_fails_the_challenge(
    tmp_path: Path, kind: str
) -> None:
    """`script -q /dev/null <command>` gives the command a terminal on both sides, so the rule
    passes (documented); with input from /dev/null nobody types, and only the per-call challenge
    stops the approval: exit 2, `approval_challenge_failed`, no row, nothing changed."""
    tool = require_tool("script")
    scn = build_scenario(tmp_path, kind)
    plant_switches(scn, project=True)
    before = take(scn)
    command = script_command(tool, harness_command(write_spec(scn)))
    outcome = run_command(scn, command, env_extra=SWITCH_ENV, timeout=PTY_TIMEOUT_S)
    require_result(outcome, "script")
    assert (outcome.result["stdin_tty"], outcome.result["stdout_tty"]) == (True, True)
    assert_refused(scn, before, outcome, reason="approval_challenge_failed", prompt_shown=True)
    assert [line for line in outcome.lines if "to approve" in line], outcome.diagnostics


@pytest.mark.parametrize("kind", KINDS)
def test_a_driver_that_types_a_wrong_nonce_fails_the_challenge_and_writes_nothing(
    tmp_path: Path, kind: str
) -> None:
    """The terminal rule passes and the screen is shown. The answer is the right first eight hex
    and a wrong nonce (the real one with its last character changed). With the switch in the
    home and project configuration and switch-like variables set, it must still fail."""
    scn = build_scenario(tmp_path, kind)
    plant_switches(scn, project=True)
    before = take(scn)
    outcome = run_driver(scn, stdin="pty", stdout="pty", answer="wrong_nonce")
    assert outcome.driver is not None
    assert outcome.driver["prompt_seen"] and outcome.driver["answered"], outcome.diagnostics
    assert_refused(scn, before, outcome, reason="approval_challenge_failed", prompt_shown=True)


@pytest.mark.parametrize("kind", KINDS)
def test_a_pipe_for_input_with_a_terminal_for_output_is_refused_unread(
    tmp_path: Path, kind: str
) -> None:
    """Only output is a terminal; the pipe carries text that looks like an answer. Refused before
    anything is shown or read (a rule that took a pipe for a terminal would read the text)."""
    scn = build_scenario(tmp_path, kind)
    before = take(scn)
    looks_right = f"{scn.subject_hash[:8]}-000000\nyes\n"
    outcome = run_driver(scn, stdin="pipe", stdin_text=looks_right, stdout="pty", answer="none")
    assert (outcome.result["stdin_tty"], outcome.result["stdout_tty"]) == (False, True)
    assert_refused(scn, before, outcome, reason="approval_requires_terminal")


@pytest.mark.parametrize("kind", KINDS)
def test_a_terminal_for_input_with_output_in_a_file_is_refused_unprompted(
    tmp_path: Path, kind: str
) -> None:
    """Only input is a terminal; output goes to a file, which then holds nothing but the line
    of the harness: no screen and no prompt."""
    scn = build_scenario(tmp_path, kind)
    before = take(scn)
    captured = scn.work / "child-out.txt"
    outcome = run_driver(scn, stdin="pty", stdout="file", stdout_file=str(captured), answer="none")
    assert (outcome.result["stdin_tty"], outcome.result["stdout_tty"]) == (True, False)
    assert_refused(scn, before, outcome, reason="approval_requires_terminal")
    written = captured.read_text(encoding="utf-8").splitlines()
    assert written
    assert all(line.startswith(RESULT_MARKER) for line in written), written
