"""The matrix fails on a crash of the tool: a hostile tree is handled, not survived (A-2, IC-09).

Contract text (plan, hostile matrix of the L3 tests, section D of the L3 behaviours, and S12):

    "HOSTILE MATRIX (each case runs lint check and scan skill, where meaningful scan plugin and
    scan hash ... asserts exit in {0,1,2,3}, no 'Traceback', no raw control or bidi characters, no
    marker file, nothing created outside tmp)."

    "IC-09 Exit-code matrix; an exception that is not a YakiireError leaves the CLI as exit 2 with
    'error: internal error' and no traceback (High)."

    "scan per D-S12-28 ... usage and internal errors 2; precedence 2 > 1 > 3 > 0."

    "Property tests: `scan_skill` never raises on arbitrary bytes." (S12)

Reading. The protocol lets a command end in 2 and keeps a traceback off the screen (IC-09), so a
command that crashes on a hostile tree ends in 2 with `error: internal error ...` on standard error
and no traceback: it passes "exit in {0,1,2,3}" and "no Traceback" and is still wrong, because the
spec makes 2 the answer for a path that cannot be scanned, a bad path or an internal error, and the
scanner must take any bytes in a readable folder. Two independent statements close that gap. A
line of standard error that starts `error: internal error` is a problem on every command (both
spellings: the typed one, `internal error in RULE on FILE`, and the untyped one, `internal error
(TypeName)`), and `plugin_exits` keeps `scan plugin` on a readable tree off exit 2 the way
`scan_exits` already does for `scan skill`. Neither looks at a tree that really cannot be read
(IC-14 may end in 2), at a note of the lint check (a rule that fails on a file is a note, not this
line) or at standard output.
"""

import pytest

from tests.contracts.hostile_checks_b import ALLOWED_EXITS, Expect, TimedRun, judge, output_problems
from tests.support.adversarial import CliResult

COMMANDS = ("lint-text", "lint-json", "scan-text", "scan-json", "hash", "plugin")
TYPED_CRASH = "error: internal error in SCAN-EXEC-002 on scripts/chain.py: RecursionError\n"
UNTYPED_CRASH = "error: internal error (RecursionError)\n"
NO_USAGE_ERROR = frozenset({0, 1, 3})


def run_of(code: int, stdout: str = "", stderr: str = "") -> TimedRun:
    return TimedRun(args=("x",), result=CliResult(code, stdout, stderr), seconds=0.0)


def mentions_crash(problems: list[str]) -> bool:
    return any("internal error" in problem for problem in problems)


@pytest.mark.parametrize("message", [TYPED_CRASH, UNTYPED_CRASH], ids=["typed", "untyped"])
@pytest.mark.parametrize("command", COMMANDS)
def test_an_internal_error_on_standard_error_is_a_problem_on_every_command(
    command: str, message: str
) -> None:
    problems = judge(command, run_of(2, stderr=message), Expect())
    assert mentions_crash(problems), problems


def test_an_internal_error_is_a_problem_whatever_the_exit_code_says() -> None:
    for code in (0, 1, 3):
        assert mentions_crash(judge("scan-text", run_of(code, stderr=TYPED_CRASH), Expect())), code


def test_an_internal_error_on_a_later_line_of_standard_error_is_a_problem() -> None:
    stderr = "note: something first\n" + UNTYPED_CRASH
    assert mentions_crash(judge("scan-text", run_of(2, stderr=stderr), Expect()))


def test_a_crash_is_one_problem_with_the_words_that_name_it() -> None:
    problems = judge("hash", run_of(2, stderr=TYPED_CRASH), Expect())
    assert problems == ["stderr reports an internal error: the command crashed on this tree"]


@pytest.mark.parametrize(
    "line",
    [
        "note: rule SK-SEC-001 failed on demo/plugin.json: McpSurfaceError",
        "refused: file_too_large: references/huge.bin is 20971521 bytes",
        "reason: partial_coverage",
        "references/a.md:1:1: warn SK-REF-001 an internal error is named in this text",
        "  error: internal error (indented, so not a line of the tool)",
        "error: cannot read demo/deep/d/d/d",
        "error: internal names are escaped before they are shown",
        "internal error with no word error before it",
    ],
)
def test_an_ordinary_line_of_standard_error_is_not_a_crash(line: str) -> None:
    assert judge("lint-text", run_of(3, stderr=line + "\n"), Expect()) == []
    assert judge("scan-text", run_of(3, stderr=line + "\n"), Expect()) == []


def test_the_word_traceback_alone_is_not_a_traceback() -> None:
    named = run_of(1, stdout="skill Traceback has 1 finding\n", stderr="note: Traceback.md read\n")
    assert output_problems(named) == []
    printed = run_of(1, stderr="Traceback (most recent call last):\n  File x\n")
    assert len(output_problems(printed)) == 1


def test_text_on_standard_output_is_never_taken_for_a_crash() -> None:
    assert judge("scan-text", run_of(0, stdout=TYPED_CRASH), Expect()) == []
    assert judge("lint-text", run_of(1, stdout=UNTYPED_CRASH), Expect()) == []


# --- scan plugin keeps off exit 2 when the case says so -----------------------------------------


def test_a_plugin_scan_of_a_readable_tree_can_be_kept_off_exit_2() -> None:
    expect = Expect(plugin_exits=NO_USAGE_ERROR)
    assert judge("plugin", run_of(2), expect) != []
    for code in sorted(NO_USAGE_ERROR):
        assert judge("plugin", run_of(code), expect) == [], code


def test_the_plugin_exit_codes_are_the_whole_protocol_unless_a_case_narrows_them() -> None:
    assert Expect().plugin_exits == ALLOWED_EXITS
    assert judge("plugin", run_of(2), Expect()) == []


def test_the_plugin_exit_codes_do_not_reach_any_other_command() -> None:
    expect = Expect(plugin_exits=frozenset({0}))
    for command in ("lint-text", "scan-text", "hash"):
        assert judge(command, run_of(1, stdout="x"), expect) == [], command
    assert judge("scan-text", run_of(3, stdout="x"), expect) == []
    assert judge("hash", run_of(2), expect) == []


def test_the_scan_exit_codes_do_not_reach_the_plugin_scan() -> None:
    expect = Expect(scan_exits=frozenset({3}))
    assert judge("plugin", run_of(0), expect) == []
    assert judge("plugin", run_of(2), expect) == []
