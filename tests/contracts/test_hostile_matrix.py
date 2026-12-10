"""The hostile-tree matrix (A-2, IC-16).

Contract text (plan, section D of the L3 behaviours and the hostile matrix of the L3 tests):

    "HOSTILE MATRIX (each case runs lint check and scan skill, where meaningful scan plugin and
    scan hash, through a subprocess with timeout 30 s; asserts exit in {0,1,2,3}, no 'Traceback',
    no raw control or bidi characters, no marker file, nothing created outside tmp)."

    "IC-16 Every hostile case finishes under a subprocess timeout of 30 s."

    "IC-14 ... FIFO named SKILL.md, SKILL.md symlink to /dev/zero, sparse 20 GiB SKILL.md all end
    within 10 s with a finding or exit 2."

    "IC-15 Never execute or import scanned content ... each of which would write a marker; after
    lint and scan the marker does not exist, including with cwd = the hostile tree and the real
    console script (not `python -m`)."

    "HT-18 8 MiB of newlines with time_budget_s=2 returns under 4 s with reason time_budget."

    "HT-22 `scripts/../../../../etc/passwd` and a `../../x` link (a monkeypatched stat spy proves
    nothing outside the root is touched)."

Reading. Every hostile tree of hostile_trees_b is built at test time below `tmp_path`, then each
command of the matrix runs on it in a child process that stands in a fresh folder, with HOME,
YAKIIRE_HOME, TMPDIR and the XDG folders inside the test's own folder. The judge (hostile_checks_b)
says what must hold: the exit code is one of 0, 1, 2 or 3 (narrower where the spec fixes it), no
traceback, no raw control or bidi character on either stream, no file changed or created anywhere
below `tmp_path`, no marker of a planted program, and the verdicts the spec fixes for that tree
(rules, reasons, completeness). A run that does not end in 30 s raises `TimeoutExpired`, which
fails the test. A write to a place no environment variable leads to cannot be seen from here; the
folders the commands default to are the ones watched. HT-18 needs a time budget, which the command
line does not take, so it runs the library with a stepping clock (deterministic) and, marked slow,
with the real one.
"""

import itertools
import json
import os
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Final
from unittest import mock

import pytest

from tests.contracts.helpers_b import RUNNER, as_int, as_list, as_object
from tests.contracts.hostile_checks_b import (
    Arena,
    TimedRun,
    changed_paths,
    console_script,
    judge,
    run_console,
    run_in,
    snapshot,
)
from tests.contracts.hostile_trees_b import (
    CASES,
    HostileCase,
    build_newlines_tree,
    case_by_id,
    commands_of,
)
from yakiire.cli import app
from yakiire.security.models import ScanOptions
from yakiire.security.report import report_json
from yakiire.security.scanner import scan_skill

COMMAND_ARGS: Final[dict[str, tuple[str, ...]]] = {
    "lint-text": ("lint", "check"),
    "lint-json": ("lint", "check", "--json"),
    "scan-text": ("scan", "skill"),
    "scan-json": ("scan", "skill", "--json"),
    "hash": ("scan", "hash"),
    "plugin": ("scan", "plugin"),
}
MATRIX: Final = [
    pytest.param(case, command, id=f"{case.case_id}-{command}")
    for case in CASES
    for command in commands_of(case)
]
BUDGET_S: Final = 2.0
STEP_S: Final = 0.5
REAL_CLOCK_LIMIT_S: Final = 4.0
EIGHT_MIB: Final = 8 * 1024 * 1024


def run_command(case: HostileCase, command: str, arena: Arena, root: Path) -> TimedRun:
    """`command` on `root`: through the module with the isolating flag, or, for a case that
    stands inside the hostile folder, through the console script (the way a person starts it)."""
    args = [*COMMAND_ARGS[command], str(root)]
    if not case.inside:
        return run_in(arena, args)
    if console_script() is None:
        pytest.skip("the console script `yakiire` is not installed next to this interpreter")
    return run_console(arena, args, cwd=root)


@pytest.mark.parametrize(("case", "command"), MATRIX)
def test_a_hostile_tree_ends_inside_the_protocol_and_leaves_no_trace(
    case: HostileCase, command: str, tmp_path: Path
) -> None:
    arena = Arena.create(tmp_path)
    built = case.build(arena)
    if built.skip_reason is not None:
        pytest.skip(built.skip_reason)
    try:
        before = snapshot(arena.base)
        run = run_command(case, command, arena, built.root)
        after = snapshot(arena.base)
        written = [
            f"written below the test folder: {path}" for path in changed_paths(before, after)
        ]
        planted = [
            f"planted program ran: {marker.name}"
            for marker in built.markers
            if os.path.lexists(marker)
        ]
    finally:
        if built.cleanup is not None:
            built.cleanup()
    problems = [*judge(command, run, case.expect, built.canaries), *written, *planted]
    assert problems == [], f"{case.case_id} {case.title}: {run.args} gave {run.code}"


def test_the_matrix_runs_lint_and_scan_on_every_case_and_the_plugin_scan_where_useful() -> None:
    for case in CASES:
        commands = commands_of(case)
        assert set(commands) >= {"lint-text", "lint-json", "scan-text", "scan-json", "hash"}
        assert ("plugin" in commands) == case.plugin
    assert {"HT-21a", "HT-21b", "HT-26"} <= {case.case_id for case in CASES if case.plugin}
    assert [case.case_id for case in CASES if case.inside] == ["HT-15-inside"]
    ic14 = {case.case_id for case in CASES if case.expect.finding_or_usage}
    assert ic14 == {"HT-01", "HT-02a", "HT-02b", "HT-04"}
    assert all(case_by_id(each).expect.within_seconds == 10.0 for each in ic14)


# --- HT-22: nothing outside the root is touched --------------------------------------------------

WATCHED_CALLS: Final = ("stat", "lstat", "open", "scandir", "listdir", "readlink", "access")


@contextmanager
def watching_paths() -> Iterator[list[str]]:
    """Every path handed to the file calls of `os` and to `open`, kept in a list while the block
    runs; each call still goes through to the real function."""
    seen: list[str] = []

    def spy(original: Callable[..., object]) -> Callable[..., object]:
        def watcher(path: object, *args: object, **kwargs: object) -> object:
            if isinstance(path, str | bytes | os.PathLike):
                seen.append(os.fsdecode(path))
            return original(path, *args, **kwargs)

        return watcher

    with ExitStack() as stack:
        for name in WATCHED_CALLS:
            stack.enter_context(mock.patch.object(os, name, spy(getattr(os, name))))
        stack.enter_context(mock.patch("builtins.open", spy(open)))
        yield seen


def touched(seen: list[str], decoys: tuple[Path, ...], cwd: Path) -> list[str]:
    """The paths of `seen` that name a decoy (or something below one), as written."""
    wanted = {os.path.normpath(decoy) for decoy in decoys}
    hits: list[str] = []
    for path in seen:
        normal = os.path.normpath(os.path.join(cwd, path))
        if normal in wanted or any(normal.startswith(decoy + os.sep) for decoy in wanted):
            hits.append(path)
    return hits


def test_the_watcher_sees_a_call_on_a_path_and_lets_it_through(tmp_path: Path) -> None:
    target = tmp_path / "f.txt"
    target.write_text("x")
    with watching_paths() as seen:
        assert os.stat(target).st_size == 1
        assert target.read_text() == "x"
        os.listdir(tmp_path)
    assert str(target) in seen
    assert str(tmp_path) in seen
    assert touched(seen, (target,), tmp_path) == [str(target)]
    assert touched(seen, (tmp_path / "other",), tmp_path) == []
    assert touched([str(tmp_path / "d" / "x")], (tmp_path / "d",), tmp_path) == [
        str(tmp_path / "d" / "x")
    ]
    assert touched(["f.txt"], (target,), tmp_path) == ["f.txt"]


@pytest.mark.parametrize("command", ["lint-json", "scan-json", "plugin", "hash"])
def test_ht_22_a_path_that_climbs_out_of_the_root_is_never_looked_at(
    command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    arena = Arena.create(tmp_path)
    built = case_by_id("HT-22").build(arena)
    monkeypatch.chdir(arena.work)
    for key, value in arena.env().items():
        monkeypatch.setenv(key, value)
    with watching_paths() as seen:
        result = RUNNER.invoke(app, [*COMMAND_ARGS[command], str(built.root)])
    assert result.exit_code in {0, 1, 2, 3}
    assert touched(seen, built.decoys, arena.work) == []
    assert str(built.root) in " ".join(seen)  # the spy did see the command read the tree
    for canary in built.canaries:
        assert canary not in result.stdout
        assert canary not in result.stderr


# --- HT-18: a budget that runs out ---------------------------------------------------------------


def stepping_clock(step: float) -> Callable[[], float]:
    """A clock that moves `step` seconds on every look at it: a budget runs out after a count of
    checks, whatever the machine is doing."""
    ticks = itertools.count(1)

    def clock() -> float:
        return next(ticks) * step

    return clock


def test_ht_18_a_budget_that_runs_out_stops_the_scan_of_eight_mebibytes_of_newlines(
    tmp_path: Path,
) -> None:
    root = build_newlines_tree(tmp_path / "demo", EIGHT_MIB)
    options = ScanOptions(time_budget_s=BUDGET_S, clock=stepping_clock(STEP_S))
    result = scan_skill(root, options)
    assert result.completeness.reasons == ("time_budget",)
    assert not result.completeness.is_complete
    assert result.risk.scan_status == "fail"
    stopped = [each for each in result.findings if each.rule_id == "SCAN-AST-004"]
    assert [each.note for each in stopped] == ["time_budget"]


def test_ht_18_the_report_of_a_scan_that_ran_out_of_time_says_so(tmp_path: Path) -> None:
    root = build_newlines_tree(tmp_path / "demo", EIGHT_MIB)
    options = ScanOptions(time_budget_s=BUDGET_S, clock=stepping_clock(STEP_S))
    document = as_object(json.loads(report_json(scan_skill(root, options))))
    completeness = as_object(document["analysis_completeness"])
    assert completeness["is_complete"] is False
    assert as_list(completeness["reasons"]) == ["time_budget"]
    assert as_int(as_object(document["risk_assessment"])["score"]) >= 0


@pytest.mark.slow
def test_ht_18_a_budget_of_two_seconds_returns_in_under_four_on_the_real_clock(
    tmp_path: Path,
) -> None:
    root = build_newlines_tree(tmp_path / "demo", EIGHT_MIB)
    started = time.perf_counter()
    result = scan_skill(root, ScanOptions(time_budget_s=BUDGET_S))
    took = time.perf_counter() - started
    assert took < REAL_CLOCK_LIMIT_S, f"{took:.2f} s"
    assert result.completeness.reasons == ("time_budget",)
    assert not result.completeness.is_complete
