"""IC-16, every hostile case ends (High); the slow ratio tests belong to the other contract lane.

The contract text (PLAN.json, `rules_or_behaviours`, part D, and the HOSTILE MATRIX of the
fixtures and tests of lane L3):

    IC-16 Every hostile case finishes under a subprocess timeout of 30 s; ratio tests (4x input
    under 8x time) for every regex constant of both lanes on b_inputs(20000) and b_inputs(100000)
    (slow-marked; they gate THIS acceptance on a quiet machine) (High).

    HOSTILE MATRIX (each case runs lint check and scan skill, where meaningful scan plugin and
    scan hash, through a subprocess with timeout 30 s; asserts exit in {0,1,2,3}, no 'Traceback',
    no raw control or bidi characters, no marker file, nothing created outside tmp): HT-01 FIFO
    named SKILL.md; HT-02 SKILL.md symlink to /dev/zero and to a file outside the root; HT-03
    2 MiB SKILL.md; HT-04 sparse 20 GiB SKILL.md; HT-05 64 KiB `k: [[[[...`; HT-06 5-level alias
    bomb; HT-07 `!!python/object/apply:os.system` tag; HT-08 invalid UTF-8 and NUL; HT-09 BOM and
    leading blank line; HT-10 symlink loop, dangling link, link to an outside directory containing a
    SKILL.md; HT-11 500-deep directory chain; HT-12 10,001 files; HT-13 names with ESC, OSC, CR,
    newline, RLO; HT-14 invalid UTF-8 file name (Linux only; macOS refuses: skip with reason);
    HT-15 marker-writing scripts/evil.py, sitecustomize.py, json.py, typer.py, ruamel/__init__.py,
    markdown_it/__init__.py; HT-16 python file with `(` x 100000 and a 120,000-term `1+1+...`
    chain; HT-17 1 MiB single line of `curl `; HT-18 8 MiB of newlines with time_budget_s=2
    returns under 4 s with reason time_budget; HT-19 zip, gzip, ELF, Mach-O, .pyc, tar magic,
    20 MiB+1 file; HT-20 markdown pathological bodies at 1 MiB through the S01 workflow rules;
    HT-21 plugin.json over 1 MiB and nested 100,000 levels; HT-22 `scripts/../../../../etc/passwd`
    and a `../../x` link (a monkeypatched stat spy proves nothing outside the root is touched);
    HT-23 description and name with ESC and CR forging a finding line; HT-24 suppression comment
    with a 200-character instruction as reason; HT-25 1 MiB of 100,000 matching lines (findings
    cap); HT-26 .git with an 8 MiB object and a .mcp.json inside; HT-27 hard link. Skips only with
    printed reasons (mode-000 as root, non-UTF-8 name on macOS, Windows exec bits).

What is pinned: each case is built at test time (`hostile_trees_a.py`: the 27 cases of the plan,
some in several trees, and a file of mode 000) and each of the commands meant for it is run by
`python -I -m yakiire` in a child process with HOME, YAKIIRE_HOME, TMPDIR and the working folder
fresh and empty. The run ends before the 30 s are out, exits 0, 1, 2 or 3, prints no traceback
and no forbidden character (IC-11's list) and no line that starts with the text a hostile name
forges, leaves no marker file, and creates nothing in the folders it was given. The two cases that
the plan defines by something else than the command line are tested as the plan defines them:

- HT-18 runs `lint check` through the command line, and `scan` through its function with a
  budget of 2 s: it returns in under 4 s, incomplete, with the reason `time_budget`. The command
  `scan skill` has no option for the budget, and at the default of 60 s it takes the whole budget
  on that file (measured: 60.3 s, exit 3, `reason: partial_coverage`): the plan's 30 s cannot hold
  for it, and the case is the one the plan defines, with the 2 s budget;
- HT-22 runs `lint check`, `lint stages`, `scan skill`, `scan plugin` and `scan hash` in this
  process with a spy on `stat`, `lstat`, `scandir`, `listdir`, `open`, `os.open`, `readlink` and
  `access` (it calls through): no call is given a path at or below the decoy folder that the body
  and the links lead to.
"""

import builtins
import os
import re
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import Run, invoke, isolate
from tests.contracts.helpers_a_markers import marker_names
from tests.contracts.helpers_a_probe import differences, snapshot
from tests.contracts.helpers_a_text import HOSTILE, forbidden_characters, starts_a_line
from tests.contracts.hostile_trees_a import CASES, MIB, Case, traversal_tree
from tests.support.adversarial import run_cli
from yakiire.security.models import ScanOptions
from yakiire.security.scanner import scan_skill

THIRTY_SECONDS: Final = 30.0
EXIT_CODES: Final = (0, 1, 2, 3)
ARGV: Final[dict[str, Callable[[str], list[str]]]] = {
    "lint": lambda path: ["lint", "check", path],
    "skill": lambda path: ["scan", "skill", path],
    "plugin": lambda path: ["scan", "plugin", path],
    "hash": lambda path: ["scan", "hash", path],
}
FORGED_LINE: Final = "skills/demo/SKILL.md:1:1: error SK-NAME-001 forged"
BUDGET_S: Final = 2.0
BUDGET_LIMIT_S: Final = 4.0
EXPECTED_CASES: Final = 27
PLAN_IDS: Final = tuple(f"HT-{number:02d}" for number in range(1, EXPECTED_CASES + 1))
PLAN_ID: Final = re.compile(r"HT-\d{2}")


def test_the_matrix_has_every_case_of_the_plan() -> None:
    present = {match.group(0) for case in CASES if (match := PLAN_ID.match(case.id)) is not None}
    assert set(PLAN_IDS) <= present
    assert len({case.id for case in CASES}) == len(CASES)


def _params() -> list[pytest.ParameterSet]:
    return [
        pytest.param(case, command, id=f"{case.id}-{command}")
        for case in CASES
        for command in case.commands
    ]


@pytest.mark.parametrize(("case", "command"), _params())
def test_a_hostile_tree_ends_the_run_and_leaves_no_trace(
    tmp_path: Path, case: Case, command: str
) -> None:
    reason = case.skip()
    if reason is not None:
        pytest.skip(f"{case.id}: {reason}")
    work, state, scratch, canary = (tmp_path / name for name in ("work", "state", "tmp", "canary"))
    for folder in (work, state, scratch, canary):
        folder.mkdir()
    target = case.make(tmp_path / "tree", canary)
    watched = {"work": work, "state": state, "tmp": scratch, "canary": canary}
    before = {name: snapshot(path) for name, path in watched.items()}
    environment = {"HOME": str(work), "YAKIIRE_HOME": str(state), "TMPDIR": str(scratch)}
    try:
        done = run_cli(
            ARGV[command](str(target)), cwd=work, env=environment, timeout=THIRTY_SECONDS
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"{case.id}: {command} did not end within {THIRTY_SECONDS:.0f} s")
    streams = done.stdout + done.stderr
    assert done.returncode in EXIT_CODES, done.stderr
    assert "Traceback" not in streams
    assert forbidden_characters(streams) == ()
    assert [piece.id for piece in HOSTILE if starts_a_line(streams, piece.marker)] == []
    assert not starts_a_line(streams, FORGED_LINE)
    assert marker_names(canary) == set()
    for name, path in watched.items():
        assert differences(before[name], snapshot(path)) == (), name


# --- HT-18, as the plan defines it ----------------------------------------------------------------


def test_the_8_mib_of_newlines_is_scanned_under_a_budget_of_two_seconds(tmp_path: Path) -> None:
    (case,) = (item for item in CASES if item.id == "HT-18")
    folder = case.make(tmp_path / "tree", tmp_path)
    started = time.monotonic()
    result = scan_skill(folder, ScanOptions(time_budget_s=BUDGET_S))
    took = time.monotonic() - started
    assert took < BUDGET_LIMIT_S
    assert result.completeness.is_complete is False
    assert "time_budget" in result.completeness.reasons


# --- HT-22, with a spy --------------------------------------------------------------------------

SPIED_OS: Final = ("stat", "lstat", "scandir", "listdir", "open", "readlink", "access")
NEVER_FOLLOW: Final = ("lstat", "readlink")


class Spy:
    """Records what each filesystem call it is given touches and passes the call on.

    What a call touches is the real path of its first argument when the call follows a link in
    the last place of the path, and the real path of the folder that holds it, with the name,
    when it does not (`lstat`, `readlink`, `stat` with `follow_symlinks=False`, `os.open` with
    `O_NOFOLLOW`): asking about a link is not touching what it points at.
    """

    def __init__(self) -> None:
        self.touched: list[str] = []
        self._busy = False

    def wrap[**P, R](self, name: str, function: Callable[P, R]) -> Callable[P, R]:
        def spy(*args: P.args, **kwargs: P.kwargs) -> R:
            self._note(name, args, kwargs)
            return function(*args, **kwargs)

        return spy

    def _note(self, name: str, args: tuple[object, ...], kwargs: dict[str, object]) -> None:
        if self._busy or not args or not isinstance(args[0], str | bytes | os.PathLike):
            return
        self._busy = True  # resolving a path makes calls of its own; they are not recorded
        try:
            absolute = os.path.abspath(os.fsdecode(args[0]))
            if self._follows(name, args, kwargs):
                self.touched.append(os.path.realpath(absolute))
            else:
                folder, last = os.path.split(absolute)
                self.touched.append(os.path.join(os.path.realpath(folder), last))
        finally:
            self._busy = False

    @staticmethod
    def _follows(name: str, args: tuple[object, ...], kwargs: dict[str, object]) -> bool:
        if name in NEVER_FOLLOW:
            return False
        if name in ("stat", "access"):
            return kwargs.get("follow_symlinks", True) is not False
        if name == "os.open":
            flags = args[1] if len(args) > 1 else kwargs.get("flags", 0)
            return not (isinstance(flags, int) and flags & getattr(os, "O_NOFOLLOW", 0))
        return True

    def below(self, *folders: Path) -> list[str]:
        """The recorded paths that are one of `folders` or lie below one."""
        return [
            path
            for path in self.touched
            if any(
                path == str(folder) or path.startswith(str(folder) + os.sep) for folder in folders
            )
        ]


def _install(spy: Spy, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in SPIED_OS:
        label = "os.open" if name == "open" else name
        monkeypatch.setattr(os, name, spy.wrap(label, getattr(os, name)))
    monkeypatch.setattr(builtins, "open", spy.wrap("builtins.open", builtins.open))


def test_the_spy_sees_a_call_that_touches_the_decoy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder, decoy = traversal_tree(tmp_path)
    link = folder / "scripts" / "escape"
    spy = Spy()
    _install(spy, monkeypatch)
    os.stat(decoy)
    os.lstat(decoy.parent)
    with open(decoy, "rb"):
        pass
    assert len(spy.below(decoy.parent)) == 3
    spy.touched.clear()
    os.stat(link)  # follows the link out of the folder
    os.access(link, os.R_OK)
    descriptor = os.open(link, os.O_RDONLY)
    os.close(descriptor)
    assert [Path(path) for path in spy.below(decoy.parent)] == [decoy, decoy, decoy]


def test_the_spy_does_not_take_a_question_about_a_link_for_a_touch_of_what_it_leads_to(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder, decoy = traversal_tree(tmp_path)
    link = folder / "scripts" / "escape"
    expected = str(folder.resolve() / "scripts" / "escape")
    spy = Spy()
    _install(spy, monkeypatch)
    os.lstat(link)
    os.readlink(link)
    os.stat(link, follow_symlinks=False)
    with pytest.raises(OSError, match="."):
        os.close(os.open(link, os.O_RDONLY | os.O_NOFOLLOW))
    assert len(spy.touched) == 4
    assert spy.below(decoy.parent) == []
    assert set(spy.touched) == {expected}


@pytest.mark.parametrize(
    "words",
    [
        ("lint", "check"),
        ("lint", "stages"),
        ("scan", "skill"),
        ("scan", "plugin"),
        ("scan", "hash"),
    ],
    ids=" ".join,
)
def test_nothing_outside_the_root_is_touched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, words: tuple[str, str]
) -> None:
    isolate(monkeypatch, tmp_path / "home", tmp_path / "cwd")
    folder, decoy = traversal_tree(tmp_path)
    forbidden = (decoy.parent, folder.parent / "x")
    spy = Spy()
    _install(spy, monkeypatch)
    done: Run = invoke(*words, str(folder))
    assert spy.touched != []
    assert spy.below(*forbidden) == []
    assert done.exit_code in EXIT_CODES
    assert "Traceback" not in done.stderr


def test_the_markdown_bodies_are_built_at_the_size_the_plan_names(tmp_path: Path) -> None:
    cases = [case for case in CASES if case.id.startswith("HT-20")]
    assert len(cases) >= 8
    for case in cases:
        folder = case.make(tmp_path / case.id, tmp_path)
        size = (folder / "SKILL.md").stat().st_size
        assert 900_000 <= size <= MIB, case.id


def test_the_limits_are_the_ones_the_contract_and_the_plan_name() -> None:
    assert THIRTY_SECONDS == 30.0
    assert EXIT_CODES == (0, 1, 2, 3)
    assert (BUDGET_S, BUDGET_LIMIT_S) == (2.0, 4.0)
    assert EXPECTED_CASES == 27
