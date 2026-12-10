"""What every hostile case is judged by, and the means to run one safely (A-2, IC-11, IC-14).

`Arena` is the set of folders of one test, all below its `tmp_path`: the folder the hostile tree is
built in, the working folder a command stands in, HOME, TMPDIR, a place for the files a hostile
tree must not reach (`outside`) and a place for the markers of planted programs. `run_in` runs the
command line in a child process (the module, with `-I`) and `run_console` runs the installed
console script; both end the child after 30 s (`TimeoutExpired`, a failure) and report the time.

`snapshot` lists every entry below a folder with what `lstat` says of it (mode, size, mtime, link
target) without opening anything, so a file that was created, rewritten, chmod-ed or re-linked
shows in `changed_paths`. `judge` says what a run must show: the exit code is one of the protocol,
no traceback and no raw control or bidi character (IC-11) on either stream, no `error: internal
error` line on stderr (a crash that exits in 2 is not a refusal), nothing printed that a file
outside the folder held, no forged line, and the statements the spec makes about that tree
(`Expect`): the exit codes and the rules of the report, completeness and its reasons, the coverage
of the lint check, the refused hash, a finding or a usage error, a time bound.
"""

import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Self

from tests.support.adversarial import CLI_TIMEOUT_S, CliResult, cli_environment, run_cli

ALLOWED_EXITS: Final = frozenset({0, 1, 2, 3})
TEXT_COMMANDS: Final = frozenset({"lint-text", "scan-text"})
TRACEBACK_MARK: Final = "Traceback (most recent call last)"
TERMINAL_COLUMNS: Final = "200"
DO_NOT_INSTALL: Final = "DO_NOT_INSTALL"
CONSOLE_SCRIPT: Final = "yakiire"
INTERNAL_ERROR_LINE: Final = re.compile(r"^error: internal error", re.MULTILINE)
_FORBIDDEN: Final = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]"
)


def forbidden_characters(text: str) -> tuple[str, ...]:
    """The characters of `text` that IC-11 keeps out of the output, as `U+XXXX`, each once."""
    return tuple(sorted({f"U+{ord(char):04X}" for char in _FORBIDDEN.findall(text)}))


# --- the folders of a test, and running a command in them ---------------------------------------


@dataclass(frozen=True, slots=True)
class Arena:
    """The folders of one hostile test, below `base` (resolved, so no link changes a name)."""

    base: Path
    tree: Path
    work: Path
    home: Path
    scratch: Path
    outside: Path
    markers: Path

    @classmethod
    def create(cls, base: Path) -> Self:
        resolved = base.resolve()
        folders = [resolved / name for name in ("work", "home", "scratch", "outside", "markers")]
        for folder in folders:
            folder.mkdir(parents=True)
        work, home, scratch, outside, markers = folders
        return cls(resolved, resolved / "demo", work, home, scratch, outside, markers)

    def env(self) -> dict[str, str]:
        """Every default place a command writes to points into the arena."""
        return {
            "HOME": str(self.home),
            "YAKIIRE_HOME": str(self.home / ".yakiire"),
            "TMPDIR": str(self.scratch),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "XDG_DATA_HOME": str(self.home / ".local" / "share"),
            "XDG_CACHE_HOME": str(self.home / ".cache"),
            "COLUMNS": TERMINAL_COLUMNS,
        }


@dataclass(frozen=True, slots=True)
class TimedRun:
    """A finished command: its arguments, what it printed and how long it took."""

    args: tuple[str, ...]
    result: CliResult
    seconds: float

    @property
    def code(self) -> int:
        return self.result.returncode

    @property
    def stdout(self) -> str:
        return self.result.stdout

    @property
    def stderr(self) -> str:
        return self.result.stderr

    @property
    def output(self) -> str:
        return f"{self.stdout}\n{self.stderr}"


def run_in(arena: Arena, args: Sequence[str], *, cwd: Path | None = None) -> TimedRun:
    """`python -I -m yakiire args` in a child that stands in `cwd` (default: the working folder)."""
    started = time.perf_counter()
    result = run_cli(args, cwd=cwd or arena.work, env=arena.env())
    return TimedRun(tuple(args), result, time.perf_counter() - started)


def console_script() -> Path | None:
    """The installed `yakiire` next to this interpreter, None when there is none."""
    script = Path(sys.executable).parent / CONSOLE_SCRIPT
    return script if script.is_file() else None


def run_console(arena: Arena, args: Sequence[str], *, cwd: Path) -> TimedRun:
    """The installed console script in a child that stands in `cwd`, the way a person starts it."""
    script = console_script()
    if script is None:
        raise FileNotFoundError(f"no {CONSOLE_SCRIPT} script next to {sys.executable}")
    started = time.perf_counter()
    done = subprocess.run(
        [str(script), *args],
        cwd=cwd,
        env=cli_environment(arena.env(), home=arena.home),
        capture_output=True,
        timeout=CLI_TIMEOUT_S,
        check=False,
    )
    result = CliResult(
        done.returncode,
        done.stdout.decode("utf-8", "replace"),
        done.stderr.decode("utf-8", "replace"),
    )
    return TimedRun(tuple(args), result, time.perf_counter() - started)


# --- what changed in a folder -------------------------------------------------------------------

type Signature = tuple[int, int, int, str]  # mode, size, mtime in ns, link target
UNLISTABLE: Final = "unlistable"


def _signature(entry: os.DirEntry[str]) -> Signature:
    info = entry.stat(follow_symlinks=False)
    target = os.readlink(entry.path) if entry.is_symlink() else ""
    return (info.st_mode, info.st_size, info.st_mtime_ns, target)


def snapshot(root: Path) -> dict[str, Signature]:
    """Every entry below `root` (not `root`), by path relative to it, with what `lstat` says; a
    link is not followed and nothing is opened. A folder that cannot be listed is recorded as
    such."""
    found: dict[str, Signature] = {}
    pending = [root]
    while pending:
        folder = pending.pop()
        try:
            with os.scandir(folder) as scan:
                entries = list(scan)
        except OSError as error:
            found[f"{folder.relative_to(root).as_posix()}/"] = (
                -1,
                error.errno or -1,
                0,
                UNLISTABLE,
            )
            continue
        for entry in entries:
            relative = Path(entry.path).relative_to(root).as_posix()
            try:
                found[relative] = _signature(entry)
                if entry.is_dir(follow_symlinks=False):
                    pending.append(Path(entry.path))
            except OSError as error:  # a path too long to stat, at the bottom of a deep chain
                found[relative] = (-1, error.errno or -1, 0, UNLISTABLE)
    return found


def changed_paths(
    before: Mapping[str, Signature], after: Mapping[str, Signature]
) -> tuple[str, ...]:
    """The paths that are in only one of the two snapshots or differ between them, sorted."""
    return tuple(
        sorted(path for path in set(before) | set(after) if before.get(path) != after.get(path))
    )


# --- what a run must show ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Expect:
    """What the spec fixes for one hostile tree beyond the protocol; every field defaults to
    "nothing fixed". Rule ids are those of the JSON reports (`SK-...` and `SCAN-...`)."""

    lint_exits: frozenset[int] = ALLOWED_EXITS
    scan_exits: frozenset[int] = ALLOWED_EXITS
    plugin_exits: frozenset[int] = ALLOWED_EXITS
    lint_rules: frozenset[str] = frozenset()
    lint_reasons: tuple[tuple[str, str], ...] = ()
    lint_absent: frozenset[str] = frozenset()
    scan_rules: frozenset[str] = frozenset()
    scan_absent: frozenset[str] = frozenset()
    scan_files: tuple[tuple[str, str], ...] = ()
    scan_counts: tuple[tuple[str, int], ...] = ()
    scan_reasons: tuple[str, ...] | None = None
    lint_coverage: str | None = None
    incomplete_scan: bool = False
    hash_refused: bool = False
    finding_or_usage: bool = False
    within_seconds: float | None = None
    forged_prefix: str | None = None
    shows: tuple[str, ...] = ()


def output_problems(run: TimedRun, allowed: frozenset[int] = ALLOWED_EXITS) -> list[str]:
    """The exit code, traceback and raw character problems of a run (IC-11, IC-16)."""
    problems: list[str] = []
    if run.code not in allowed:
        problems.append(f"exit code {run.code} is not one of {sorted(allowed)}")
    for name, text in (("stdout", run.stdout), ("stderr", run.stderr)):
        if TRACEBACK_MARK in text:
            problems.append(f"{name} holds a traceback")
        raw = forbidden_characters(text)
        if raw:
            problems.append(f"{name} holds raw {', '.join(raw)}")
    return problems


def judge(command: str, run: TimedRun, expect: Expect, canaries: Sequence[str] = ()) -> list[str]:
    """Everything wrong with `run` of `command` (`lint-text`, `lint-json`, `scan-text`,
    `scan-json`, `hash` or `plugin`), in words; empty when it is right."""
    problems = output_problems(run, _allowed(command, expect))
    problems += _crashed(run)
    problems += [
        f"the output holds {canary!r}, which a file outside the folder held"
        for canary in canaries
        if canary in run.output
    ]
    problems += _forged(run, expect.forged_prefix)
    problems += _shown(command, run, expect.shows)
    if expect.within_seconds is not None and run.seconds >= expect.within_seconds:
        problems.append(f"took {run.seconds:.1f} s, which is not under {expect.within_seconds} s")
    if command == "lint-json":
        problems += _lint_problems(run, expect)
    if command == "scan-json":
        problems += _scan_problems(run, expect)
    return problems


def _allowed(command: str, expect: Expect) -> frozenset[int]:
    if command.startswith("lint"):
        return expect.lint_exits
    if command.startswith("scan"):
        return expect.scan_exits
    if command == "plugin":
        return expect.plugin_exits
    return ALLOWED_EXITS


def _crashed(run: TimedRun) -> list[str]:
    """A command that says `error: internal error` on stderr crashed on the tree. The protocol
    lets it end in 2 and keeps the traceback off the screen (IC-09), so the exit code and the
    absence of a traceback cannot tell a crash from a refusal: the line does."""
    if INTERNAL_ERROR_LINE.search(run.stderr) is None:
        return []
    return ["stderr reports an internal error: the command crashed on this tree"]


def _forged(run: TimedRun, prefix: str | None) -> list[str]:
    if prefix is None:
        return []
    return [
        f"a line of {name} starts with the forged text {prefix!r}"
        for name, text in (("stdout", run.stdout), ("stderr", run.stderr))
        if any(line.lstrip().startswith(prefix) for line in text.splitlines())
    ]


def _shown(command: str, run: TimedRun, needles: Sequence[str]) -> list[str]:
    if command not in TEXT_COMMANDS or not needles or any(n in run.output for n in needles):
        return []
    return [f"none of the escaped names {list(needles)} is shown"]


def _document(run: TimedRun) -> tuple[dict[str, object] | None, list[str]]:
    """The JSON object a run printed; None with the reason, or with none when the run was a usage
    error that printed nothing."""
    if not run.stdout.strip():
        return None, ([] if run.code == 2 else ["stdout is empty although the exit code is not 2"])
    try:
        value = json.loads(run.stdout)
    except ValueError:
        return None, ["stdout is not JSON"]
    if not isinstance(value, dict):
        return None, ["stdout is JSON but not an object"]
    return value, []


def _objects(value: object) -> list[dict[str, object]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _at(document: Mapping[str, object], *keys: str) -> object:
    value: object = document
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def _lint_problems(run: TimedRun, expect: Expect) -> list[str]:
    document, problems = _document(run)
    wanted = bool(expect.lint_rules or expect.lint_reasons) or expect.lint_coverage is not None
    if document is None:
        return (
            [*problems, "no report to hold the wanted rules"]
            if wanted and not problems
            else problems
        )
    findings = [
        finding
        for result in _objects(document.get("skills"))
        for finding in _objects(result.get("findings"))
    ]
    ids = {str(finding.get("rule_id")) for finding in findings}
    coverage = document.get("coverage")
    if run.code == 0 and coverage != "complete":
        problems.append("the gate passed (exit 0) but the coverage is not complete")
    if expect.lint_coverage is not None and coverage != expect.lint_coverage:
        problems.append(f"the lint coverage is {coverage!r}, not {expect.lint_coverage!r}")
    problems += [f"lint reported no {rule}" for rule in sorted(expect.lint_rules - ids)]
    for rule, reason in expect.lint_reasons:
        if not any(f.get("rule_id") == rule and _reason(f) == reason for f in findings):
            problems.append(f"lint reported no {rule} with the reason {reason}")
    problems += [f"lint reported {rule}" for rule in sorted(expect.lint_absent & ids)]
    if expect.finding_or_usage and run.code != 2 and not findings:
        problems.append("neither a finding nor a usage error")
    return problems


def _reason(finding: Mapping[str, object]) -> object:
    return _at(finding, "data", "reason")


def _scan_problems(run: TimedRun, expect: Expect) -> list[str]:
    document, problems = _document(run)
    wanted = bool(expect.scan_rules or expect.scan_files or expect.scan_counts)
    wanted = wanted or expect.scan_reasons is not None
    if document is None:
        return (
            [*problems, "no report to hold the wanted rules"]
            if wanted and not problems
            else problems
        )
    complete = _at(document, "analysis_completeness", "is_complete")
    recommendation = _at(document, "risk_assessment", "recommendation")
    issues = _objects(document.get("issues"))
    problems += _verdict_problems(run.code, complete, recommendation)
    if expect.incomplete_scan and complete is not False:
        problems.append("the scan is complete although the tree cannot be read whole")
    problems += _reason_problems(_at(document, "analysis_completeness", "reasons"), expect)
    if expect.hash_refused and not _hash_refused(document):
        problems.append("the folder hash is not refused (a hash with no reason, or both)")
    ids = {str(issue.get("rule_id")) for issue in issues}
    problems += [f"scan reported no {rule}" for rule in sorted(expect.scan_rules - ids)]
    problems += [f"scan reported {rule}" for rule in sorted(expect.scan_absent & ids)]
    for rule, file in expect.scan_files:
        if not any(i.get("rule_id") == rule and i.get("file") == file for i in issues):
            problems.append(f"scan reported no {rule} for {file}")
    for rule, count in expect.scan_counts:
        found = sum(1 for issue in issues if issue.get("rule_id") == rule)
        if found != count:
            problems.append(f"scan reported {rule} {found} times, not {count}")
    if expect.finding_or_usage and run.code != 2 and not issues:
        problems.append("neither a finding nor a usage error")
    return problems


def _reason_problems(reasons: object, expect: Expect) -> list[str]:
    """The reasons the scan gives for not being complete, against the ones the case names: exactly
    those, in the order of the report (sorted), so that a tree that stays incomplete another way
    cannot stand in for them."""
    if expect.scan_reasons is None or reasons == list(expect.scan_reasons):
        return []
    return [f"the scan gives the reasons {reasons!r}, not {list(expect.scan_reasons)!r}"]


def _verdict_problems(code: int, complete: object, recommendation: object) -> list[str]:
    """The exit code against the report: 0 only for a complete scan below the failing band, 3
    only for an incomplete one, 1 only for the failing band (decision D8)."""
    problems: list[str] = []
    if code == 0 and (complete is not True or recommendation == DO_NOT_INSTALL):
        problems.append("exit 0 although the scan is incomplete or in the failing band")
    if code == 3 and complete is not False:
        problems.append("exit 3 although the scan is complete")
    if code == 1 and recommendation != DO_NOT_INSTALL:
        problems.append("exit 1 although the band is not DO_NOT_INSTALL")
    return problems


def _hash_refused(document: Mapping[str, object]) -> bool:
    return _at(document, "target", "folder_hash") is None and (
        _at(document, "target", "hash_refusal") is not None
    )
