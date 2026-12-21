"""S12 contract section 11: `run_skillspector` starts the scanner through `core.proc` only.

A real executable named `skillspector` (see `skillspector_support`) is put first on a test PATH, so
`core.proc.run` really starts it, and what the child saw is read back from the record it writes.
Pinned: the argument list with the real temporary paths; an environment of exactly PATH and the real
unchanged HOME (a canary variable and an AWS-style variable of the parent never arrive); a private
0700 working folder that is not the scanned tree and is gone afterwards on every path; exit 0 and 1
with a valid report are a verdict, any other exit status is `skillspector_exit_<n>` whatever the
report says (a signal counts as 128 plus its number); a timeout ends the child and its group; no
executable is `not_found`, a relative PATH folder is `refused`, a flood of output is
`output_too_large`, a missing target folder is `target_missing` and starts nothing; what the child
printed never reaches the verdict; and the module itself starts no process. The code under test is
imported inside the test bodies, so that each test fails on its own while it is absent.
"""

import ast
import dataclasses
import json
import os
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import pytest

if TYPE_CHECKING:
    from yakiire.security.extension import ExternalVerdict

# Helpers: a REAL executable named `skillspector` is written into a test folder. It has an
# absolute shebang (the child gets only PATH and HOME), records how it was started (argv, the
# NAMES of its environment variables, HOME, the working folder and its mode, its pid), prints a
# canary line to both outputs, then acts out one mode: write the given report and exit, sleep,
# flood standard output, end itself with SIGKILL, or put a symbolic link where the report goes.
# `core.proc` really starts it; nothing of the code under test is replaced. The report test
# module imports these helpers from here.

CANARY: Final = "child-output-canary-5e1d"
REPORT_LIMIT: Final = 2 * 1024 * 1024
# the interpreter of the stand-in adds these to its own environment on some systems
INTERPRETER_NAMES: Final = frozenset({"LC_CTYPE", "__CF_USER_TEXT_ENCODING"})
MISSING: Final = object()  # a value that means "leave this field out of the report"

_SCRIPT: Final = """#!@@PYTHON@@
import json
import os
import signal
import stat
import sys
import time

RECORD = @@RECORD@@
EXIT = @@EXIT@@
MODE = @@MODE@@
REPORT = @@REPORT@@
PAD_TO = @@PAD_TO@@
LINK_TO = @@LINK_TO@@
CANARY = @@CANARY@@

OUT = sys.argv[-1]
HERE = os.getcwd()
SEEN = {
    "argv": sys.argv,
    "env_names": sorted(os.environ),
    "home": os.environ.get("HOME"),
    "cwd": HERE,
    "cwd_mode": stat.S_IMODE(os.stat(HERE).st_mode),
    "pid": os.getpid(),
}
with open(RECORD, "w", encoding="utf-8") as handle:
    json.dump(SEEN, handle)
sys.stderr.write(CANARY + "\\n")
sys.stderr.flush()
sys.stdout.write(CANARY + "\\n")
sys.stdout.flush()
if MODE == "sleep":
    time.sleep(120)
if MODE == "flood":
    while True:
        sys.stdout.write("x" * 65536)
        sys.stdout.flush()
if MODE == "kill":
    os.kill(os.getpid(), signal.SIGKILL)
if MODE == "symlink":
    os.symlink(LINK_TO, OUT)
elif REPORT is not None:
    with open(OUT, "wb") as handle:
        handle.write(REPORT)
        if PAD_TO is not None:
            handle.write(b" " * (PAD_TO - len(REPORT)))
sys.exit(EXIT)
"""


@dataclass(frozen=True)
class Fake:
    """The installed stand-in: the folder to put on PATH, its record file and a home folder."""

    bin_dir: Path
    record: Path
    home: Path

    @property
    def environ(self) -> dict[str, str]:
        return {"PATH": str(self.bin_dir), "HOME": str(self.home)}

    @property
    def ran(self) -> bool:
        return self.record.exists()

    def seen(self) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads(self.record.read_text(encoding="utf-8"))
        return loaded


def make_target(tmp_path: Path) -> Path:
    target = tmp_path / "skill"
    target.mkdir()
    (target / "SKILL.md").write_text("# a skill\n", encoding="utf-8")
    return target


def install(
    tmp_path: Path,
    *,
    report: bytes | Mapping[str, object] | None = None,
    exit_code: int = 0,
    mode: str = "report",
    pad_to: int | None = None,
    link_to: Path | None = None,
) -> Fake:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    record = tmp_path / "record.json"
    body = json.dumps(report).encode("utf-8") if isinstance(report, Mapping) else report
    source = (
        _SCRIPT.replace("@@PYTHON@@", sys.executable)
        .replace("@@RECORD@@", repr(str(record)))
        .replace("@@EXIT@@", repr(exit_code))
        .replace("@@MODE@@", repr(mode))
        .replace("@@REPORT@@", repr(body))
        .replace("@@PAD_TO@@", repr(pad_to))
        .replace("@@LINK_TO@@", repr(None if link_to is None else str(link_to)))
        .replace("@@CANARY@@", repr(CANARY))
    )
    script = bin_dir / "skillspector"
    script.write_text(source, encoding="utf-8")
    script.chmod(0o755)
    return Fake(bin_dir, record, home)


def run_with(
    fake: Fake,
    target: Path,
    *,
    environ: Mapping[str, str] | None = None,
    timeout_s: float = 30.0,
    max_output_bytes: int = 1_000_000,
) -> "ExternalVerdict":
    from yakiire.supplychain.skillspector import run_skillspector

    return run_skillspector(
        target,
        environ=fake.environ if environ is None else environ,
        timeout_s=timeout_s,
        max_output_bytes=max_output_bytes,
    )


def verdict_for(
    tmp_path: Path,
    report: bytes | Mapping[str, object] | None = None,
    *,
    exit_code: int = 0,
    mode: str = "report",
    pad_to: int | None = None,
    link_to: Path | None = None,
) -> "ExternalVerdict":
    target = make_target(tmp_path)
    fake = install(
        tmp_path, report=report, exit_code=exit_code, mode=mode, pad_to=pad_to, link_to=link_to
    )
    return run_with(fake, target)


def _kept(fields: Mapping[str, object]) -> dict[str, object]:
    return {name: value for name, value in fields.items() if value is not MISSING}


def issue(
    *,
    rule_id: object = "P1",
    severity: object = "HIGH",
    finding: object = "Prompt Injection",
    file: object = "SKILL.md",
    start_line: object = 3,
    with_location: bool = True,
) -> dict[str, object]:
    """One issue as SkillSpector writes it (PROBE-05): the rule is `id`, the place is `location`."""
    found: dict[str, object] = _kept({"id": rule_id, "severity": severity, "finding": finding})
    if with_location:
        found["location"] = _kept({"file": file, "start_line": start_line, "end_line": 3})
    return found


def good_report(
    *,
    recommendation: object = "SAFE",
    score: object = 0,
    severity: object = "LOW",
    version: object = "2.13.1",
    issues: object = (),
    successful: object = True,
    complete: object = True,
    llm_requested: object = False,
) -> dict[str, object]:
    """A report that passes every check; each argument can be changed or left out with MISSING."""
    listed = (
        list(issues) if isinstance(issues, Sequence) and not isinstance(issues, str) else issues
    )
    return _kept(
        {
            "skill": {"name": "t", "source": "x", "scanned_at": "2026-12-20T00:00:00Z"},
            "risk_assessment": _kept(
                {
                    "score": score,
                    "severity": severity,
                    "recommendation": recommendation,
                    "max_issue_severity": "HIGH",
                }
            ),
            "issues": listed,
            "metadata": _kept({"skillspector_version": version, "llm_requested": llm_requested}),
            "execution_successful": successful,
            "analysis_completeness": _kept({"is_complete": complete, "status": "complete"}),
        }
    )


MODULE = Path(__file__).resolve().parents[2] / "src" / "yakiire" / "supplychain" / "skillspector.py"
FIXED_FLAGS = ["--no-llm", "--format", "json", "--fail-on-incomplete", "--output"]
SHORT_TIMEOUT_S = 1.5
SMALL_OUTPUT_BYTES = 2048
GONE_WAIT_S = 5.0
SIGKILL_EXIT = 137
FILLER = "filler-value"
AWS_STYLE_NAME = "AWS_" + "SESSION_" + "TOKEN"  # assembled: it is only a name for a canary


def _gone(pid: int) -> bool:
    deadline = time.monotonic() + GONE_WAIT_S
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def test_the_child_gets_the_pinned_argv_a_clean_environment_and_a_private_folder(
    tmp_path: Path,
) -> None:
    target = make_target(tmp_path)
    fake = install(tmp_path, report=good_report())
    environ = {**fake.environ, "YAKIIRE_TEST_CANARY": FILLER, AWS_STYLE_NAME: FILLER}
    verdict = run_with(fake, target, environ=environ)
    assert verdict.status == "ok"
    seen = fake.seen()
    argv = seen["argv"]
    assert Path(argv[0]).name == "skillspector"
    assert argv[1:-1] == ["scan", str(target), *FIXED_FLAGS]
    report_path = Path(argv[-1])
    assert report_path.name == "report.json"
    assert os.path.realpath(report_path.parent) == os.path.realpath(seen["cwd"])
    names = set(seen["env_names"])
    assert {"PATH", "HOME"} <= names
    assert "YAKIIRE_TEST_CANARY" not in names
    assert AWS_STYLE_NAME not in names
    assert names - {"PATH", "HOME"} <= INTERPRETER_NAMES
    assert seen["home"] == environ["HOME"]
    assert seen["home"] != seen["cwd"]
    assert seen["cwd_mode"] == 0o700
    cwd = os.path.realpath(seen["cwd"])
    scanned = os.path.realpath(target)
    assert cwd != scanned
    assert not cwd.startswith(scanned + os.sep)
    assert not os.path.exists(seen["cwd"])


def test_without_an_environ_argument_the_real_environment_is_the_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.skillspector import run_skillspector

    target = make_target(tmp_path)
    fake = install(tmp_path, report=good_report())
    monkeypatch.setenv("PATH", str(fake.bin_dir))
    monkeypatch.setenv("HOME", str(fake.home))
    monkeypatch.setenv("YAKIIRE_TEST_CANARY", FILLER)
    monkeypatch.setenv(AWS_STYLE_NAME, FILLER)
    verdict = run_skillspector(target)
    assert verdict.status == "ok"
    seen = fake.seen()
    assert seen["home"] == str(fake.home)
    assert "YAKIIRE_TEST_CANARY" not in seen["env_names"]
    assert AWS_STYLE_NAME not in seen["env_names"]


def test_a_relative_target_is_made_absolute_before_it_is_handed_over(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.skillspector import run_skillspector

    target = make_target(tmp_path)
    fake = install(tmp_path, report=good_report())
    monkeypatch.chdir(tmp_path)
    verdict = run_skillspector(Path("skill"), environ=fake.environ)
    assert verdict.status == "ok"
    assert fake.seen()["argv"][2] == str(target)


@pytest.mark.parametrize(
    ("exit_code", "recommendation"), [(0, "SAFE"), (0, "CAUTION"), (1, "DO_NOT_INSTALL")]
)
def test_exit_0_and_1_with_a_valid_report_are_a_verdict(
    tmp_path: Path, exit_code: int, recommendation: str
) -> None:
    target = make_target(tmp_path)
    fake = install(tmp_path, report=good_report(recommendation=recommendation), exit_code=exit_code)
    verdict = run_with(fake, target)
    assert (verdict.status, verdict.reason) == ("ok", None)
    assert (verdict.recommendation, verdict.exit) == (recommendation, exit_code)


@pytest.mark.parametrize("exit_code", [2, 3, 126, 127, 255])
def test_any_other_exit_status_is_a_failure_even_with_a_valid_report(
    tmp_path: Path, exit_code: int
) -> None:
    target = make_target(tmp_path)
    fake = install(tmp_path, report=good_report(), exit_code=exit_code)
    verdict = run_with(fake, target)
    assert (verdict.status, verdict.reason) == ("error", f"skillspector_exit_{exit_code}")
    assert verdict.recommendation is None


def test_a_child_ended_by_a_signal_is_shown_as_128_plus_the_signal(tmp_path: Path) -> None:
    target = make_target(tmp_path)
    fake = install(tmp_path, report=good_report(), mode="kill")
    verdict = run_with(fake, target)
    assert (verdict.status, verdict.reason) == ("error", f"skillspector_exit_{SIGKILL_EXIT}")


def test_a_child_that_sleeps_is_ended_on_time_with_its_whole_group(tmp_path: Path) -> None:
    target = make_target(tmp_path)
    fake = install(tmp_path, mode="sleep")
    started = time.monotonic()
    verdict = run_with(fake, target, timeout_s=SHORT_TIMEOUT_S)
    assert (verdict.status, verdict.reason) == ("error", "skillspector_timeout")
    assert time.monotonic() - started < SHORT_TIMEOUT_S + GONE_WAIT_S
    seen = fake.seen()
    assert _gone(seen["pid"])
    assert not os.path.exists(seen["cwd"])


def test_a_flood_of_output_is_ended_and_named(tmp_path: Path) -> None:
    target = make_target(tmp_path)
    fake = install(tmp_path, mode="flood")
    verdict = run_with(fake, target, max_output_bytes=SMALL_OUTPUT_BYTES)
    assert (verdict.status, verdict.reason) == ("error", "skillspector_output_too_large")
    seen = fake.seen()
    assert _gone(seen["pid"])
    assert not os.path.exists(seen["cwd"])


def test_no_executable_on_path_is_not_found(tmp_path: Path) -> None:
    from yakiire.supplychain.skillspector import run_skillspector

    target = make_target(tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    verdict = run_skillspector(target, environ={"PATH": str(empty), "HOME": str(tmp_path)})
    assert (verdict.status, verdict.reason) == ("error", "skillspector_not_found")


@pytest.mark.parametrize("folders", ["relative/dir", ".", ""])
def test_a_path_with_a_relative_folder_is_refused_and_starts_nothing(
    tmp_path: Path, folders: str
) -> None:
    target = make_target(tmp_path)
    fake = install(tmp_path, report=good_report())
    path = f"{folders}{os.pathsep}{fake.bin_dir}"
    verdict = run_with(fake, target, environ={"PATH": path, "HOME": str(fake.home)})
    assert (verdict.status, verdict.reason) == ("error", "skillspector_refused")
    assert not fake.ran


def test_an_environment_without_path_is_refused(tmp_path: Path) -> None:
    target = make_target(tmp_path)
    fake = install(tmp_path, report=good_report())
    verdict = run_with(fake, target, environ={"HOME": str(fake.home)})
    assert (verdict.status, verdict.reason) == ("error", "skillspector_refused")
    assert not fake.ran


@pytest.mark.parametrize("kind", ["missing", "a file"])
def test_a_target_that_is_not_a_folder_starts_nothing(tmp_path: Path, kind: str) -> None:
    fake = install(tmp_path, report=good_report())
    target = tmp_path / "nope"
    if kind == "a file":
        target.write_text("x", encoding="utf-8")
    verdict = run_with(fake, target)
    assert (verdict.status, verdict.reason) == ("error", "skillspector_target_missing")
    assert not fake.ran


@pytest.mark.parametrize("exit_code", [0, 1, 2, 127], ids=["exit0", "exit1", "exit2", "exit127"])
def test_nothing_the_child_printed_reaches_the_verdict(tmp_path: Path, exit_code: int) -> None:
    target = make_target(tmp_path)
    fake = install(tmp_path, report=good_report(), exit_code=exit_code)
    verdict = run_with(fake, target)
    shown = repr(verdict) + repr(dataclasses.asdict(verdict))
    assert fake.ran
    assert CANARY not in shown


def test_nothing_the_child_printed_reaches_the_verdict_of_a_bad_report(tmp_path: Path) -> None:
    target = make_target(tmp_path)
    fake = install(tmp_path, report=b"{not json")
    verdict = run_with(fake, target)
    assert verdict.reason == "skillspector_report_invalid"
    assert CANARY not in repr(verdict)


@pytest.mark.parametrize(
    ("mode", "exit_code", "report"),
    [
        ("report", 0, good_report()),
        ("report", 1, good_report(recommendation="DO_NOT_INSTALL")),
        ("report", 2, good_report()),
        ("report", 0, b"{not json"),
        ("report", 0, good_report(complete=False)),
        ("report", 0, None),
        ("sleep", 0, None),
        ("flood", 0, None),
        ("kill", 0, None),
    ],
    ids=[
        "ok",
        "ok-exit1",
        "exit2",
        "bad-json",
        "incomplete",
        "no-report",
        "timeout",
        "flood",
        "kill",
    ],
)
def test_the_working_folder_is_removed_on_every_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    exit_code: int,
    report: bytes | dict[str, object] | None,
) -> None:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    target = make_target(tmp_path)
    fake = install(tmp_path, report=report, exit_code=exit_code, mode=mode)
    run_with(fake, target, timeout_s=SHORT_TIMEOUT_S, max_output_bytes=SMALL_OUTPUT_BYTES)
    assert fake.ran
    assert list(scratch.iterdir()) == []


@pytest.mark.parametrize("path_kind", ["empty folder", "relative folder", "no path"])
def test_the_working_folder_is_removed_when_nothing_could_be_started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path_kind: str
) -> None:
    from yakiire.supplychain.skillspector import run_skillspector

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    target = make_target(tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    environ = {
        "empty folder": {"PATH": str(empty), "HOME": str(tmp_path)},
        "relative folder": {"PATH": "relative", "HOME": str(tmp_path)},
        "no path": {"HOME": str(tmp_path)},
    }[path_kind]
    verdict = run_skillspector(target, environ=environ)
    assert verdict.status == "error"
    assert list(scratch.iterdir()) == []


def _names_used(tree: ast.AST) -> tuple[set[str], set[tuple[str, str]]]:
    imported: set[str] = set()
    attributes: set[tuple[str, str]] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            attributes.add((node.value.id, node.attr))
    return imported, attributes


def test_the_module_starts_a_process_only_through_core_proc_run() -> None:
    imported, attributes = _names_used(ast.parse(MODULE.read_text(encoding="utf-8")))
    assert "subprocess" not in imported
    assert "yakiire.core" in imported
    assert ("proc", "run") in attributes
    starters = (
        "system",
        "popen",
        "fork",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "posix_spawn",
        "posix_spawnp",
        "spawnv",
        "spawnve",
    )
    assert not attributes & {("os", name) for name in starters}
