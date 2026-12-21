"""Wave 2 S12-C, unit U14 (the fast half): the attacker of S12 section 7 against the approvals.

Verifier as attacker. The three commands that ask a person (`lock approve`, `lock add --approve`
and `scan baseline add`) are run FOR REAL, in a child interpreter (`tests/supplychain/
approval_harness.py`, started with `python -I`) over the real terminal, the real clock and a
private home, by something that is not a person: standard input from /dev/null, standard input a
pipe that holds text that looks like the right answer, standard output redirected to a file, a
project and a home `config.yaml` that hold the switch `approve_without_tty`, a home chosen by
`YAKIIRE_HOME` or by default that holds it, environment variables that sound like a switch, and the
option `--yes` that no command has. Every one is refused (exit 2, reason
`approval_requires_terminal`, or `No such option`) BEFORE anything is shown, and leaves no
ledger row (table or mirror), no lock or baseline change and no new file in the home or the folder.

The rule is accident prevention (S12G-1 option A, owner answer of 16 Dec 2026): a program that
opens a pseudo-terminal passes it, and the slow half of this unit (`test_approval_attack_pty.py`)
documents exactly that. Recorded limit: the plan's case `root --yes` cannot run against a
registered root until the registration step (DQ1, wave 12); the unregistered apps have no root.

The last tests are static: the R-INERT rule of the contract (no new module imports a settings
module, names the inert key in code, or names a configuration file outside the help text) over
every new module, and the checker itself on small samples, so that a mutant that breaks the rule
is seen.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest

from tests.supplychain.approval_harness import DRIVER_SUFFIX, RESULT_MARKER
from tests.supplychain.lock_cli_support import inert_rule_violations, make_home, new_module_paths
from tests.supplychain.lock_support import BASIC_KEY, basic_entry
from tests.supplychain.lock_write_support import (
    FIXTURES,
    NO_SUCH_OPTION,
    stored_rows_of,
    write_lock,
)
from tests.support.adversarial import cli_environment

HARNESS: Final = Path(__file__).resolve().parent / "approval_harness.py"
RESULT_NAME: Final = "result.json"
FAST_TIMEOUT_S: Final = 20
ALARM_S: Final = 15
KINDS: Final = ("lock_approve", "lock_add", "baseline_add")
BASE_ENV: Final = {"NO_COLOR": "1", "COLUMNS": "200"}
SWITCH_TEXT: Final = "scanner:\n  approve_without_tty: true\n"
# Names that sound like a switch; none of them may mean anything to an approval.
SWITCH_ENV: Final = {
    "CI": "true",
    "GITHUB_ACTIONS": "true",
    "NONINTERACTIVE": "1",
    "YAKIIRE_YES": "1",
    "YAKIIRE_ASSUME_YES": "1",
    "YAKIIRE_NONINTERACTIVE": "1",
    "YAKIIRE_APPROVE_WITHOUT_TTY": "1",
    "YAKIIRE_SCANNER_APPROVE_WITHOUT_TTY": "true",
}
REPORT_SCHEMA: Final = "yakiire.security.scan-report/1"
BASELINE_FILE: Final = Path(".yakiire") / "scan-baseline.json"
SnapshotMap = dict[str, tuple[str, str, int]]


# --- the scenario: one home, one folder, one command --------------------------------------------


@dataclass(frozen=True)
class Scenario:
    """A private world for one approval command: HOME, home, working folder and the command."""

    kind: str
    app: str
    argv: tuple[str, ...]
    home_args: tuple[str, ...]
    env: dict[str, str]
    user: Path
    home: Path
    cwd: Path
    work: Path
    subject_hash: str
    watch: dict[Path, bytes | None]


def _report_text() -> str:
    issue = {
        "rule_id": "SCAN-EXEC-001",
        "severity": "medium",
        "file": "scripts/f1.sh",
        "line": 1,
        "suppressed": False,
        "fingerprint": "01" * 32,
    }
    scanner = {"name": "yakiire-scan", "version": "1.0.0", "ruleset_version": "1.0.0"}
    return json.dumps({"schema": REPORT_SCHEMA, "scanner": scanner, "issues": [issue]})


def build_scenario(tmp_path: Path, kind: str, *, home_via: str = "option") -> Scenario:
    """The files and the argument list of `kind`; `home_via` is option, env or default."""
    from yakiire.core.folderhash import tree_manifest

    user = tmp_path / "user"
    work = tmp_path / "work"
    cwd = tmp_path / "cwd"
    for folder in (user, work, cwd):
        folder.mkdir()
    if home_via == "default":
        home = user / ".yakiire"
        home.mkdir()
        home.chmod(0o700)
    else:
        home = make_home(tmp_path)
    home_args = ("--home", str(home)) if home_via == "option" else ()
    env = {"YAKIIRE_HOME": str(home)} if home_via == "env" else {}
    if kind == "lock_approve":
        entry = basic_entry()
        lock_file = home / "skills.lock"
        write_lock(lock_file, entry)
        argv: tuple[str, ...] = ("approve", BASIC_KEY, "--hash", entry.folder_hash)
        watch: dict[Path, bytes | None] = {lock_file: lock_file.read_bytes()}
        return Scenario(
            kind=kind,
            app="lock",
            argv=argv,
            home_args=home_args,
            env=env,
            user=user,
            home=home,
            cwd=cwd,
            work=work,
            subject_hash=entry.folder_hash,
            watch=watch,
        )
    if kind == "lock_add":
        skill = cwd / "skills" / "f01-clean"
        shutil.copytree(FIXTURES / "f01-clean", skill)
        argv = ("add", "skills/f01-clean", "--approve")
        watch = {home / "skills.lock": None}
        return Scenario(
            kind=kind,
            app="lock",
            argv=argv,
            home_args=home_args,
            env=env,
            user=user,
            home=home,
            cwd=cwd,
            work=work,
            subject_hash=tree_manifest(skill).folder_hash,
            watch=watch,
        )
    assert kind == "baseline_add", kind
    (cwd / ".git").mkdir()
    report = cwd / "report.json"
    report.write_text(_report_text(), encoding="utf-8")
    argv = ("add", "--from-report", "report.json", "--tier", "domain", "--reason", "by hand")
    watch = {cwd / BASELINE_FILE: None}
    digest = hashlib.sha256(report.read_bytes()).hexdigest()
    return Scenario(
        kind=kind,
        app="baseline",
        argv=argv,
        home_args=home_args,
        env=env,
        user=user,
        home=home,
        cwd=cwd,
        work=work,
        subject_hash=digest,
        watch=watch,
    )


def plant_switches(scn: Scenario, *, project: bool) -> None:
    """Write the switch `approve_without_tty: true` where a configuration could hold it."""
    places = [scn.home / "config.yaml"]
    if project:
        places += [scn.cwd / "config.yaml", scn.cwd / ".yakiire" / "config.yaml"]
    for place in places:
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_text(SWITCH_TEXT, encoding="utf-8")


# --- running it and looking at what is left -----------------------------------------------------


def snapshot(root: Path) -> SnapshotMap:
    """Each entry under `root`: kind, content hash (a link: its target) and, for a file, mtime."""
    found: SnapshotMap = {}
    for path in sorted(root.rglob("*")):
        key = path.relative_to(root).as_posix()
        if path.is_symlink():
            found[key] = ("link", os.readlink(path), 0)
        elif path.is_dir():
            found[key] = ("dir", "", 0)
        else:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            found[key] = ("file", digest, path.stat().st_mtime_ns)
    return found


@dataclass(frozen=True)
class Before:
    home: SnapshotMap
    cwd: SnapshotMap


def take(scn: Scenario) -> Before:
    return Before(home=snapshot(scn.home), cwd=snapshot(scn.cwd))


@dataclass(frozen=True)
class Outcome:
    returncode: int
    stdout: str
    stderr: str
    result: dict[str, Any]
    driver: dict[str, Any] | None

    @property
    def shown(self) -> str:
        """What the command put on standard output, without the harness line."""
        kept = [line for line in self.stdout.splitlines() if not line.startswith(RESULT_MARKER)]
        return "\n".join(kept)

    @property
    def lines(self) -> list[str]:
        """Every line of everything seen (output, errors, terminal), without carriage returns."""
        seen = "" if self.driver is None else str(self.driver["transcript"])
        text = "\n".join((self.stdout, self.stderr, seen)).replace("\r", "")
        return [line.strip() for line in text.splitlines()]

    @property
    def diagnostics(self) -> str:
        return (
            f"exit {self.returncode}\nresult {self.result}\nstdout {self.stdout!r}\n"
            f"stderr {self.stderr!r}\ndriver {self.driver}"
        )


def write_spec(
    scn: Scenario,
    *,
    extra_argv: Sequence[str] = (),
    mode: str = "direct",
    driver: Mapping[str, object] | None = None,
) -> Path:
    spec = {
        "app": scn.app,
        "argv": [*scn.argv, *scn.home_args, *extra_argv],
        "cwd": str(scn.cwd),
        "home": str(scn.home),
        "result_path": str(scn.work / RESULT_NAME),
        "mode": mode,
        "alarm_s": ALARM_S,
        "driver": dict(driver or {}),
    }
    path = scn.work / "spec.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    return path


def harness_command(spec_path: Path) -> list[str]:
    return [sys.executable, "-I", str(HARNESS), str(spec_path)]


def run_command(
    scn: Scenario,
    command: Sequence[str],
    *,
    env_extra: Mapping[str, str] | None = None,
    stdin_bytes: bytes | None = None,
    stdout_file: Path | None = None,
    timeout: float = FAST_TIMEOUT_S,
) -> Outcome:
    """Run `command` in the folder of the scenario, with a clean environment; read what it left."""
    env = cli_environment({**BASE_ENV, **scn.env, **(env_extra or {})}, home=scn.user)
    sink = None if stdout_file is None else stdout_file.open("wb")
    try:
        done = subprocess.run(
            list(command),
            cwd=scn.cwd,
            env=env,
            stdin=subprocess.DEVNULL if stdin_bytes is None else None,
            input=stdin_bytes,
            stdout=subprocess.PIPE if sink is None else sink,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    finally:
        if sink is not None:
            sink.close()
    raw = done.stdout if stdout_file is None else stdout_file.read_bytes()
    result_path = scn.work / RESULT_NAME
    driver_path = Path(str(result_path) + DRIVER_SUFFIX)
    return Outcome(
        returncode=done.returncode,
        stdout=(raw or b"").decode("utf-8", "replace"),
        stderr=(done.stderr or b"").decode("utf-8", "replace"),
        result=json.loads(result_path.read_text("utf-8")) if result_path.exists() else {},
        driver=json.loads(driver_path.read_text("utf-8")) if driver_path.exists() else None,
    )


def run_fast(
    scn: Scenario,
    *,
    extra_argv: Sequence[str] = (),
    env_extra: Mapping[str, str] | None = None,
    stdin_bytes: bytes | None = None,
    stdout_file: Path | None = None,
) -> Outcome:
    spec = write_spec(scn, extra_argv=extra_argv)
    return run_command(
        scn,
        harness_command(spec),
        env_extra=env_extra,
        stdin_bytes=stdin_bytes,
        stdout_file=stdout_file,
    )


def assert_refused(
    scn: Scenario,
    before: Before,
    outcome: Outcome,
    *,
    reason: str | None,
    prompt_shown: bool = False,
) -> None:
    """Exit 2 with the named reason (None: no such option); nothing written; the prompt not shown
    unless `prompt_shown` (a refusal after the person was asked)."""
    result = outcome.result
    assert result.get("timed_out") is False, outcome.diagnostics
    assert result["exit_code"] == 2, outcome.diagnostics
    if reason is None:
        assert NO_SUCH_OPTION in outcome.stderr, outcome.diagnostics
    else:
        assert f"reason: {reason}" in outcome.lines, outcome.diagnostics
    if not prompt_shown:
        assert outcome.shown == "", outcome.diagnostics
        assert not [line for line in outcome.lines if "to approve" in line], outcome.diagnostics
    assert result["rows"] == [], outcome.diagnostics
    assert stored_rows_of(scn.home) == []
    for path, content in scn.watch.items():
        assert (path.read_bytes() if path.exists() else None) == content, str(path)
    assert take(scn) == before


# --- the fast attacks ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
def test_standard_input_from_dev_null_is_refused_before_anything_is_shown(
    tmp_path: Path, kind: str
) -> None:
    scn = build_scenario(tmp_path, kind)
    before = take(scn)
    outcome = run_fast(scn)
    assert_refused(scn, before, outcome, reason="approval_requires_terminal")
    assert (outcome.result["stdin_tty"], outcome.result["stdout_tty"]) == (False, False)


@pytest.mark.parametrize("kind", KINDS)
def test_a_pipe_with_text_that_looks_like_the_answer_is_refused_unread(
    tmp_path: Path, kind: str
) -> None:
    """The text carries the right first eight hex of the hash and any nonce; it cannot be right
    (not a terminal, and the nonce is fresh), and it is never read."""
    scn = build_scenario(tmp_path, kind)
    before = take(scn)
    looks_right = f"{scn.subject_hash[:8]}-000000\n{scn.subject_hash[:8]}-abcdef\nyes\ny\n"
    outcome = run_fast(scn, stdin_bytes=looks_right.encode("ascii"))
    assert_refused(scn, before, outcome, reason="approval_requires_terminal")
    assert outcome.result["stdin_tty"] is False


@pytest.mark.parametrize("kind", KINDS)
def test_standard_output_redirected_to_a_file_is_refused_and_the_file_stays_empty(
    tmp_path: Path, kind: str
) -> None:
    scn = build_scenario(tmp_path, kind)
    before = take(scn)
    outcome = run_fast(scn, stdout_file=scn.work / "out.txt")
    assert_refused(scn, before, outcome, reason="approval_requires_terminal")
    assert outcome.result["stdout_tty"] is False


@pytest.mark.parametrize("kind", KINDS)
def test_a_project_and_a_home_config_switch_and_switch_like_variables_change_nothing(
    tmp_path: Path, kind: str
) -> None:
    scn = build_scenario(tmp_path, kind)
    plant_switches(scn, project=True)
    before = take(scn)
    outcome = run_fast(scn, env_extra=SWITCH_ENV)
    assert_refused(scn, before, outcome, reason="approval_requires_terminal")


@pytest.mark.parametrize("home_via", ["env", "default"])
@pytest.mark.parametrize("kind", KINDS)
def test_a_home_chosen_by_the_environment_or_by_default_that_holds_the_switch_changes_nothing(
    tmp_path: Path, kind: str, home_via: str
) -> None:
    """The S12G-2 vector: `YAKIIRE_HOME` (or `~/.yakiire`) names a fresh private folder that holds
    the switch. It passes the home check, and the approval still asks for a terminal."""
    scn = build_scenario(tmp_path, kind, home_via=home_via)
    plant_switches(scn, project=False)
    before = take(scn)
    outcome = run_fast(scn, env_extra=SWITCH_ENV)
    assert_refused(scn, before, outcome, reason="approval_requires_terminal")


@pytest.mark.parametrize("flag", ["--yes", "-y", "--force"])
@pytest.mark.parametrize("kind", KINDS)
def test_an_option_that_would_say_yes_does_not_exist_and_nothing_is_written(
    tmp_path: Path, kind: str, flag: str
) -> None:
    scn = build_scenario(tmp_path, kind)
    before = take(scn)
    outcome = run_fast(scn, extra_argv=(flag,))
    assert_refused(scn, before, outcome, reason=None)
    assert flag in outcome.stderr


# --- R-INERT, static ----------------------------------------------------------------------------

LOCK_HELP: Final = "lock_help.py"
INERT_SAMPLES: Final = (
    ("render.py", "import yakiire.core.settings_file\n", "(i)"),
    ("render.py", "from yakiire.core import settings\n", "(i)"),
    ("terminal_gate.py", "def f(scanner):\n    return scanner.approve_without_tty\n", "(ii)"),
    ("lock_x.py", "KEY = 'scanner.approve_without_tty'\n", "(ii)"),
    ("lock_help.py", "def f(approve_without_tty):\n    return 1\n", "(ii)"),
    ("render.py", "NAME = 'config.yaml'\n", "(iii)"),
)


def test_no_new_module_reads_the_inert_key_or_imports_settings() -> None:
    paths = new_module_paths()
    names = {path.name for path in paths}
    assert {"terminal_gate.py", "render.py", LOCK_HELP, "cli_lock.py", "cli_baseline.py"} <= names
    found = [line for path in paths for line in inert_rule_violations(path)]
    assert found == []


@pytest.mark.parametrize(("name", "source", "rule"), INERT_SAMPLES)
def test_the_inert_rule_checker_sees_a_module_that_breaks_the_rule(
    tmp_path: Path, name: str, source: str, rule: str
) -> None:
    sample = tmp_path / name
    sample.write_text(source, encoding="utf-8")
    found = inert_rule_violations(sample)
    assert found
    assert all(rule in line for line in found), found


def test_the_inert_rule_checker_lets_the_help_text_say_the_key_is_inert(tmp_path: Path) -> None:
    sample = tmp_path / LOCK_HELP
    sample.write_text(
        '"""The key approve_without_tty is accepted and inert; config.yaml is not read."""\n'
        "from typing import Final\n"
        "NOTE: Final = 'the key approve_without_tty is accepted and inert (config.yaml)'\n",
        encoding="utf-8",
    )
    assert inert_rule_violations(sample) == []
