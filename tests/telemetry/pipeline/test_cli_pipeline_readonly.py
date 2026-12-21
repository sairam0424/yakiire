"""S05 pipeline M3, unit U11b: the read commands change nothing (IC-12 style) and start nothing.

The read commands are `measures`, `leaders`, `prune --dry-run`, `doctor` and `dash build` (the last
reads the database and writes only into its own `--out`). Four pins, all run through the
unregistered apps and a fresh interpreter, never through a mock of the code under test:

* an EMPTY home (a folder that does not exist, and one that exists and is empty) is refused with
  exit 2 and an empty stdout, and the whole test root holds the same entries before and after: no
  database, no folder, no file, and no folder time moved (a file made and removed again shows).
  `doctor` is the exception by design: it reports on a home that has nothing, so only the
  "nothing is created" half is pinned for it;
* on a populated T5 home the database file is byte-identical, every file that was there keeps its
  bytes, mode and time, nothing disappears, and the only new names are `yakiire.db-wal` and
  `yakiire.db-shm` (SQLite's own side files of a read-only WAL open);
* no socket is opened: the sockets of the test process are forbidden through `cli_support`, and the
  child interpreter below records every `socket.*` audit event as well;
* no process is started: a child interpreter records `subprocess.Popen`, `os.system`, `os.exec*`,
  `os.spawn*` and `os.posix_spawn` through the audit hook while each command runs. The recorder
  is checked first against calls that raise right after the event fires, so a pass means absence
  and not a deaf hook.

No conftest and no guard module is imported (this module is outside the four judge-guard families).
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest
import typer
from typer.testing import Result

from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from yakiire.core.config import db_path
from yakiire.dash.cli import dash_app
from yakiire.telemetry.cli_pipeline import pipeline_app

EXIT_OK: Final[int] = 0
EXIT_FAILED: Final[int] = 1
EXIT_USAGE: Final[int] = 2
APPS: Final[dict[str, typer.Typer]] = {"pipeline": pipeline_app, "dash": dash_app}
SIDE_FILES: Final[frozenset[str]] = frozenset({"yakiire.db-wal", "yakiire.db-shm"})
#: The audit events that mean "a process is being started" (the event fires before the start).
#: `os.spawn` is raised by the Windows spawn calls only: on POSIX `os.spawn*` goes through
#: `os.fork` and `os.exec`, which are listed too, so the probe does not call it.
PROCESS_EVENTS: Final[tuple[str, ...]] = (
    "subprocess.Popen",
    "os.system",
    "os.exec",
    "os.spawn",
    "os.posix_spawn",
    "os.fork",
    "os.forkpty",
)
SOCKET_EVENT_PREFIX: Final[str] = "socket."
CHILD_TIMEOUT_SECONDS: Final[int] = 120
OLD_TIME_NS: Final[int] = 1_000_000_000_000_000_000

#: Runs one command of one app in a fresh interpreter and prints what the audit hook recorded.
CHILD_SCRIPT: Final[str] = """
import json
import sys

PROCESS_EVENTS = frozenset(json.loads(sys.argv[2]))
PREFIX = sys.argv[3]
events = []

def watch(event, args):
    if event in PROCESS_EVENTS or event.startswith(PREFIX):
        events.append(event)

sys.addaudithook(watch)
mode = sys.argv[1]
if mode == "probe":
    import os
    import socket
    import subprocess
    for start in (
        lambda: subprocess.Popen(["/nonexistent-probe-binary"]),
        lambda: os.execv("/nonexistent-probe-binary", ["probe"]),
        lambda: os.posix_spawn("/nonexistent-probe-binary", ["probe"], {}),
    ):
        try:
            start()
        except OSError:
            pass
    socket.socket().close()
    print(json.dumps({"exit": 0, "failure": None, "events": events}))
else:
    from typer.testing import CliRunner
    if mode == "pipeline":
        from yakiire.telemetry.cli_pipeline import pipeline_app as app
    else:
        from yakiire.dash.cli import dash_app as app
    result = CliRunner().invoke(app, sys.argv[4:])
    error = result.exception
    failure = None if error is None or isinstance(error, SystemExit) else type(error).__name__
    print(json.dumps({"exit": result.exit_code, "failure": failure, "events": events}))
"""


@dataclass(frozen=True)
class Case:
    """One read command: the app, its words (with `{home}` and `{out}` to fill) and the exits."""

    label: str
    app: str
    words: tuple[str, ...]
    populated_exits: tuple[int, ...] = (EXIT_OK,)

    @property
    def is_doctor(self) -> bool:
        return self.words[0] == "doctor"

    def argv(self, home: Path, out: Path) -> list[str]:
        return [word.format(home=home, out=out) for word in self.words]


CASES: Final[tuple[Case, ...]] = (
    Case("measures", "pipeline", ("measures", "alpha", "--home", "{home}")),
    Case("measures-json", "pipeline", ("measures", "alpha", "--json", "--home", "{home}")),
    Case("leaders", "pipeline", ("leaders", "--home", "{home}")),
    Case(
        "leaders-7d-json",
        "pipeline",
        ("leaders", "--by", "usage", "--days", "7", "--json", "--home", "{home}"),
    ),
    Case("prune-dry-run", "pipeline", ("prune", "--dry-run", "--home", "{home}")),
    Case("doctor", "pipeline", ("doctor", "--home", "{home}"), (EXIT_OK, EXIT_FAILED)),
    Case(
        "doctor-json", "pipeline", ("doctor", "--json", "--home", "{home}"), (EXIT_OK, EXIT_FAILED)
    ),
    Case("dash-build", "dash", ("build", "--out", "{out}", "--home", "{home}")),
)
CASE_IDS: Final[tuple[str, ...]] = tuple(case.label for case in CASES)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)


# --- snapshots ----------------------------------------------------------------------------------

Entry = tuple[str, int, int, str]  # kind, mode, mtime in ns (0 for a folder unless asked), digest


def _entry(path: Path, *, folder_times: bool) -> Entry:
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISLNK(info.st_mode):
        return ("link", mode, info.st_mtime_ns, os.readlink(path))
    if stat.S_ISDIR(info.st_mode):
        return ("folder", mode, info.st_mtime_ns if folder_times else 0, "")
    return ("file", mode, info.st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())


def snapshot(root: Path, *, folder_times: bool) -> dict[str, Entry]:
    """Every path at or below `root` (links not followed): kind, mode, time and digest."""
    if not root.exists() and not root.is_symlink():
        return {}
    found = {".": _entry(root, folder_times=folder_times)}
    for directory, folders, names in os.walk(root):
        for name in (*folders, *names):
            path = Path(directory, name)
            found[path.relative_to(root).as_posix()] = _entry(path, folder_times=folder_times)
    return found


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def invoke(case: Case, home: Path, out: Path) -> Result:
    return cs.runner.invoke(APPS[case.app], case.argv(home, out))


def assert_ran_cleanly(result: Result) -> None:
    """No exception other than the `Exit` of a command: a crash or a forbidden socket shows here."""
    error = result.exception
    assert error is None or isinstance(error, SystemExit), repr(error)


# --- the snapshot, the socket guard and the audit recorder are live -----------------------------


def test_the_snapshot_sees_a_file_made_and_removed_a_changed_byte_and_a_changed_mode(
    tmp_path: Path,
) -> None:
    folder = tmp_path / "watched"
    folder.mkdir()
    member = folder / "member"
    member.write_bytes(b"one")
    member.chmod(0o640)
    os.utime(folder, ns=(OLD_TIME_NS, OLD_TIME_NS))
    os.utime(member, ns=(OLD_TIME_NS, OLD_TIME_NS))
    start = snapshot(folder, folder_times=True)
    start_without_folder_times = snapshot(folder, folder_times=False)
    assert snapshot(folder, folder_times=True) == start
    visitor = folder / "visitor"
    visitor.write_bytes(b"x")
    visitor.unlink()
    assert snapshot(folder, folder_times=True) != start  # only the folder time moved
    assert snapshot(folder, folder_times=False) == start_without_folder_times
    os.utime(folder, ns=(OLD_TIME_NS, OLD_TIME_NS))
    assert snapshot(folder, folder_times=True) == start
    member.write_bytes(b"two")
    os.utime(member, ns=(OLD_TIME_NS, OLD_TIME_NS))
    assert snapshot(folder, folder_times=False)["member"] != start["member"]
    member.write_bytes(b"one")
    member.chmod(0o600)
    os.utime(member, ns=(OLD_TIME_NS, OLD_TIME_NS))
    assert snapshot(folder, folder_times=False)["member"][1] != start["member"][1]


def test_the_socket_guard_raises_when_a_lookup_or_a_connect_is_tried() -> None:
    with pytest.raises(AssertionError, match="network is forbidden"):
        socket.getaddrinfo("localhost", 80)
    with pytest.raises(AssertionError, match="network is forbidden"):
        socket.socket().connect(("127.0.0.1", 9))


def test_the_process_event_list_names_every_start_the_contract_lists() -> None:
    for event in ("subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn"):
        assert event in PROCESS_EVENTS


def run_child(root: Path, mode: str, *words: str) -> dict[str, Any]:
    """Run one command in a fresh interpreter under the audit hook; the parsed report."""
    environment = {
        "HOME": str(root / "no-home"),
        "CLAUDE_CONFIG_DIR": str(root / "no-config"),
        "PATH": os.environ.get("PATH", ""),
    }
    done = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            CHILD_SCRIPT,
            mode,
            json.dumps(list(PROCESS_EVENTS)),
            SOCKET_EVENT_PREFIX,
            *words,
        ],
        cwd=root,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
        timeout=CHILD_TIMEOUT_SECONDS,
    )
    assert done.returncode == 0, done.stderr
    report: dict[str, Any] = json.loads(done.stdout.splitlines()[-1])
    return report


def test_the_audit_recorder_sees_a_process_start_and_a_socket_when_one_is_tried(
    tmp_path: Path,
) -> None:
    report = run_child(tmp_path, "probe")
    events = set(report["events"])
    for event in ("subprocess.Popen", "os.exec", "os.posix_spawn"):
        assert event in events
    assert any(event.startswith(SOCKET_EVENT_PREFIX) for event in events)


# --- an empty home: refused, and nothing is made ------------------------------------------------


@pytest.mark.parametrize("state", ("missing", "empty"))
@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_an_empty_home_is_refused_and_creates_no_file_or_folder(
    tmp_path: Path, case: Case, state: str
) -> None:
    home = tmp_path / "state"
    if state == "empty":
        home.mkdir(mode=0o700)
    out = tmp_path / "site"
    before = snapshot(tmp_path, folder_times=True)
    result = invoke(case, home, out)
    assert_ran_cleanly(result)
    assert snapshot(tmp_path, folder_times=True) == before
    assert not out.exists()
    assert not db_path(home).exists()
    if case.is_doctor:
        assert result.exit_code in case.populated_exits
    else:
        assert result.exit_code == EXIT_USAGE
        assert result.stdout == ""
        assert result.stderr != ""


@pytest.mark.parametrize("state", ("missing", "empty"))
def test_the_home_named_by_the_environment_is_read_only_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    home = tmp_path / "env-state"
    if state == "empty":
        home.mkdir(mode=0o700)
    monkeypatch.setenv("YAKIIRE_HOME", str(home))
    before = snapshot(tmp_path, folder_times=True)
    for words in (["measures", "alpha"], ["leaders"], ["prune", "--dry-run"], ["doctor"]):
        result = cs.run(*words)
        assert_ran_cleanly(result)
        assert snapshot(tmp_path, folder_times=True) == before, words
    dash = cs.runner.invoke(dash_app, ["build", "--out", str(tmp_path / "site")])
    assert_ran_cleanly(dash)
    assert dash.exit_code == EXIT_USAGE
    assert snapshot(tmp_path, folder_times=True) == before


# --- a populated T5 home: the database is untouched ---------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_a_populated_home_keeps_its_database_bytes_and_gains_only_the_wal_side_files(
    tmp_path: Path, case: Case
) -> None:
    home = cs.t5_home(tmp_path)
    database = db_path(home)
    before = snapshot(home, folder_times=False)
    digest_before = digest(database)
    out = tmp_path / "site"
    result = invoke(case, home, out)
    assert_ran_cleanly(result)
    assert result.exit_code in case.populated_exits, result.stderr
    assert result.stdout != ""
    after = snapshot(home, folder_times=False)
    assert digest(database) == digest_before
    assert set(before) <= set(after), sorted(set(before) - set(after))
    assert set(after) - set(before) <= SIDE_FILES
    assert {name: after[name] for name in before} == before
    if case.app == "dash":
        assert out.is_dir()
        assert (out / "index.html").is_file()
    else:
        assert not out.exists()
    assert sorted(path.name for path in tmp_path.iterdir() if path != out) == ["state"]


# --- nothing starts a process or opens a socket -------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_a_command_starts_no_process_and_opens_no_socket_while_it_runs(
    tmp_path: Path, case: Case
) -> None:
    home = cs.t5_home(tmp_path)
    report = run_child(tmp_path, case.app, *case.argv(home, tmp_path / "site"))
    assert report["failure"] is None
    assert report["exit"] in case.populated_exits
    assert report["events"] == []


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_a_command_on_an_empty_home_starts_no_process_and_opens_no_socket_either(
    tmp_path: Path, case: Case
) -> None:
    report = run_child(tmp_path, case.app, *case.argv(tmp_path / "state", tmp_path / "site"))
    assert report["failure"] is None
    assert report["events"] == []
