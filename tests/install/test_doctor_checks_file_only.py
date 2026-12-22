"""The doctor checks of the module `install` open no database and write nothing.

Four independent pieces of evidence: the module source names no database, process or write call; a
patched `sqlite3.connect` is never reached; a before/after snapshot of the whole temp tree and the
write audit are unchanged; and a child process with an audit hook counts no `sqlite3` event and no
write event while the six checks run (the same child then makes one connect and one write to prove
the hook would have seen them).
"""

import ast
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import doctor_state as ds
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.support.paths import SRC
from yakiire.core.doctor import DoctorContext
from yakiire.install.doctor_checks import CHECK_IDS, run_checks

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

MODULE: Final = SRC / "yakiire" / "install" / "doctor_checks.py"
FORBIDDEN_MODULES: Final = (
    "sqlite3",
    "subprocess",
    "yakiire.install.observe",
    "yakiire.install.store",
    "yakiire.install.apply",
    "yakiire.install.fsjail",
    "yakiire.core.proc",
)
FORBIDDEN_CALLS: Final = frozenset(
    {
        "connect",
        "open_readonly",
        "observe_database",
        "open",
        "write_text",
        "write_bytes",
        "write_private",
        "write_private_file",
        "mkdir",
        "makedirs",
        "unlink",
        "rename",
        "replace",
        "remove",
        "rmdir",
        "chmod",
        "touch",
        "symlink",
        "home",
        "expanduser",
        "home_dir",
        "getcwd",
    }
)
CHILD_TIMEOUT_SECONDS: Final = 120

PROBE: Final = r"""
import json, os, sqlite3, sys
from pathlib import Path

real_connect = sqlite3.connect
counts = {"sqlite": 0, "writes": 0}
armed = False
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
WRITE_EVENTS = {
    "os.rename", "os.remove", "os.rmdir", "os.mkdir", "os.chmod", "os.chown", "os.truncate",
    "os.symlink", "os.link", "os.utime", "shutil.copyfile", "shutil.copymode", "shutil.copystat",
    "shutil.copytree", "shutil.move", "shutil.rmtree", "tempfile.mkstemp", "tempfile.mkdtemp",
}

def hook(event, args):
    if not armed:
        return
    root = str(args[0]).split(".")[0] if event == "import" else ""
    if event.startswith("sqlite3.") or root == "sqlite3":
        counts["sqlite"] += 1
    elif event == "open":
        mode = args[1] if isinstance(args[1], str) else ""
        flags = args[2] if isinstance(args[2], int) else 0
        if flags & WRITE_FLAGS or set(mode) & set("wax+"):
            counts["writes"] += 1
    elif event in WRITE_EVENTS:
        counts["writes"] += 1

def refuse(*args, **kwargs):
    raise AssertionError("sqlite3.connect was called by a check")

sys.addaudithook(hook)
sqlite3.connect = refuse

from yakiire.core.doctor import DoctorContext
from yakiire.install.doctor_checks import run_checks

armed = True
outcomes = run_checks(DoctorContext(home=Path(sys.argv[1])))
armed = False
checked = dict(counts)
armed = True
real_connect(":memory:").close()
open(sys.argv[2], "w").close()
armed = False
print(json.dumps({
    "checks": [item.check for item in outcomes],
    "statuses": [item.status.value for item in outcomes],
    "sqlite": checked["sqlite"],
    "writes": checked["writes"],
    "canary_sqlite": counts["sqlite"] - checked["sqlite"],
    "canary_writes": counts["writes"] - checked["writes"],
}))
"""

IMPORT_PROBE: Final = r"""
import json, sys
import yakiire.install.doctor_checks
heavy = ("sqlite3", "yakiire.install.observe", "yakiire.install.store", "yakiire.install.apply")
print(json.dumps(sorted(name for name in heavy if name in sys.modules)))
"""


def populate(world: TempWorld) -> None:
    """State files that make every check do its work: a match, a change, a note, a market."""
    targets = world.root / "targets"
    intact, intact_hash = ds.make_target(targets, "intact")
    changed, changed_hash = ds.make_target(targets, "changed")
    (changed / "SKILL.md").write_text("# edited\n", encoding="utf-8")
    rows = [
        ds.row(intact, intact_hash, skill_key="intact"),
        ds.row(changed, changed_hash, agent="codex", skill_key="changed"),
    ]
    ds.write_install_state(world.yakiire_home, rows, ["changed: agents disagree on the hash"])
    ds.write_installed_skills(world.yakiire_home, ["intact", "changed"])
    market = {"acme": ds.marketplace("2026-12-01T00:00:00Z", 60)}
    ds.write_sync_status(world.yakiire_home, market)


def snapshot(root: Path) -> dict[str, tuple[int, int, int]]:
    """Name, mode, size and modification time of everything below `root`."""
    seen: dict[str, tuple[int, int, int]] = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        seen[str(path.relative_to(root))] = (info.st_mode, info.st_size, info.st_mtime_ns)
    return seen


def test_the_module_source_names_no_database_process_or_write() -> None:
    source = MODULE.read_text(encoding="utf-8")
    assert "sqlite" not in source.lower()
    tree = ast.parse(source)
    imported: set[str] = set()
    called: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
            imported.update(f"{node.module}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Call):
            func = node.func
            called.add(func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", ""))
    assert not {name for name in imported if name.startswith(FORBIDDEN_MODULES)}
    assert not called & FORBIDDEN_CALLS


def test_the_module_never_reads_the_process_environment() -> None:
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    own = {
        ast.dump(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and node.attr == "environ"
    }
    assert own == {ast.dump(ast.Name(id="ctx", ctx=ast.Load()))}


def test_a_patched_connect_is_never_reached_and_nothing_changes(
    world: TempWorld, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    populate(world)
    reached: list[object] = []

    def refuse(*args: object, **kwargs: object) -> None:
        reached.append(args)
        raise AssertionError("sqlite3.connect was called by a check")

    monkeypatch.setattr(sqlite3, "connect", refuse)
    audited = write_audit.writes()
    before = snapshot(world.root)
    outcomes = run_checks(DoctorContext(home=world.yakiire_home))
    assert tuple(item.check for item in outcomes) == CHECK_IDS
    assert reached == []
    assert snapshot(world.root) == before
    assert write_audit.writes() == audited


def test_a_child_with_an_audit_hook_sees_no_sqlite_event_and_no_write(world: TempWorld) -> None:
    populate(world)
    canary = world.root / "canary"
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run(
        [sys.executable, "-c", PROBE, str(world.yakiire_home), str(canary)],
        cwd=SRC,
        env=env,
        capture_output=True,
        text=True,
        timeout=CHILD_TIMEOUT_SECONDS,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)
    assert result["checks"] == list(CHECK_IDS)
    assert result["sqlite"] == 0
    assert result["writes"] == 0
    assert result["canary_sqlite"] >= 1  # the hook does see a connect and a write
    assert result["canary_writes"] >= 1
    assert result["statuses"].count("pass") + result["statuses"].count("warn") >= 4


def test_importing_the_module_loads_no_database_or_engine_module() -> None:
    done = subprocess.run(
        [sys.executable, "-c", IMPORT_PROBE],
        cwd=SRC,
        capture_output=True,
        text=True,
        timeout=CHILD_TIMEOUT_SECONDS,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == []
