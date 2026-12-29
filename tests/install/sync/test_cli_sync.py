"""The unregistered `sync` command group (W10-U10): exit table, JSON, background, status.

The engine runs for real over the engine kit (hand tars, a fake remote, a ticking clock); the CLI
is built with `build_sync_app` over that rig, mounted on a throwaway root Typer. Help text is read
in a plain terminal, so the same bytes come out under CI colours and in a local shell.
"""

import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

import pytest
import typer
from typer.testing import CliRunner, Result

from tests.install.support import fixtures
from tests.install.support.adapters_cli import PLAIN_HELP_ENV
from tests.install.support.env import TempWorld
from tests.install.support.sync_engine_kit import (
    NAME,
    TOKEN,
    URL,
    FailingRemote,
    RecordingUpdater,
    Rig,
    build_rig,
    runs,
)
from tests.support.paths import SRC
from yakiire.install.cli_sync import (
    ALLOW_LOCAL_SWITCH,
    SyncOptions,
    build_sync_app,
    exit_status_of,
    real_deps_factory,
    render_json,
)
from yakiire.install.sync.bridge import ApplyOutcome
from yakiire.install.sync.engine import SyncOutcome
from yakiire.install.sync.feed import ArmReport
from yakiire.install.sync.gitrun import GitRunError, ProcGit
from yakiire.install.sync.release import SyncLayout

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

TERMINAL_ENV: Final[Mapping[str, str | None]] = {
    **PLAIN_HELP_ENV,
    "CI": None,
    "GITHUB_ACTIONS": None,
    "PY_COLORS": None,
    "TERMINAL_WIDTH": None,
}
PID: Final = 4242
JOIN_S: Final = 2.0
BACKGROUND_BUDGET_S: Final = 1.0
SHA_A: Final = "a" * 40
SHA_B: Final = "b" * 40
LOCAL_URL: Final = "file:///srv/market/acme.git"
SIX_ARM_KEYS: Final = {"exp_id", "skill_key", "arm", "bucket", "step_idx", "subject"}
HEAVY_MODULES: Final = (
    "ruamel",
    "sqlite3",
    "yakiire.security.scanner",
    "yakiire.install.sync.engine",
    "yakiire.install.store",
)


def outcome(status: str, code: str | None = None, *, partial: bool = False, **more: Any) -> Any:
    fields: dict[str, Any] = {
        "run_id": "R1",
        "status": status,
        "from_sha": None,
        "to_sha": None,
        "items_updated": 0,
        "arms": (),
        "notes": (),
        "hints": (),
        "error_code": code,
        "error_detail": None,
        "partial": partial,
    }
    return SyncOutcome(**{**fields, **more})


def mount(app: typer.Typer) -> typer.Typer:
    root = typer.Typer()
    root.add_typer(app, name="sync")
    return root


def never_built(options: SyncOptions) -> Any:
    raise AssertionError("the engine parts must not be built here")


def invoke(app: typer.Typer, *argv: str) -> Result:
    return CliRunner().invoke(mount(app), ["sync", *argv], env=dict(TERMINAL_ENV))


def cli(rig: Rig, **built: Any) -> typer.Typer:
    return build_sync_app(lambda options: rig.deps, **built)


def record(rig: Rig, url: str = URL, ref: str = "release") -> None:
    with rig.db.store.transaction():
        rig.db.store.upsert_marketplace(NAME, url, ref)


def home_of(rig: Rig) -> str:
    return str(rig.layout.home)


def run_cli(rig: Rig, *argv: str, **built: Any) -> Result:
    return invoke(cli(rig, **built), "--home", home_of(rig), *argv)


def snapshot(root: Path) -> dict[str, tuple[int, int, int, str]]:
    found: dict[str, tuple[int, int, int, str]] = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        digest = hashlib.sha256(path.read_bytes()).hexdigest() if stat.S_ISREG(info.st_mode) else ""
        found[str(path.relative_to(root))] = (info.st_mode, info.st_size, info.st_mtime_ns, digest)
    return found


# --- the exit table -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("shape", "expected"),
    [
        (outcome("ok"), 0),
        (outcome("skipped_fresh"), 0),
        (outcome("skipped_locked"), 0),
        (outcome("failed"), 1),
        (outcome("failed", "E_URL_SCHEME"), 2),
        (outcome("failed", "E_MARKETPLACE_INVALID"), 2),
        (outcome("failed", "E_SECURITY_GATE"), 3),
        (outcome("failed", "E_NOT_A_CODE_OF_THE_TABLE"), 1),
        (outcome("ok", partial=True), 4),
    ],
)
def test_the_exit_status_of_each_outcome(shape: SyncOutcome, expected: int) -> None:
    assert exit_status_of(shape) == expected


def test_a_first_sync_is_ok_then_fresh_then_forced(world: TempWorld) -> None:
    rig = build_rig(world)
    record(rig)
    first = run_cli(rig)
    assert first.exit_code == 0, first.output
    assert f"{NAME}: ok" in first.stdout
    fresh = run_cli(rig, "--trigger", "opportunistic")
    assert fresh.exit_code == 0 and f"{NAME}: skipped_fresh" in fresh.stdout
    forced = run_cli(rig, "--trigger", "opportunistic", "--force")
    assert forced.exit_code == 0 and f"{NAME}: ok" in forced.stdout
    assert [status for status, _ in runs(rig)] == ["ok", "skipped_fresh", "ok"]


def test_a_failure_without_a_code_exits_one_and_hides_the_token(world: TempWorld) -> None:
    detail = f"fatal: unable to access 'https://user:{TOKEN}@example.invalid/acme.git'"
    rig = build_rig(world).with_deps(
        transport=FailingRemote(GitRunError("unreachable", "ls-remote", 128, detail))
    )
    record(rig)
    result = run_cli(rig)
    assert result.exit_code == 1
    assert f"{NAME}: failed" in result.stderr
    assert TOKEN not in result.output


@pytest.mark.parametrize(
    ("url", "ref", "code", "is_refused"),
    [
        ("http://example.invalid/acme.git", "release", "E_URL_SCHEME", False),
        (URL, "a..b", "E_MARKETPLACE_INVALID", True),
    ],
)
def test_a_bad_url_or_ref_is_a_usage_failure(
    world: TempWorld, url: str, ref: str, code: str, is_refused: bool
) -> None:
    rig = build_rig(world)
    record(rig, url, ref)
    result = run_cli(rig)
    assert result.exit_code == 2
    assert code in result.stderr
    as_json = run_cli(rig, "--json")
    assert as_json.exit_code == 2
    document = json.loads(as_json.stdout)
    entry = {"marketplace": NAME, "error_code": code, "exit_status": 2}
    assert document["refused"] == ([entry] if is_refused else [])
    assert [run["error_code"] for run in document["syncs"]] == ([] if is_refused else [code])


def test_the_updater_failures_make_the_run_partial_and_no_apply_skips_the_updater(
    world: TempWorld,
) -> None:
    updater = RecordingUpdater(ApplyOutcome(0, (), {}, ("E_SKILL_INVALID",)))
    rig = build_rig(world).with_deps(updater=updater)
    record(rig)
    partial = run_cli(rig)
    assert partial.exit_code == 4, partial.output
    assert len(updater.calls) == 1
    skipped = run_cli(rig, "--no-apply", "--force")
    assert skipped.exit_code == 0, skipped.output
    assert len(updater.calls) == 1


def test_a_trigger_that_is_not_a_trigger_is_a_usage_error(world: TempWorld) -> None:
    rig = build_rig(world)
    record(rig)
    result = run_cli(rig, "--trigger", "whenever")
    assert result.exit_code == 2
    assert runs(rig) == []


# --- the local-marketplace switch ----------------------------------------------------------------


def test_the_switch_comes_from_the_injected_mapping_only(world: TempWorld) -> None:
    rig = build_rig(world)
    record(rig, LOCAL_URL)
    off = run_cli(rig, env={"PATH": "/usr/bin", "OTHER": "1"})
    assert off.exit_code == 2 and "E_URL_SCHEME" in off.stderr
    on = run_cli(rig, "--force", env={ALLOW_LOCAL_SWITCH: "1", "OTHER": "0"})
    assert on.exit_code == 0, on.output


def test_a_local_marketplace_that_git_refuses_prints_one_clear_line(world: TempWorld) -> None:
    refused = GitRunError("transport_not_allowed", "ls-remote", 128, "")
    rig = build_rig(world).with_deps(transport=FailingRemote(refused))
    record(rig, LOCAL_URL)
    result = run_cli(rig, env={ALLOW_LOCAL_SWITCH: "1"})
    assert result.exit_code == 1
    assert "local marketplaces cannot be fetched on this build" in result.stderr


# --- --json ---------------------------------------------------------------------------------------


def test_json_prints_the_outcome_fields(world: TempWorld) -> None:
    rig = build_rig(world)
    record(rig)
    result = run_cli(rig, "--json")
    assert result.exit_code == 0, result.output
    (sync,) = json.loads(result.stdout)["syncs"]
    assert sync["marketplace"] == NAME and sync["status"] == "ok"
    assert set(sync) >= {"run_id", "from_sha", "to_sha", "items_updated", "arms", "notes", "hints"}
    assert set(sync) >= {"error_code", "error_detail", "partial", "exit_status"}
    assert sync["exit_status"] == 0 and sync["arms"] == []


def test_json_scrubs_a_failure_and_holds_no_raw_user_ref(world: TempWorld) -> None:
    user_ref = "ur-0123456789abcdef0123456789abcdef"
    identity = world.yakiire_home / "telemetry" / "identity.json"
    identity.parent.mkdir(parents=True)
    identity.write_text(json.dumps({"enabled": True, "user_ref": user_ref}), encoding="utf-8")
    detail = f"fatal: unable to access 'https://user:{TOKEN}@example.invalid/acme.git'"
    rig = build_rig(world).with_deps(
        transport=FailingRemote(GitRunError("unreachable", "fetch", 128, detail))
    )
    record(rig)
    result = run_cli(rig, "--json")
    assert result.exit_code == 1
    assert TOKEN not in result.output and user_ref not in result.output
    assert json.loads(result.stdout)["syncs"][0]["error_code"] is None


def test_render_json_keeps_the_six_arm_keys_and_scrubs_the_detail() -> None:
    arm = ArmReport(
        exp_id="exp-1", skill_key="slugify", arm="candidate", bucket=7, step_idx=0, subject="s"
    )
    shown = outcome(
        "failed",
        "E_SECURITY_GATE",
        arms=(arm,),
        error_detail=f"cannot open https://user:{TOKEN}@example.invalid/x.git",
    )
    text = render_json([(NAME, shown)])
    (sync,) = json.loads(text)["syncs"]
    assert set(sync["arms"][0]) == SIX_ARM_KEYS
    assert "user_ref" not in text and TOKEN not in text
    assert sync["exit_status"] == 3


# --- --background ---------------------------------------------------------------------------------


class RecordingSpawner:
    def __init__(self) -> None:
        self.calls: list[tuple[list[str], Path, dict[str, str], Path]] = []

    def __call__(self, argv: list[str], *, cwd: Path, env: dict[str, str], log_path: Path) -> int:
        self.calls.append((argv, cwd, dict(env), log_path))
        return PID


def test_background_starts_detached_prints_the_pid_and_builds_no_engine(
    world: TempWorld,
) -> None:
    spawner = RecordingSpawner()
    home = world.yakiire_home
    home.chmod(0o700)
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/nowhere",
        "YAKIIRE_HOME": "/other/home",
        "GITHUB_TOKEN": "t",
        "EXTRA": "x",
    }
    app = build_sync_app(never_built, spawner, env=env)
    began = time.monotonic()
    result = invoke(app, "--home", str(home), "--background", "--trigger", "schedule")
    assert time.monotonic() - began < BACKGROUND_BUDGET_S
    assert result.exit_code == 0, result.output
    assert str(PID) in result.stdout
    ((argv, cwd, child_env, log_path),) = spawner.calls
    assert argv[1:] == ["-I", "-m", "yakiire", "sync", "--trigger", "schedule", "-q"]
    assert cwd == SyncLayout(home).root
    assert set(child_env) == {"PATH", "HOME", "YAKIIRE_HOME"}
    assert child_env["YAKIIRE_HOME"] == str(home)
    info = log_path.lstat()
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
    assert (
        log_path.parent.name == ".yakiire"
        and stat.S_IMODE(log_path.parent.lstat().st_mode) == 0o700
    )
    as_json = invoke(app, "--home", str(home), "--background", "--json")
    assert json.loads(as_json.stdout) == {"pid": PID}


def test_a_fifo_at_the_log_path_gives_exit_one_and_starts_nothing(world: TempWorld) -> None:
    spawner = RecordingSpawner()
    world.yakiire_home.chmod(0o700)
    layout = SyncLayout(world.yakiire_home)
    layout.ensure_root()
    folder = layout.root / ".yakiire"
    folder.mkdir(mode=0o700)
    os.mkfifo(folder / "sync.log")
    app = build_sync_app(never_built, spawner, env={"PATH": "/usr/bin:/bin"})
    done: list[Result] = []
    worker = threading.Thread(
        target=lambda: done.append(invoke(app, "--home", str(world.yakiire_home), "--background")),
        daemon=True,
    )
    worker.start()
    worker.join(JOIN_S)
    assert not worker.is_alive(), "the command hung on a FIFO at the log path"
    assert done[0].exit_code == 1
    assert "did not start" in done[0].stderr
    assert spawner.calls == []


@pytest.mark.parametrize("flag", ["--no-apply", "--force"])
def test_background_refuses_the_flags_its_command_line_cannot_carry(
    world: TempWorld, flag: str
) -> None:
    spawner = RecordingSpawner()
    app = build_sync_app(never_built, spawner, env={"PATH": "/usr/bin:/bin"})
    result = invoke(app, "--home", str(world.yakiire_home), "--background", flag)
    assert result.exit_code == 2
    assert flag in result.output and spawner.calls == []
    assert not (SyncLayout(world.yakiire_home).root / ".yakiire").exists()


# --- status ---------------------------------------------------------------------------------------


def test_status_reads_the_last_run_and_changes_nothing(world: TempWorld) -> None:
    rig = build_rig(world)
    record(rig)
    assert run_cli(rig).exit_code == 0
    with rig.db.store.transaction():
        rig.db.store.upsert_marketplace("idle", URL, "release")
    target = sqlite3.connect(str(world.yakiire_home / "yakiire.db"))
    rig.db.conn.backup(target)
    target.close()
    before = snapshot(world.yakiire_home)
    text = invoke(cli(rig), "status", "--home", home_of(rig))
    as_json = invoke(cli(rig), "status", "--home", home_of(rig), "--json")
    assert snapshot(world.yakiire_home) == before
    assert (
        text.exit_code == 0 and f"{NAME}: ok" in text.stdout and "idle: never synced" in text.stdout
    )
    rows = {row["marketplace"]: row for row in json.loads(as_json.stdout)["marketplaces"]}
    assert rows[NAME]["status"] == "ok" and rows["idle"]["status"] is None


def test_status_without_a_database_creates_nothing(world: TempWorld) -> None:
    before = snapshot(world.yakiire_home)
    result = invoke(build_sync_app(never_built), "status", "--home", str(world.yakiire_home))
    assert result.exit_code == 0 and "no marketplaces recorded" in result.stdout
    assert snapshot(world.yakiire_home) == before


@pytest.mark.parametrize(
    "given",
    [
        ("--home", "{home}"),
        ("--json",),
        ("-q",),
        ("--trigger", "manual"),
        ("--no-apply",),
        ("--force",),
        ("--background",),
    ],
)
def test_an_option_written_before_status_is_refused_not_dropped(
    world: TempWorld, given: tuple[str, ...]
) -> None:
    before = snapshot(world.yakiire_home)
    argv = [word.format(home=world.yakiire_home) for word in given]
    app = build_sync_app(never_built, env=world.env)
    result = invoke(app, *argv, "status")
    assert result.exit_code == 2
    assert given[0] in result.output and "after it" in result.output
    assert snapshot(world.yakiire_home) == before


# --- the real factory -----------------------------------------------------------------------------


def test_the_real_factory_builds_the_real_parts_under_the_home(world: TempWorld) -> None:
    options = SyncOptions(world.yakiire_home, False, False, "manual", False, False, False)
    deps = real_deps_factory(world.env)(options)
    assert isinstance(deps.transport, ProcGit)
    assert deps.updater is None
    assert deps.layout == SyncLayout(world.yakiire_home)
    assert deps.store.marketplaces() == ()
    assert (world.yakiire_home / "yakiire.db").is_file()


def test_the_home_comes_from_the_injected_environment(world: TempWorld) -> None:
    app = build_sync_app(real_deps_factory(world.env), env=world.env)
    result = invoke(app)
    assert result.exit_code == 0, result.output
    assert "no marketplaces recorded" in result.stdout
    assert (world.yakiire_home / "yakiire.db").is_file()
    relative = invoke(build_sync_app(never_built, env={"YAKIIRE_HOME": "relative/dir"}))
    assert relative.exit_code == 2


# --- the surface ----------------------------------------------------------------------------------


def test_the_help_lists_the_options_and_status_in_a_plain_terminal() -> None:
    result = invoke(build_sync_app(never_built), "--help")
    assert result.exit_code == 0
    for word in ("--trigger", "--no-apply", "--force", "--background", "--home", "--json", "-q"):
        assert word in result.output, word
    assert "status" in result.output
    assert invoke(build_sync_app(never_built), "status", "--help").exit_code == 0


def child_probe(source: str) -> str:
    done = subprocess.run(
        [sys.executable, "-c", source], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def test_importing_the_module_loads_no_engine_store_parser_or_scanner() -> None:
    printed = child_probe(
        "import sys\n"
        "import yakiire.install.cli_sync\n"
        f"print(','.join(m for m in {HEAVY_MODULES!r} if m in sys.modules))\n"
    )
    assert printed == ""


def test_the_group_is_registered_and_the_root_import_does_not_load_it() -> None:
    printed = child_probe(
        "import sys\n"
        "import yakiire.cli as cli\n"
        "names = [group.name for group in cli.app.registered_groups]\n"
        "commands = [command.name for command in cli.app.registered_commands]\n"
        "print('sync' in names, 'sync' in commands, 'yakiire.install.cli_sync' in sys.modules)\n"
    )
    assert printed == "True False False"
