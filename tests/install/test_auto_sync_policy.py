"""The opportunistic background sync (OD-W2-35 B): who may start it, when, and with what request.

Everything here runs against a recording `SyncSpawn` (or a recording stand-in for
`core.proc.spawn_detached`): no yakiire process is started by any test, and `proc_spawn` is never
called with its real default.
"""

import inspect
import json
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.cli_world import RecordingSpawn
from yakiire.core import proc
from yakiire.core.clock import parse_utc
from yakiire.install import auto_sync
from yakiire.install.auto_sync import (
    MAX_STATUS_BYTES,
    SYNC_CALLERS,
    SYNC_STATUS_NAME,
    company_auto_update,
    is_stale,
    maybe_spawn_sync,
    proc_spawn,
    read_last_ok_at,
    state_dir_of,
    sync_argv,
)
from yakiire.install.cli_deps import SyncSpawnRequest
from yakiire.install.layer_schema import LayerDoc, LayerKind
from yakiire.install.layers import EffectiveConfig, MarketplaceRef, McpConfig, SyncConfig
from yakiire.install.roots import Roots
from yakiire.install.state_file import StateFiles, SyncStatusInput, sync_status_document

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

INTERVAL: Final = 60
# What a hostile clone's merged configuration says: the policy must never read it.
DECOY_INTERVAL: Final = 100_000
STAMP: Final = "2026-12-22T10:00:00Z"
STAMP_S: Final = parse_utc(STAMP) / 1000
FRESH_NOW: Final = STAMP_S + INTERVAL * 60 - 1
EXACT_NOW: Final = STAMP_S + INTERVAL * 60
OTHER_KINDS: Final[tuple[LayerKind, ...]] = (
    "persona",
    "group",
    "repo",
    "dir",
    "user",
    "local",
    "env",
)
NOT_SYNC_COMMANDS: Final = (
    "plugin add",
    "skill add",
    "plugin remove",
    "skill remove",
    "remove",
    "list",
    "plugin list",
    "info",
    "show",
    "config show",
    "validate",
    "path",
    "persona",
    "persona set",
    "agent list",
    "agent detect",
    "agent",
    "doctor",
    "",
    "Install",
    " install",
    "install ",
    "agent  run",
    "agent run --no-exec",
    "installer",
    "sync now",
)
ENVIRON: Final = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "CLAUDE_CONFIG_DIR": "/agents/claude",
    "SECRET_TOKEN": "do-not-pass",
    "AWS_SECRET_ACCESS_KEY": "do-not-pass",
    "PYTHONPATH": "/evil",
    "HTTPS_PROXY": "http://proxy",
}
SYNC_ARGV: Final = (
    sys.executable,
    "-I",
    "-m",
    "yakiire",
    "sync",
    "--trigger",
    "opportunistic",
    "-q",
)


class Halt(BaseException):
    """What an exec double raises to stop a run: it must pass through the spawn guard."""


def layer(kind: LayerKind, value: object = True, *, set_flag: bool = True) -> LayerDoc:
    sync: Mapping[str, object] = {"auto_update": value} if set_flag else {}
    return LayerDoc(kind=kind, ref=f"{kind}-layer", sync=sync)


def interval_layer(minutes: int) -> LayerDoc:
    """The company layer that carries the interval (trusted layers only, review of 22 Dec)."""
    return LayerDoc(kind="company", ref="company-interval", sync={"interval_minutes": minutes})


def config(interval: int = INTERVAL, marketplace: str | None = "main") -> EffectiveConfig:
    return EffectiveConfig(
        group=None,
        personas=(),
        agents=(),
        plugins=(),
        skills=(),
        marketplace=MarketplaceRef(name=marketplace),
        sync=SyncConfig(interval_minutes=interval, auto_update=True),
        mcp=McpConfig(),
    )


def roots_in(base: Path, *, with_state: bool = True) -> Roots:
    home = base / "w9-sync" / "home"
    return Roots(
        home=home,
        state_home=(base / "w9-sync" / "yakiire") if with_state else None,
        cwd=home,
    )


def attempt(
    base: Path,
    command: str,
    docs: Sequence[LayerDoc],
    *,
    no_sync: bool = False,
    last_ok_at: str | None = None,
    now: float = EXACT_NOW,
    interval: int = INTERVAL,
    with_state: bool = True,
) -> tuple[bool, RecordingSpawn]:
    spawn = RecordingSpawn()
    started = maybe_spawn_sync(
        command,
        docs=[*docs, interval_layer(interval)],
        cfg=config(DECOY_INTERVAL),
        roots=roots_in(base, with_state=with_state),
        no_sync=no_sync,
        last_ok_at=last_ok_at,
        now=now,
        spawn=spawn,
        environ=ENVIRON,
    )
    return started, spawn


# --- the table ------------------------------------------------------------


def test_company_opt_in_on_install_starts_one_sync_with_the_exact_request(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    started, spawn = attempt(tmp_path, "install", [layer("company")], last_ok_at=STAMP)
    assert started is True
    assert len(spawn.requests) == 1
    request = spawn.requests[0]
    assert request.argv == SYNC_ARGV
    assert request.argv[1] == "-I"
    assert request.cwd == roots.home
    assert request.log_path == StateFiles(roots.state_home or tmp_path).state_dir / "sync.log"
    assert dict(request.env) == {
        "HOME": str(roots.home),
        "YAKIIRE_HOME": str(roots.state_home),
        "PATH": ENVIRON["PATH"],
        "LANG": ENVIRON["LANG"],
        "CLAUDE_CONFIG_DIR": ENVIRON["CLAUDE_CONFIG_DIR"],
    }


@pytest.mark.parametrize("command", sorted(SYNC_CALLERS))
def test_each_caller_of_the_rule_starts_a_sync(tmp_path: Path, command: str) -> None:
    started, spawn = attempt(tmp_path, command, [layer("company")])
    assert started is True
    assert len(spawn.requests) == 1


def test_the_callers_are_exactly_install_agent_run_and_sync() -> None:
    expected = frozenset({"install", "agent run", "sync"})
    assert expected == SYNC_CALLERS


@pytest.mark.parametrize("command", NOT_SYNC_COMMANDS)
def test_every_other_command_never_starts_a_sync(tmp_path: Path, command: str) -> None:
    started, spawn = attempt(tmp_path, command, [layer("company")])
    assert started is False
    assert spawn.requests == []


@pytest.mark.parametrize("kind", OTHER_KINDS)
def test_a_layer_that_is_not_the_company_layer_cannot_switch_the_sync_on(
    tmp_path: Path, kind: LayerKind
) -> None:
    assert config().sync.auto_update is True  # the folded default says yes: it is not the rule
    started, spawn = attempt(tmp_path, "install", [layer(kind, True)])
    assert started is False
    assert spawn.requests == []


def test_no_layers_start_no_sync(tmp_path: Path) -> None:
    started, spawn = attempt(tmp_path, "install", [])
    assert (started, spawn.requests) == (False, [])


@pytest.mark.parametrize("value", [False, None, "true", "yes", 1, 1.0, [True]])
def test_only_the_boolean_true_of_a_company_layer_counts(tmp_path: Path, value: object) -> None:
    started, spawn = attempt(tmp_path, "install", [layer("company", value)])
    assert (started, spawn.requests) == (False, [])


def test_a_company_layer_that_did_not_set_the_field_starts_no_sync(tmp_path: Path) -> None:
    started, spawn = attempt(tmp_path, "install", [layer("company", set_flag=False)])
    assert (started, spawn.requests) == (False, [])


def test_the_company_layer_decides_whatever_the_other_layers_say(tmp_path: Path) -> None:
    docs_on = [layer("company", True), layer("user", False), layer("local", False)]
    docs_off = [layer("company", False), layer("user", True), layer("local", True)]
    assert attempt(tmp_path, "install", docs_on)[0] is True
    assert attempt(tmp_path, "install", docs_off)[0] is False
    assert company_auto_update(docs_on) is True
    assert company_auto_update(docs_off) is False


def test_no_sync_stops_the_sync_whatever_else_holds(tmp_path: Path) -> None:
    started, spawn = attempt(tmp_path, "install", [layer("company")], no_sync=True)
    assert (started, spawn.requests) == (False, [])


def test_a_marketplace_synced_inside_its_interval_is_left_alone(tmp_path: Path) -> None:
    started, spawn = attempt(
        tmp_path, "install", [layer("company")], last_ok_at=STAMP, now=FRESH_NOW
    )
    assert (started, spawn.requests) == (False, [])


@pytest.mark.parametrize("seconds_late", [0, 1, 3600])
def test_a_marketplace_at_or_past_its_interval_is_stale(tmp_path: Path, seconds_late: int) -> None:
    started, spawn = attempt(
        tmp_path, "install", [layer("company")], last_ok_at=STAMP, now=EXACT_NOW + seconds_late
    )
    assert started is True
    assert len(spawn.requests) == 1


def test_the_interval_is_the_one_of_the_company_layer(tmp_path: Path) -> None:
    assert (
        attempt(
            tmp_path,
            "install",
            [layer("company")],
            last_ok_at=STAMP,
            now=STAMP_S + 899,
            interval=15,
        )[0]
        is False
    )
    assert (
        attempt(
            tmp_path,
            "install",
            [layer("company")],
            last_ok_at=STAMP,
            now=STAMP_S + 900,
            interval=15,
        )[0]
        is True
    )


@pytest.mark.parametrize(
    "last_ok_at",
    [None, "", "yesterday", "2026-12-22T10:00:00", "2026-13-45T10:00:00Z", "9999-99-99", "\x00Z"],
)
def test_never_synced_or_unreadable_time_counts_as_never_synced(
    tmp_path: Path, last_ok_at: str | None
) -> None:
    assert is_stale(last_ok_at, INTERVAL, STAMP_S) is True
    started, spawn = attempt(tmp_path, "install", [layer("company")], last_ok_at=last_ok_at)
    assert started is True
    assert len(spawn.requests) == 1


def test_a_time_in_the_future_is_stale_so_a_wrong_clock_heals(tmp_path: Path) -> None:
    assert is_stale("2026-12-22T11:00:00Z", INTERVAL, STAMP_S) is True
    assert is_stale(STAMP, INTERVAL, STAMP_S) is False


def test_no_yakiire_home_in_the_roots_starts_nothing(tmp_path: Path) -> None:
    started, spawn = attempt(tmp_path, "install", [layer("company")], with_state=False)
    assert (started, spawn.requests) == (False, [])


def test_the_environment_of_the_child_is_built_from_the_roots_when_none_is_given(
    tmp_path: Path,
) -> None:
    spawn = RecordingSpawn()
    roots = roots_in(tmp_path)
    assert maybe_spawn_sync(
        "sync",
        docs=[layer("company")],
        cfg=config(),
        roots=roots,
        no_sync=False,
        last_ok_at=None,
        now=STAMP_S,
        spawn=spawn,
    )
    assert dict(spawn.requests[0].env) == {
        "HOME": str(roots.home),
        "YAKIIRE_HOME": str(roots.state_home),
    }


# --- failure ------------------------------------------------------------


@pytest.mark.parametrize(
    "failure",
    [
        RuntimeError("\x1b[31mred\nnotice: forged line \u202e"),
        proc.ProcRefused("the log file is not private"),
        OSError(13, "denied"),
    ],
)
def test_a_failing_spawn_is_swallowed_into_one_scrubbed_notice(
    tmp_path: Path, failure: Exception
) -> None:
    notices: list[str] = []

    def failing(request: SyncSpawnRequest) -> int | None:
        raise failure

    started = maybe_spawn_sync(
        "install",
        docs=[layer("company")],
        cfg=config(),
        roots=roots_in(tmp_path),
        no_sync=False,
        last_ok_at=None,
        now=STAMP_S,
        spawn=failing,
        notice=notices.append,
    )
    assert started is False
    assert len(notices) == 1
    assert type(failure).__name__ in notices[0]
    assert str(failure) not in notices[0]
    assert "\x1b" not in notices[0] and "\n" not in notices[0] and "\u202e" not in notices[0]


def test_the_default_notice_is_one_scrubbed_line_on_standard_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def failing(request: SyncSpawnRequest) -> int | None:
        raise RuntimeError("\x1b[31msecret path /private/x\nforged")

    started = maybe_spawn_sync(
        "install",
        docs=[layer("company")],
        cfg=config(),
        roots=roots_in(tmp_path),
        no_sync=False,
        last_ok_at=None,
        now=STAMP_S,
        spawn=failing,
    )
    captured = capsys.readouterr()
    assert started is False
    assert captured.out == ""
    assert captured.err.count("\n") == 1
    assert "RuntimeError" in captured.err
    assert "secret path" not in captured.err and "\x1b" not in captured.err


def test_a_base_exception_of_the_spawn_passes_through(tmp_path: Path) -> None:
    def halting(request: SyncSpawnRequest) -> int | None:
        raise Halt

    with pytest.raises(Halt):
        maybe_spawn_sync(
            "install",
            docs=[layer("company")],
            cfg=config(),
            roots=roots_in(tmp_path),
            no_sync=False,
            last_ok_at=None,
            now=STAMP_S,
            spawn=halting,
        )


# --- the default adapter ------------------------------------------------------------


class RecordingDetached:
    """A stand-in for `core.proc.spawn_detached`: it notes the call and starts nothing."""

    def __init__(self) -> None:
        self.calls: list[tuple[tuple[str, ...], dict[str, object]]] = []

    def __call__(self, argv: Sequence[str], **kwargs: object) -> int:
        self.calls.append((tuple(argv), dict(kwargs)))
        return 4242


def test_the_default_adapter_binds_core_proc_and_nothing_else() -> None:
    parameter = inspect.signature(proc_spawn).parameters["spawn_detached"]
    assert parameter.default is proc.spawn_detached
    assert parameter.kind is parameter.KEYWORD_ONLY


def test_proc_spawn_hands_the_whole_request_to_spawn_detached(tmp_path: Path) -> None:
    recorder = RecordingDetached()

    def spawn(request: SyncSpawnRequest) -> int | None:
        return proc_spawn(request, spawn_detached=recorder)

    roots = roots_in(tmp_path)
    started = maybe_spawn_sync(
        "agent run",
        docs=[layer("company")],
        cfg=config(),
        roots=roots,
        no_sync=False,
        last_ok_at=None,
        now=STAMP_S,
        spawn=spawn,
        environ=ENVIRON,
    )
    assert started is True
    assert len(recorder.calls) == 1
    argv, kwargs = recorder.calls[0]
    assert argv == SYNC_ARGV
    assert kwargs["cwd"] == roots.home
    state = state_dir_of(roots)
    assert state is not None
    assert kwargs["log_path"] == state / "sync.log"
    assert kwargs["env"] == dict(auto_sync.sync_env(roots, ENVIRON))
    assert set(kwargs) == {"cwd", "env", "log_path"}


@pytest.mark.parametrize(
    "request_",
    [
        SyncSpawnRequest(SYNC_ARGV, {}),
        SyncSpawnRequest(SYNC_ARGV, {}, cwd=Path("/tmp")),
        SyncSpawnRequest(SYNC_ARGV, {}, log_path=Path("/tmp/x.log")),
    ],
)
def test_proc_spawn_refuses_a_request_without_a_folder_or_a_log(
    request_: SyncSpawnRequest,
) -> None:
    recorder = RecordingDetached()
    with pytest.raises(proc.ProcRefused):
        proc_spawn(request_, spawn_detached=recorder)
    assert recorder.calls == []


def test_the_argument_vector_has_the_isolated_flag_first_and_names_the_package() -> None:
    assert sync_argv() == SYNC_ARGV
    assert sync_argv("/x/python3") == ("/x/python3", *SYNC_ARGV[1:])
    assert sync_argv()[1] == proc.PYTHON_ISOLATED_FLAG


# --- the state file ------------------------------------------------------------


def write_status(state_dir: Path, entries: Sequence[SyncStatusInput]) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_dir / SYNC_STATUS_NAME
    path.write_text(json.dumps(sync_status_document(entries)), encoding="utf-8")
    return path


def entry(name: str, last_ok_at: str | None) -> SyncStatusInput:
    return SyncStatusInput(name, last_ok_at, "ok", "abc123", INTERVAL)


def test_the_names_of_the_state_files_agree_with_state_file(tmp_path: Path) -> None:
    files = StateFiles(tmp_path)
    assert files.sync_status_path == files.state_dir / SYNC_STATUS_NAME
    roots = roots_in(tmp_path)
    assert state_dir_of(roots) == StateFiles(roots.state_home or tmp_path).state_dir
    assert state_dir_of(roots_in(tmp_path, with_state=False)) is None


def test_the_record_of_the_configured_marketplace_decides(tmp_path: Path) -> None:
    state = tmp_path / "state"
    write_status(state, [entry("main", "2026-12-20T00:00:00Z"), entry("other", STAMP)])
    assert read_last_ok_at(state, "main") == "2026-12-20T00:00:00Z"
    assert read_last_ok_at(state, "other") == STAMP
    assert read_last_ok_at(state, "absent") is None
    assert read_last_ok_at(state, None) is None


def test_a_record_that_never_synced_is_never_synced(tmp_path: Path) -> None:
    state = tmp_path / "state"
    write_status(state, [entry("main", None)])
    assert read_last_ok_at(state, "main") is None


def test_a_missing_file_or_folder_is_never_synced(tmp_path: Path) -> None:
    assert read_last_ok_at(tmp_path / "nowhere", "main") is None
    (tmp_path / "empty").mkdir()
    assert read_last_ok_at(tmp_path / "empty", "main") is None


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[]",
        "null",
        '{"schema": "other", "marketplaces": {"main": {"last_ok_at": "2026-12-22T10:00:00Z"}}}',
        '{"marketplaces": {"main": {"last_ok_at": "2026-12-22T10:00:00Z"}}}',
        "[" * 100_000,
    ],
)
def test_a_corrupt_document_is_never_synced(tmp_path: Path, text: str) -> None:
    state = tmp_path / "state"
    state.mkdir()
    (state / SYNC_STATUS_NAME).write_text(text, encoding="utf-8")
    assert read_last_ok_at(state, "main") is None


@pytest.mark.parametrize("record", [123, None, ["x"], {"last_ok_at": 7}, {"last_ok_at": ["x"]}])
def test_a_record_of_the_wrong_shape_is_never_synced(tmp_path: Path, record: object) -> None:
    state = tmp_path / "state"
    document = {**sync_status_document([]), "marketplaces": {"main": record}}
    state.mkdir()
    (state / SYNC_STATUS_NAME).write_text(json.dumps(document), encoding="utf-8")
    assert read_last_ok_at(state, "main") is None


def test_marketplaces_that_is_not_a_mapping_is_never_synced(tmp_path: Path) -> None:
    state = tmp_path / "state"
    document = {**sync_status_document([]), "marketplaces": ["main"]}
    state.mkdir()
    (state / SYNC_STATUS_NAME).write_text(json.dumps(document), encoding="utf-8")
    assert read_last_ok_at(state, "main") is None


def test_an_oversize_file_is_never_synced(tmp_path: Path) -> None:
    state = tmp_path / "state"
    path = write_status(state, [entry("main", STAMP)])
    assert read_last_ok_at(state, "main") == STAMP
    path.write_bytes(path.read_bytes() + b" " * MAX_STATUS_BYTES)
    assert read_last_ok_at(state, "main") is None


def test_a_linked_file_or_a_linked_folder_is_never_synced(tmp_path: Path) -> None:
    real = tmp_path / "real"
    write_status(real, [entry("main", STAMP)])
    linked_folder = tmp_path / "linked-state"
    os.symlink(real, linked_folder)
    assert read_last_ok_at(linked_folder, "main") is None
    folder = tmp_path / "folder"
    folder.mkdir()
    os.symlink(real / SYNC_STATUS_NAME, folder / SYNC_STATUS_NAME)
    assert read_last_ok_at(folder, "main") is None


def test_the_file_and_the_rule_agree_end_to_end(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    state = state_dir_of(roots)
    assert state is not None
    write_status(state, [entry("main", STAMP), entry("other", "2026-01-01T00:00:00Z")])
    last = read_last_ok_at(state, "main")
    assert last == STAMP
    fresh, spawn = attempt(tmp_path, "install", [layer("company")], last_ok_at=last, now=FRESH_NOW)
    stale, later = attempt(tmp_path, "install", [layer("company")], last_ok_at=last, now=EXACT_NOW)
    assert (fresh, spawn.requests) == (False, [])
    assert stale is True and len(later.requests) == 1
