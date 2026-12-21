"""Wave 2 S12-C, unit U4: the context of a lock command (contract sections 3 and 4).

Real folders, real files, a real store; the only seams are the ones the module gives itself (the
`LockDeps` parts and the injected euid of the home check). What is pinned: the order of the home
sources, the read rule (a missing home is an empty store, nothing is created) against the write
rule (a missing home is made with mode 0700), every unsafe reason refused by both, the policy
loader (defaults, tighten-only merge, typed failure, no read before the home check), the two lock
paths, the project folder mode, and the inert rule: no configuration file is ever read, even one
that would block a reader forever. The code under test is imported inside the test bodies.
"""

import dataclasses
import json
import os
import signal
import stat
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Final

import pytest

from tests.supplychain.lock_cli_support import (
    HEAVY_MODULES,
    SRC_PACKAGE,
    FakeTerminal,
    RecordingSink,
    inert_rule_violations,
    loaded_after_import,
    make_home,
)
from tests.supplychain.lock_support import umask
from tests.supplychain.policy_support import spec_document

if TYPE_CHECKING:
    from yakiire.supplychain.lock_context import LockDeps

HOME_ENV: Final = "YAKIIRE_HOME"
GUARD_SECONDS: Final = 20
# Every reason of `homecheck.HOME_REASONS` except `home_missing`, which is the empty-store case.
UNSAFE_REASONS: Final = (
    "home_relative",
    "home_unreadable",
    "home_is_symlink",
    "home_not_directory",
    "home_not_owned",
    "home_mode_open",
)
SWITCH_ON: Final = "scanner:\n  approve_without_tty: true\n"


@contextmanager
def _guarded(seconds: int = GUARD_SECONDS) -> Iterator[None]:
    """Raise TimeoutError in this thread when the body blocks (a FIFO that is opened for read)."""

    def _expired(_signum: int, _frame: object) -> None:
        raise TimeoutError(f"blocked for {seconds} seconds")

    previous = signal.signal(signal.SIGALRM, _expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _deps(
    tmp_path: Path,
    *,
    environ: Mapping[str, str] | None = None,
    euid: int | None = None,
    name: str = "cwd",
) -> "LockDeps":
    from yakiire.supplychain.lock_context import default_deps

    cwd = tmp_path / name
    cwd.mkdir(exist_ok=True)
    return dataclasses.replace(
        default_deps(),
        environ=dict(environ or {}),
        terminal=FakeTerminal(),
        sink=RecordingSink(),
        cwd=cwd,
        euid=euid,
    )


def _assign(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


def _snapshot(folder: Path) -> list[tuple[str, int]]:
    return sorted(
        (str(each.relative_to(folder)), stat.S_IMODE(each.lstat().st_mode))
        for each in folder.rglob("*")
    )


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def _put(path: Path, document: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")


def _unsafe_home(tmp_path: Path, reason: str) -> tuple[Path, int | None]:
    """A home that fails the check with exactly `reason`, and the euid that goes with it."""
    if reason == "home_relative":
        return Path("relative/home"), None
    if reason == "home_unreadable":
        return tmp_path / ("a" * 300), None
    if reason == "home_is_symlink":
        link = tmp_path / "link"
        link.symlink_to(make_home(tmp_path, "real"))
        return link, None
    if reason == "home_not_directory":
        plain = tmp_path / "plain"
        plain.write_text("x", encoding="utf-8")
        return plain, None
    if reason == "home_not_owned":
        return make_home(tmp_path), os.geteuid() + 1
    folder = tmp_path / "open"
    folder.mkdir()
    folder.chmod(0o777)
    return folder, None


# --- LockDeps and default_deps -----------------------------------------------------------------


def test_default_deps_hold_the_real_parts_and_a_copy_of_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from yakiire.core.clock import SystemClock
    from yakiire.core.events import NullSink
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.lock_context import default_deps
    from yakiire.supplychain.terminal_gate import SystemTerminal

    monkeypatch.setenv("YK_U4_PROBE", "one")
    deps = default_deps()
    assert isinstance(deps.clock, SystemClock)
    assert isinstance(deps.ids, UlidGenerator)
    assert isinstance(deps.terminal, SystemTerminal)
    assert isinstance(deps.sink, NullSink)
    assert deps.cwd == Path.cwd()
    assert deps.euid is None
    assert deps.resolver is None
    assert deps.environ == dict(os.environ)
    assert deps.environ is not os.environ
    monkeypatch.setenv("YK_U4_PROBE", "two")
    assert deps.environ["YK_U4_PROBE"] == "one"


def test_the_deps_have_exactly_these_fields_and_cannot_be_changed() -> None:
    from yakiire.supplychain.lock_context import LockDeps, default_deps

    names = [each.name for each in dataclasses.fields(LockDeps)]
    assert names == ["clock", "ids", "environ", "terminal", "sink", "cwd", "euid", "resolver"]
    with pytest.raises(dataclasses.FrozenInstanceError):
        _assign(default_deps(), "euid", 5)


# --- home resolution ---------------------------------------------------------------------------


def test_the_home_comes_from_the_option_then_the_environment_then_the_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.lock_context import resolve_home

    option = tmp_path / "option"
    env_home = tmp_path / "env"
    monkeypatch.setenv("HOME", str(tmp_path / "userhome"))
    with_env = _deps(tmp_path, environ={HOME_ENV: str(env_home)})
    without = _deps(tmp_path, environ={})
    assert resolve_home(option, with_env) == option
    assert resolve_home(str(option), with_env) == option
    assert resolve_home(None, with_env) == env_home
    assert resolve_home(None, without) == tmp_path / "userhome" / ".yakiire"


def test_the_environment_of_the_deps_is_used_and_the_process_environment_is_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.lock_context import resolve_home

    monkeypatch.setenv(HOME_ENV, str(tmp_path / "process"))
    monkeypatch.setenv("HOME", str(tmp_path / "userhome"))
    assert resolve_home(None, _deps(tmp_path, environ={})) == tmp_path / "userhome" / ".yakiire"


def test_a_relative_environment_home_is_a_typed_usage_error(tmp_path: Path) -> None:
    from yakiire.core.errors import ConfigError
    from yakiire.supplychain.lock_context import resolve_home
    from yakiire.supplychain.lock_errors import describe

    with pytest.raises(ConfigError) as caught:
        resolve_home(None, _deps(tmp_path, environ={HOME_ENV: "relative/home"}))
    assert describe(caught.value).exit_code == 2


# --- the home check: read rule and write rule --------------------------------------------------


def test_the_unsafe_table_and_the_missing_case_cover_every_reason_of_the_home_check() -> None:
    from yakiire.supplychain.homecheck import HOME_REASONS

    assert sorted((*UNSAFE_REASONS, "home_missing")) == sorted(HOME_REASONS)


@pytest.mark.parametrize("reason", UNSAFE_REASONS)
def test_a_read_refuses_every_unsafe_reason_as_unsafe_home_with_the_reason_as_detail(
    tmp_path: Path, reason: str
) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe
    from yakiire.supplychain.lock_context import read_home
    from yakiire.supplychain.lock_errors import describe

    home, euid = _unsafe_home(tmp_path, reason)
    with pytest.raises(HomeUnsafe) as caught:
        read_home(home, _deps(tmp_path, euid=euid))
    assert caught.value.reason == reason
    report = describe(caught.value)
    assert (report.exit_code, report.reason, report.detail) == (2, "unsafe_home", reason)


@pytest.mark.parametrize("reason", UNSAFE_REASONS)
def test_a_write_refuses_every_unsafe_reason_the_same_way(tmp_path: Path, reason: str) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe
    from yakiire.supplychain.lock_context import write_home
    from yakiire.supplychain.lock_errors import describe

    home, euid = _unsafe_home(tmp_path, reason)
    with pytest.raises(HomeUnsafe) as caught:
        write_home(home, _deps(tmp_path, euid=euid))
    assert caught.value.reason == reason
    report = describe(caught.value)
    assert (report.exit_code, report.reason, report.detail) == (2, "unsafe_home", reason)


@pytest.mark.parametrize("mode", [0o777, 0o770, 0o707, 0o750, 0o705])
def test_any_group_or_other_bit_makes_the_home_open_and_the_mode_is_not_repaired(
    tmp_path: Path, mode: int
) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe
    from yakiire.supplychain.lock_context import read_home, write_home

    home = tmp_path / "open"
    home.mkdir()
    home.chmod(mode)
    deps = _deps(tmp_path)
    for step in (read_home, write_home):
        with pytest.raises(HomeUnsafe) as caught:
            step(home, deps)
        assert caught.value.reason == "home_mode_open"
        assert _mode(home) == mode


def test_a_safe_home_comes_back_unchanged_from_both_and_a_read_touches_nothing(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.lock_context import read_home, write_home

    home = make_home(tmp_path)
    (home / "kept.txt").write_text("x", encoding="utf-8")
    deps = _deps(tmp_path)
    before = _snapshot(tmp_path)
    assert read_home(home, deps) == home
    assert write_home(home, deps) == home
    assert _snapshot(tmp_path) == before


def test_a_read_of_a_missing_home_is_an_empty_store_and_creates_nothing(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_context import read_home

    deps = _deps(tmp_path)
    before = _snapshot(tmp_path)
    assert read_home(tmp_path / "absent", deps) is None
    assert read_home(tmp_path / "no" / "parent" / "home", deps) is None
    assert _snapshot(tmp_path) == before
    assert not (tmp_path / "absent").exists()


def test_a_write_creates_a_missing_home_with_mode_0700_whatever_the_umask(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_context import write_home

    deps = _deps(tmp_path)
    for index, mask in enumerate((0o000, 0o022, 0o077)):
        home = tmp_path / f"new{index}"
        with umask(mask):
            assert write_home(home, deps) == home
        assert home.is_dir()
        assert _mode(home) == 0o700


def test_a_write_does_not_make_the_parents_of_a_missing_home(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe
    from yakiire.supplychain.lock_context import write_home

    with pytest.raises(HomeUnsafe) as caught:
        write_home(tmp_path / "no" / "parent" / "home", _deps(tmp_path))
    assert caught.value.reason == "home_missing"
    assert not (tmp_path / "no").exists()


# --- the paths of the two scopes ---------------------------------------------------------------


def test_the_user_lock_is_in_the_home_and_the_project_lock_is_in_the_project_folder(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.lock_context import lock_path

    home = tmp_path / "home"
    cwd = tmp_path / "work"
    assert lock_path("user", home, cwd) == home / "skills.lock"
    assert lock_path("project", home, cwd) == cwd / ".yakiire" / "skills.lock"
    assert not cwd.exists()


def test_an_unknown_scope_is_a_usage_error(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_context import lock_path
    from yakiire.supplychain.lock_errors import BadUsage, describe

    with pytest.raises(BadUsage) as caught:
        lock_path("both", tmp_path, tmp_path)
    assert (describe(caught.value).exit_code, describe(caught.value).reason) == (2, "bad_usage")


# --- the policy loader -------------------------------------------------------------------------


def test_no_policy_file_is_the_default_policy_and_nothing_is_created(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_context import load_effective_policy
    from yakiire.supplychain.policy import Policy

    home = make_home(tmp_path)
    deps = _deps(tmp_path)
    before = _snapshot(tmp_path)
    assert load_effective_policy(home, deps.cwd) == (Policy(), ())
    assert load_effective_policy(None, deps.cwd) == (Policy(), ())
    assert _snapshot(tmp_path) == before


def test_the_user_policy_is_read_from_the_security_folder_of_the_home(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_context import load_effective_policy
    from yakiire.supplychain.policy import parse_policy

    home = make_home(tmp_path)
    deps = _deps(tmp_path)
    _put(home / "security" / "policy.json", spec_document())
    expected = parse_policy(json.dumps(spec_document()), source="expected")
    policy, warnings = load_effective_policy(home, deps.cwd)
    assert policy == expected
    assert warnings == ()


def test_policy_files_in_other_places_are_ignored(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_context import load_effective_policy
    from yakiire.supplychain.policy import Policy

    home = make_home(tmp_path)
    deps = _deps(tmp_path)
    _put(home / "policy.json", {"forbidden": ["x@y"]})
    _put(deps.cwd / "security-policy.json", {"forbidden": ["x@y"]})
    _put(deps.cwd / ".yakiire" / "policy.json", {"forbidden": ["x@y"]})
    assert load_effective_policy(home, deps.cwd) == (Policy(), ())


def test_a_project_policy_adds_forbidden_ids_after_the_user_ones(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_context import load_effective_policy

    home = make_home(tmp_path)
    deps = _deps(tmp_path)
    _put(home / "security" / "policy.json", {"forbidden": ["a@x"]})
    _put(deps.cwd / ".yakiire" / "security-policy.json", {"forbidden": ["b@x"]})
    policy, warnings = load_effective_policy(home, deps.cwd)
    assert policy.forbidden == ("a@x", "b@x")
    assert warnings == ()


def test_a_project_policy_still_applies_when_the_home_is_missing(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_context import load_effective_policy

    deps = _deps(tmp_path)
    _put(deps.cwd / ".yakiire" / "security-policy.json", {"forbidden": ["b@x"]})
    policy, warnings = load_effective_policy(None, deps.cwd)
    assert policy.forbidden == ("b@x",)
    assert warnings == ()


def test_a_project_policy_cannot_loosen_the_user_policy_and_each_ignored_key_warns(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.lock_context import load_effective_policy

    home = make_home(tmp_path)
    deps = _deps(tmp_path)
    _put(home / "security" / "policy.json", {"fail_on": "caution"})
    _put(
        deps.cwd / ".yakiire" / "security-policy.json",
        {"fail_on": "do-not-install", "approved": ["c@x"], "tenant_domains": ["example.com"]},
    )
    policy, warnings = load_effective_policy(home, deps.cwd)
    assert policy.fail_on == "caution"
    assert policy.approved == ()
    assert policy.tenant_domains == ()
    assert any("approved" in text for text in warnings)
    assert any("tenant_domains" in text for text in warnings)
    assert all(text.startswith("project policy") for text in warnings)


@pytest.mark.parametrize("where", ["user", "project"])
def test_a_corrupt_policy_is_a_typed_exit_2_error(tmp_path: Path, where: str) -> None:
    from yakiire.supplychain.errors import PolicyError
    from yakiire.supplychain.lock_context import load_effective_policy
    from yakiire.supplychain.lock_errors import describe

    home = make_home(tmp_path)
    deps = _deps(tmp_path)
    target = (
        home / "security" / "policy.json"
        if where == "user"
        else deps.cwd / ".yakiire" / "security-policy.json"
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("{ not json", encoding="utf-8")
    with pytest.raises(PolicyError) as caught:
        load_effective_policy(home, deps.cwd)
    report = describe(caught.value)
    assert (report.exit_code, report.reason) == (2, "policy_invalid")


@pytest.mark.parametrize("kind", ["unknown_key", "symlink", "directory"])
def test_a_policy_that_is_not_a_plain_valid_file_is_policy_invalid(
    tmp_path: Path, kind: str
) -> None:
    from yakiire.supplychain.errors import PolicyError
    from yakiire.supplychain.lock_context import load_effective_policy

    home = make_home(tmp_path)
    deps = _deps(tmp_path)
    target = home / "security" / "policy.json"
    target.parent.mkdir()
    if kind == "unknown_key":
        _put(target, {"no_such_key": 1})
    elif kind == "symlink":
        _put(tmp_path / "elsewhere.json", {"forbidden": ["a@x"]})
        target.symlink_to(tmp_path / "elsewhere.json")
    else:
        target.mkdir()
    with pytest.raises(PolicyError):
        load_effective_policy(home, deps.cwd)


def test_no_policy_is_read_before_the_home_check(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe
    from yakiire.supplychain.lock_context import load_effective_policy, read_home

    home = tmp_path / "open"
    home.mkdir()
    home.chmod(0o777)
    deps = _deps(tmp_path)
    for target in (
        home / "security" / "policy.json",
        deps.cwd / ".yakiire" / "security-policy.json",
    ):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("{ not json", encoding="utf-8")
    with pytest.raises(HomeUnsafe):
        read_home(home, deps)
    with pytest.raises(HomeUnsafe):
        load_effective_policy(home, deps.cwd)
    with pytest.raises(HomeUnsafe):
        load_effective_policy(make_home(tmp_path, "mine"), deps.cwd, euid=os.geteuid() + 1)


# --- the ledger --------------------------------------------------------------------------------


def test_a_read_of_a_home_with_no_store_has_no_ledger_and_creates_nothing(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_context import open_ledger

    home = make_home(tmp_path)
    deps = _deps(tmp_path)
    before = _snapshot(tmp_path)
    assert open_ledger(home, deps, write=False) is None
    assert _snapshot(tmp_path) == before


def test_a_write_opens_the_store_and_a_later_read_finds_it(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import store_file_path
    from yakiire.supplychain.lock_context import open_ledger

    home = make_home(tmp_path)
    deps = _deps(tmp_path)
    handle = open_ledger(home, deps, write=True)
    assert handle is not None
    handle.close()
    assert store_file_path(home).is_file()
    reader = open_ledger(home, deps, write=False)
    assert reader is not None
    reader.close()


def test_an_empty_approval_source_never_has_an_approval() -> None:
    from yakiire.supplychain.lock_context import EmptyApprovals

    source = EmptyApprovals()
    assert source.approvals_for("a" * 64, "external") == ()
    assert source.approvals_for("b" * 64, "core") == ()


# --- the project folder ------------------------------------------------------------------------


@pytest.mark.parametrize(("mask", "expected"), [(0o022, 0o755), (0o002, 0o775), (0o000, 0o777)])
def test_the_project_folder_is_made_with_mode_0777_minus_the_umask(
    tmp_path: Path, mask: int, expected: int
) -> None:
    from yakiire.supplychain.lock_context import ensure_project_folder

    deps = _deps(tmp_path, name=f"cwd{mask}")
    with umask(mask):
        folder = ensure_project_folder(deps.cwd)
    assert folder == deps.cwd / ".yakiire"
    assert _mode(folder) == expected


def test_an_existing_project_folder_is_left_as_it_is(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_context import ensure_project_folder

    deps = _deps(tmp_path)
    existing = deps.cwd / ".yakiire"
    existing.mkdir()
    existing.chmod(0o700)
    (existing / "keep").write_text("x", encoding="utf-8")
    assert ensure_project_folder(deps.cwd) == existing
    assert _mode(existing) == 0o700
    assert (existing / "keep").read_text(encoding="utf-8") == "x"


@pytest.mark.parametrize("kind", ["file", "symlink", "no_cwd"])
def test_a_project_folder_that_cannot_be_trusted_is_lock_write_failed(
    tmp_path: Path, kind: str
) -> None:
    from yakiire.supplychain.lock_context import ensure_project_folder
    from yakiire.supplychain.lock_errors import LockWriteFailed, describe

    deps = _deps(tmp_path)
    cwd = deps.cwd
    if kind == "file":
        (cwd / ".yakiire").write_text("x", encoding="utf-8")
    elif kind == "symlink":
        (tmp_path / "elsewhere").mkdir()
        (cwd / ".yakiire").symlink_to(tmp_path / "elsewhere")
    else:
        cwd = tmp_path / "gone"
    with pytest.raises(LockWriteFailed) as caught:
        ensure_project_folder(cwd)
    report = describe(caught.value)
    assert (report.exit_code, report.reason) == (2, "lock_write_failed")


def test_reading_never_makes_the_project_folder(tmp_path: Path) -> None:
    from yakiire.supplychain.lock_context import load_effective_policy, lock_path

    home = make_home(tmp_path)
    deps = _deps(tmp_path)
    load_effective_policy(home, deps.cwd)
    lock_path("project", home, deps.cwd)
    assert not (deps.cwd / ".yakiire").exists()


# --- the inert rule ----------------------------------------------------------------------------


def _world(tmp_path: Path, name: str, config: str) -> tuple[Path, Path]:
    """A home and a working folder; `config` puts a configuration file in each of three places."""
    base = tmp_path / name
    base.mkdir()
    home = make_home(base)
    cwd = base / "cwd"
    project = cwd / ".yakiire"
    project.mkdir(parents=True)
    project.chmod(0o755)
    if config != "none":
        for place in (home / "config.yaml", cwd / "config.yaml", project / "config.yaml"):
            if config == "fifo":
                os.mkfifo(place)
            else:
                place.write_text(SWITCH_ON, encoding="utf-8")
    return home, cwd


def _run_sequence(home: Path, cwd: Path) -> tuple[object, ...]:
    """Every function of the module, in the order of a write command."""
    from yakiire.supplychain.lock_context import (
        default_deps,
        ensure_project_folder,
        load_effective_policy,
        lock_path,
        open_ledger,
        read_home,
        resolve_home,
        write_home,
    )

    deps = dataclasses.replace(default_deps(), environ={HOME_ENV: str(home)}, cwd=cwd)
    chosen = resolve_home(None, deps)
    safe = read_home(chosen, deps)
    policy = load_effective_policy(safe, deps.cwd)
    written = write_home(chosen, deps)
    handle = open_ledger(written, deps, write=True)
    assert handle is not None
    handle.close()
    folder = ensure_project_folder(deps.cwd)
    paths = (lock_path("user", written, deps.cwd), lock_path("project", written, deps.cwd))
    return (chosen == home, safe == home, policy, written == home, folder.name, paths[0].name)


def test_a_configuration_file_that_turns_approval_off_changes_nothing(tmp_path: Path) -> None:
    clean = _run_sequence(*_world(tmp_path, "clean", "none"))
    switched = _run_sequence(*_world(tmp_path, "switched", "switch"))
    assert switched == clean


def test_a_configuration_file_that_would_block_a_reader_is_never_opened(tmp_path: Path) -> None:
    clean = _run_sequence(*_world(tmp_path, "clean", "none"))
    home, cwd = _world(tmp_path, "blocking", "fifo")
    with _guarded():
        blocked = _run_sequence(home, cwd)
    assert blocked == clean


def test_the_module_follows_the_inert_rule() -> None:
    assert inert_rule_violations(SRC_PACKAGE / "lock_context.py") == []


def test_importing_the_module_loads_neither_typer_sqlite3_nor_ruamel(tmp_path: Path) -> None:
    loaded = loaded_after_import("yakiire.supplychain.lock_context", cwd=tmp_path)
    assert {name for name in loaded if name.split(".")[0] in HEAVY_MODULES} == set()
