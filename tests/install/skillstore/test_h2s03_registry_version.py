"""R-12 (registry half): an unknown `installed_plugins.json` version is a typed warning and plans
no destructive op.

The registry used to be parsed as "no plugins installed" when its version was not 2, so a
Claude Code that moved to version 3 would have looked like an empty machine and every remove op
built from stored rows would still have run. `read_installed_plugins` now says WHY the list is
empty (`absent`, `unknown_version`, `unreadable`, or `ok`), and `guard_destructive` turns each
native Claude remove into a do-nothing op plus a `W_REGISTRY_VERSION` warning when the registry
cannot be trusted. Nothing else changes: other agents, skills-dir removes, update, repair and
install ops are never touched, and an absent registry is a normal state.
"""

import json
import os
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install.support.runner import FakeRunner
from yakiire.install import exitmap
from yakiire.install.adapters.claude import (
    MAX_REGISTRY_BYTES,
    ClaudeAdapter,
    RegistryRead,
    RegistryStatus,
    parse_installed_plugins,
    read_installed_plugins,
)
from yakiire.install.errors import InstallError
from yakiire.install.frozen import verify_frozen
from yakiire.install.plan_model import InstallPlan
from yakiire.install.registry_guard import REGISTRY_VERSION_WARNING, guard_destructive
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentId, InstallMode, ItemKind, OpKind, PlannedOp, Scope

SCOPE_ROOT: Final = Path("/work/repo")
PLUGINS: Final[dict[str, list[dict[str, str]]]] = {
    "data-analyst@acme": [{"scope": "user", "installPath": "/cache/da/1.0.0", "version": "1.0.0"}]
}
GOOD: Final[dict[str, object]] = {"version": 2, "plugins": PLUGINS}
DISTRUSTED: Final[tuple[RegistryStatus, ...]] = ("unknown_version", "unreadable")
TRUSTED: Final[tuple[RegistryStatus, ...]] = ("ok", "absent")


def registry(directory: Path, document: object, name: str = "installed_plugins.json") -> Path:
    path = directory / name
    path.write_text(json.dumps(document))
    return path


# --- read_installed_plugins: the status table ---------------------------------------------------


@pytest.mark.parametrize(
    ("version", "status", "text"),
    [
        (2, "ok", "2"),
        (3, "unknown_version", "3"),
        (1, "unknown_version", "1"),
        ("2", "unknown_version", '"2"'),
        (True, "unknown_version", "true"),
    ],
)
def test_the_version_decides_the_status(
    tmp_path: Path, version: object, status: str, text: str
) -> None:
    read = read_installed_plugins(registry(tmp_path, {"version": version, "plugins": PLUGINS}))
    assert (read.status, read.version) == (status, text)


def test_a_missing_version_key_is_an_unknown_version(tmp_path: Path) -> None:
    read = read_installed_plugins(registry(tmp_path, {"plugins": PLUGINS}))
    assert (read.status, read.version, read.plugins) == ("unknown_version", None, ())


def test_a_version_2_registry_reads_exactly_as_before(tmp_path: Path) -> None:
    path = registry(tmp_path, GOOD)
    read = read_installed_plugins(path)
    assert read.status == "ok"
    assert [(entry.key, entry.scope) for entry in read.plugins] == [("data-analyst@acme", "user")]
    assert parse_installed_plugins(path) == read.plugins


def test_an_unknown_version_lists_no_plugins_and_the_old_parser_still_says_nothing(
    tmp_path: Path,
) -> None:
    path = registry(tmp_path, {"version": 3, "plugins": PLUGINS})
    assert read_installed_plugins(path).plugins == ()
    assert parse_installed_plugins(path) == ()


def test_the_version_text_is_short_and_printable(tmp_path: Path) -> None:
    hostile = "\x1b[2J" + "v" * 200
    read = read_installed_plugins(registry(tmp_path, {"version": hostile, "plugins": PLUGINS}))
    assert read.status == "unknown_version"
    assert read.version is not None
    assert read.version.isprintable()
    assert len(read.version) <= 24


def test_a_folder_valued_version_is_named_by_its_type(tmp_path: Path) -> None:
    read = read_installed_plugins(registry(tmp_path, {"version": {"a": 1}, "plugins": PLUGINS}))
    assert (read.status, read.version) == ("unknown_version", "dict")


def test_no_file_is_absent_and_a_missing_parent_folder_is_absent(tmp_path: Path) -> None:
    assert read_installed_plugins(tmp_path / "nope.json") == RegistryRead((), "absent", None)
    assert read_installed_plugins(tmp_path / "no" / "dir" / "x.json").status == "absent"


def make_symlink(directory: Path) -> Path:
    target = registry(directory, GOOD, "real.json")
    link = directory / "link.json"
    os.symlink(target, link)
    return link


def make_dangling_symlink(directory: Path) -> Path:
    link = directory / "dangling.json"
    os.symlink(directory / "gone.json", link)
    return link


def make_fifo(directory: Path) -> Path:
    path = directory / "fifo.json"
    os.mkfifo(path)
    return path


def make_folder(directory: Path) -> Path:
    path = directory / "folder.json"
    path.mkdir()
    return path


def make_oversize(directory: Path) -> Path:
    path = directory / "huge.json"
    path.write_text(json.dumps(GOOD) + " " * MAX_REGISTRY_BYTES)
    return path


def make_not_json(directory: Path) -> Path:
    path = directory / "bad.json"
    path.write_text("{not json")
    return path


def make_json_list(directory: Path) -> Path:
    return registry(directory, [], "list.json")


def make_list_plugins(directory: Path) -> Path:
    return registry(directory, {"version": 2, "plugins": []}, "plugins-list.json")


UNREADABLE: Final[dict[str, Callable[[Path], Path]]] = {
    "symlink": make_symlink,
    "dangling-symlink": make_dangling_symlink,
    "fifo": make_fifo,
    "folder": make_folder,
    "oversize": make_oversize,
    "not-json": make_not_json,
    "json-list": make_json_list,
    "list-valued-plugins-field": make_list_plugins,
}


@pytest.mark.parametrize("case", sorted(UNREADABLE))
def test_a_file_that_cannot_be_trusted_is_unreadable_not_absent(tmp_path: Path, case: str) -> None:
    path = UNREADABLE[case](tmp_path)
    assert read_installed_plugins(path) == RegistryRead((), "unreadable", None)
    assert parse_installed_plugins(path) == ()


# --- ClaudeAdapter.registry_read ----------------------------------------------------------------


def adapter_of(tmp_path: Path, config_dir: Path | None) -> ClaudeAdapter:
    return ClaudeAdapter(
        FakeRunner(), marketplace_current=lambda name: tmp_path / name, config_dir=config_dir
    )


def test_the_adapter_reads_the_registry_of_its_config_dir(tmp_path: Path) -> None:
    config = tmp_path / "cfg"
    (config / "plugins").mkdir(parents=True)
    registry(config / "plugins", {"version": 3, "plugins": PLUGINS})
    read = adapter_of(tmp_path, config).registry_read(Roots(home=tmp_path / "home"))
    assert read.status == "unknown_version"


def test_without_a_config_dir_the_adapter_reads_dot_claude_of_the_home(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".claude" / "plugins").mkdir(parents=True)
    registry(home / ".claude" / "plugins", GOOD)
    adapter = adapter_of(tmp_path, None)
    read = adapter.registry_read(Roots(home=home))
    assert read.status == "ok"
    assert [item.name for item in adapter.list_installed(Roots(home=home))] == ["data-analyst"]


def test_a_home_without_a_registry_is_absent(tmp_path: Path) -> None:
    read = adapter_of(tmp_path, None).registry_read(Roots(home=tmp_path / "home"))
    assert read.status == "absent"


# --- guard_destructive --------------------------------------------------------------------------


def op_of(
    op: OpKind = "remove",
    *,
    agent: AgentId = "claude-code",
    mode: InstallMode = "native",
    kind: ItemKind = "plugin",
    name: str = "data-analyst",
    marketplace: str = "acme",
    scope: Scope = "user",
) -> PlannedOp:
    return PlannedOp(
        op,
        agent,
        kind,
        name,
        marketplace,
        "1.0.0",
        mode,
        scope,
        SCOPE_ROOT,
        plugin=name if kind == "plugin" else None,
        skill=name if kind == "skill" else None,
    )


def read_of(status: RegistryStatus, version: str | None = None) -> RegistryRead:
    return RegistryRead((), status, version)


@pytest.mark.parametrize("status", DISTRUSTED)
def test_a_distrusted_registry_turns_the_native_claude_remove_into_a_skip(
    status: RegistryStatus,
) -> None:
    ops, warnings = guard_destructive((op_of(),), read_of(status, "3"))
    assert [op.op for op in ops] == ["skip"]
    assert not any(op.op == "remove" for op in ops)
    assert ops[0].notes == (f"registry_unreadable:{status}",)
    assert [(w.code, w.agent, w.item) for w in warnings] == [
        (REGISTRY_VERSION_WARNING, "claude-code", "data-analyst@acme")
    ]
    assert status in warnings[0].subject


@pytest.mark.parametrize("status", TRUSTED)
def test_a_trusted_or_absent_registry_changes_nothing(status: RegistryStatus) -> None:
    ops = (op_of(), op_of("update"))
    out, warnings = guard_destructive(ops, read_of(status))
    assert out == ops
    assert warnings == ()


def test_only_the_native_claude_remove_is_replaced() -> None:
    kept = (
        op_of(agent="codex"),
        op_of(mode="skills-dir"),
        op_of(mode="symlink", kind="skill", name="healme"),
        op_of("update"),
        op_of("repair"),
        op_of("install"),
        op_of("noop"),
    )
    removed = op_of(name="other")
    out, warnings = guard_destructive((*kept, removed), read_of("unknown_version", "3"))
    assert out[: len(kept)] == kept
    assert out[-1] == replace(removed, op="skip", notes=("registry_unreadable:unknown_version",))
    assert len(warnings) == 1


def test_the_skipped_op_keeps_its_earlier_notes() -> None:
    noted = replace(op_of(), notes=("drifted",))
    out, _ = guard_destructive((noted,), read_of("unreadable"))
    assert out[0].notes == ("drifted", "registry_unreadable:unreadable")


def test_the_same_plugin_in_two_scopes_gives_one_warning() -> None:
    ops = (op_of(scope="user"), op_of(scope="project"))
    out, warnings = guard_destructive(ops, read_of("unknown_version", "3"))
    assert [op.op for op in out] == ["skip", "skip"]
    assert len(warnings) == 1


def test_two_different_plugins_give_one_warning_each() -> None:
    ops = (op_of(name="one"), op_of(name="two"))
    _, warnings = guard_destructive(ops, read_of("unknown_version", "3"))
    assert [w.item for w in warnings] == ["one@acme", "two@acme"]
    assert len({w.subject for w in warnings}) == 1


def test_the_warning_subject_is_printable_even_for_a_hostile_version(tmp_path: Path) -> None:
    hostile = "\x1b[2J" + "v" * 200
    path = registry(tmp_path, {"version": hostile, "plugins": PLUGINS})
    _, warnings = guard_destructive((op_of(),), read_installed_plugins(path))
    assert warnings[0].subject.isprintable()
    assert warnings[0].item.isprintable()


def test_the_guard_returns_new_tuples_and_leaves_its_input_alone() -> None:
    original = op_of()
    ops = [original]
    out, warnings = guard_destructive(ops, read_of("unknown_version", "3"))
    assert ops == [original]
    assert original.op == "remove"
    assert original.notes == ()
    assert isinstance(out, tuple)
    assert isinstance(warnings, tuple)
    trusted, _ = guard_destructive(ops, read_of("ok", "2"))
    assert isinstance(trusted, tuple)
    assert ops == [original]


def test_the_warning_code_is_a_spec_listed_warning() -> None:
    assert REGISTRY_VERSION_WARNING == "W_REGISTRY_VERSION"
    assert REGISTRY_VERSION_WARNING in exitmap.WARNING_CODES


# --- the plan the guard hands on ----------------------------------------------------------------


def test_a_version_3_registry_leaves_a_plan_with_no_remove_and_the_frozen_check_ignores_it(
    tmp_path: Path,
) -> None:
    read = read_installed_plugins(registry(tmp_path, {"version": 3, "plugins": PLUGINS}))
    plan = InstallPlan(ops=(op_of(),))
    with pytest.raises(InstallError) as raised:
        verify_frozen(plan, None, None)
    assert raised.value.code == "E_FROZEN_MISMATCH"

    ops, warnings = guard_destructive(plan.ops, read)
    guarded = InstallPlan(ops=ops, warnings=warnings)
    assert not any(op.op == "remove" for op in guarded.ops)
    assert [w.code for w in guarded.warnings] == ["W_REGISTRY_VERSION"]
    verify_frozen(guarded, None, None)


def test_an_unreadable_registry_on_disk_suppresses_the_remove(tmp_path: Path) -> None:
    ops, warnings = guard_destructive((op_of(),), read_installed_plugins(make_not_json(tmp_path)))
    assert [op.op for op in ops] == ["skip"]
    assert [w.code for w in warnings] == ["W_REGISTRY_VERSION"]


def test_version_2_and_an_absent_file_keep_the_remove_on_disk(tmp_path: Path) -> None:
    good = read_installed_plugins(registry(tmp_path, GOOD))
    absent = read_installed_plugins(tmp_path / "nope.json")
    for read in (good, absent):
        ops, warnings = guard_destructive((op_of(),), read)
        assert [op.op for op in ops] == ["remove"]
        assert warnings == ()
