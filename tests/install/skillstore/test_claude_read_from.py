"""The Claude adapter reports the folder Claude reads and whether it could list at all (S03 lead-1,
config-3).

Claude Code loads the plugins of a directory marketplace in place, so the install cache is not what
runs: `plugin list --json` names the folder in `readFromFolder`. A list that fails after a change
that succeeded must not fail the op, or the caller skips verification and rollback."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from tests.install.skillstore.agent_helpers import catalog_plugin
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner, RunResult
from yakiire.install.adapters.claude import LIST_ARGV, ClaudeAdapter, parse_plugin_list
from yakiire.install.roots import Roots
from yakiire.install.seam import OpKind, OpResult, PlanOptions, ScopeRef

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

KEY = "data-analyst@acme"
CACHE = "/cache/data-analyst/1.2.0"
READ = "/native/acme/plugins/data-analyst"
ELSEWHERE = "/somewhere/else/data-analyst"
CHANGES: tuple[OpKind, ...] = ("install", "update", "repair")


def row(**changes: object) -> dict[str, object]:
    return {"id": KEY, "scope": "user", "enabled": True, "installPath": CACHE, **changes}


def listing(*rows: dict[str, object]) -> RunResult:
    return RunResult(stdout=json.dumps(list(rows)))


def apply(
    world: TempWorld,
    answer: RunResult,
    kind: OpKind = "install",
    scope: str = "user",
    source: Path | None = None,
) -> tuple[OpResult, FakeRunner]:
    """One native op over a runner where every command succeeds and the list says `answer`."""
    runner = FakeRunner(((LIST_ARGV, answer), (("claude", "plugin"), RunResult())))
    folder = source or world.yakiire_home / "native" / "acme"
    adapter = ClaudeAdapter(runner, marketplace_current=lambda name: folder)
    project = world.root / "repo"
    project.mkdir(exist_ok=True)
    ref = ScopeRef("user", world.home) if scope == "user" else ScopeRef("project", project)
    (op,) = adapter.plan_item(catalog_plugin(), ref, Roots(world.home, project), PlanOptions())
    return adapter.apply(replace(op, op=kind)), runner


@pytest.mark.parametrize("kind", CHANGES)
def test_the_folder_of_the_row_of_this_scope_is_reported(world: TempWorld, kind: OpKind) -> None:
    other = row(scope="local", readFromFolder=ELSEWHERE)
    result, _ = apply(world, listing(other, row(readFromFolder=READ)), kind)
    assert (result.ok, result.listed, result.read_from) == (True, True, Path(READ))
    assert result.notes == (f"installPath:{CACHE}",)


def test_a_project_scope_takes_the_folder_of_the_local_row(world: TempWorld) -> None:
    rows = (row(readFromFolder=ELSEWHERE), row(scope="local", readFromFolder=READ))
    result, _ = apply(world, listing(*rows), scope="project")
    assert (result.listed, result.read_from) == (True, Path(READ))


@pytest.mark.parametrize("kind", CHANGES)
def test_a_list_that_fails_after_a_successful_change_does_not_fail_the_op(
    world: TempWorld, kind: OpKind
) -> None:
    result, runner = apply(world, RunResult(1, "", "boom"), kind)
    assert (result.ok, result.error_code) == (True, None)
    assert (result.notes, result.listed, result.read_from) == (("unlisted",), False, None)
    assert runner.calls[-1].argv == LIST_ARGV


@pytest.mark.parametrize(
    "rows",
    [
        [],
        [row(scope="local", readFromFolder=READ)],
        [row(id="other@acme", readFromFolder=READ)],
        [row(readFromFolder=READ), row(readFromFolder=ELSEWHERE)],
        [row(readFromFolder=READ), row()],
        [row(readFromFolder=READ), row(readFromFolder=True)],
    ],
    ids=["no-row", "other-scope", "other-id", "two-folders", "one-without", "one-unreadable"],
)
def test_a_list_that_does_not_confirm_this_plugin_is_not_listed(
    world: TempWorld, rows: list[dict[str, object]]
) -> None:
    result, _ = apply(world, listing(*rows))
    assert (result.ok, result.listed, result.read_from) == (True, False, None)


def test_rows_of_one_scope_that_agree_are_listed(world: TempWorld) -> None:
    result, _ = apply(world, listing(row(readFromFolder=READ), row(readFromFolder=READ)))
    assert (result.listed, result.read_from) == (True, Path(READ))


@pytest.mark.parametrize(
    "changes",
    [{}, {"readFromFolder": None}, {"readFromFolder": False}],
    ids=["absent", "null", "false"],
)
def test_a_row_that_names_no_folder_is_listed_without_one(
    world: TempWorld, changes: dict[str, object]
) -> None:
    result, _ = apply(world, listing(row(**changes)))
    assert (result.listed, result.read_from) == (True, None)
    (parsed,) = parse_plugin_list(json.dumps([row(**changes)]))
    assert (parsed.read_from, parsed.readable) == (None, True)


@pytest.mark.parametrize("value", [True, "relative/path", "", "/a\0b", 0, 7, [], {}])
def test_an_unreadable_folder_value_is_never_read_as_no_folder(
    world: TempWorld, value: object
) -> None:
    result, _ = apply(world, listing(row(readFromFolder=value)))
    assert (result.ok, result.listed, result.read_from) == (True, False, None)
    (parsed,) = parse_plugin_list(json.dumps([row(readFromFolder=value)]))
    assert (parsed.read_from, parsed.readable) == (None, False)


@pytest.mark.parametrize("kind", ["remove", "noop", "skip"])
def test_an_op_that_lists_nothing_reports_neither(world: TempWorld, kind: OpKind) -> None:
    result, _ = apply(world, listing(row(readFromFolder=READ)), kind)
    assert (result.ok, result.listed, result.read_from) == (True, None, None)


@pytest.mark.parametrize("kind", ["install", "repair"])
def test_a_linked_marketplace_source_is_refused_before_any_command(
    world: TempWorld, kind: OpKind
) -> None:
    release = world.root / "release"
    release.mkdir()
    current = world.root / "current"
    current.symlink_to(release)
    result, runner = apply(world, listing(row()), kind, source=current)
    assert (result.ok, result.error_code) == (False, "E_SECURITY_GATE")
    assert runner.calls == ()
