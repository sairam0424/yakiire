"""verify_native judges the folder Claude reads and fails closed when it cannot know (S03 lead-1).

`read_from` is the `readFromFolder` of the plugin list, `listed` says whether that list confirmed
the plugin and `published` is yakiire's own gated copy (`native_source`). The last tests cover what
the Claude adapter owes this check: the list must confirm the plugin for this project, and a
refused linked source must reach the run report with its reason. Nothing here starts claude.
"""

import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from tests.install import test_apply_native as applying
from tests.install import test_native_verify as copies
from tests.install.skillstore import test_claude_read_from as lists
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner
from yakiire.core.folderhash import folder_hash
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.adapters.claude import ClaudeAdapter, RegistryRead
from yakiire.install.errors import InstallError
from yakiire.install.gate_token import GateToken
from yakiire.install.native_gate import NativeVerdict, verify_native
from yakiire.install.seam import AgentId, OpResult, PlannedOp

# conftest.py is a judge file the guards refuse, so the fixtures are bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
apply_world = applying.apply_world
native = applying.native
pytestmark = pytest.mark.usefixtures("world", "write_audit")


class Setup(NamedTuple):
    """One user-scope install: the cache copy the registry names and the gated published folder."""

    op: PlannedOp
    token: GateToken
    registry: RegistryRead
    cache: Path
    published: Path


@pytest.fixture
def setup(tmp_path: Path) -> Setup:
    source = copies.source_tree(tmp_path)
    cache = copies.cached_copy(tmp_path, source)
    published = tmp_path / "native" / copies.MARKET / "plugins" / copies.PLUGIN
    shutil.copytree(source, published)
    registry = copies.registry_of(tmp_path, [("user", cache, copies.VERSION)])
    return Setup(copies.native_op(tmp_path), copies.make_token(source), registry, cache, published)


def check(setup: Setup, **changes: Any) -> NativeVerdict:
    return verify_native(setup.op, setup.token, setup.registry, **changes)


def refused(setup: Setup, observed: str, **changes: Any) -> InstallError:
    error = copies.refusal_of(lambda: check(setup, **changes))
    copies.assert_refused(error, "native_unverifiable")
    assert error.details["observed"] == observed
    return error


def mismatched(setup: Setup, folder: Path, **changes: Any) -> None:
    """The check refuses because `folder` no longer holds the gated tree."""
    error = copies.refusal_of(lambda: check(setup, **changes))
    copies.assert_refused(error, "native_copy_mismatch")
    assert error.details["observed"] == folder_hash(folder)


# --- Claude says where it reads from ------------------------------------------------------------


def test_a_read_from_folder_that_is_the_published_one_is_the_verdict(setup: Setup) -> None:
    verdict = check(setup, read_from=setup.published, listed=True, published=setup.published)
    assert verdict == NativeVerdict(setup.published, folder_hash(setup.published))


def test_the_two_folders_are_compared_by_their_real_paths(setup: Setup, tmp_path: Path) -> None:
    alias = tmp_path / "alias"
    alias.symlink_to(tmp_path / "native")
    spelled = alias / copies.MARKET / "plugins" / copies.PLUGIN
    verdict = check(setup, read_from=spelled, published=setup.published)
    assert verdict.install_path == setup.published


def test_a_folder_read_elsewhere_is_refused_even_when_its_bytes_are_equal(
    setup: Setup, tmp_path: Path
) -> None:
    elsewhere = tmp_path / "elsewhere"
    shutil.copytree(setup.published, elsewhere)
    assert folder_hash(elsewhere) == setup.token.source_sha256
    error = refused(
        setup, "registry:read_elsewhere", read_from=elsewhere, published=setup.published
    )
    assert str(setup.published) in error.message
    assert "claude plugin marketplace add" in error.message


def test_a_folder_read_with_no_published_one_is_refused(setup: Setup) -> None:
    refused(setup, "registry:read_elsewhere", read_from=setup.published)
    refused(setup, "registry:read_elsewhere", read_from=setup.cache)


def test_a_stale_cache_copy_does_not_matter_when_claude_reads_the_published_folder(
    setup: Setup,
) -> None:
    copies.tamper(setup.cache)
    verdict = check(setup, read_from=setup.published, listed=True, published=setup.published)
    assert verdict == NativeVerdict(setup.published, setup.token.source_sha256)


def test_two_cache_folders_do_not_matter_when_claude_reads_the_published_folder(
    setup: Setup, tmp_path: Path
) -> None:
    second = copies.cached_copy(tmp_path, setup.published, "2.0.0")
    installs: list[copies.Install] = [
        ("user", path, copies.VERSION) for path in (setup.cache, second)
    ]
    both = setup._replace(registry=copies.registry_of(tmp_path, installs))
    verdict = check(both, read_from=setup.published, published=setup.published)
    assert verdict.install_path == setup.published


def test_the_registry_must_still_confirm_a_folder_read_in_place(
    setup: Setup, tmp_path: Path
) -> None:
    newer = copies.registry_of(tmp_path, [("user", setup.cache, copies.VERSION)], version=3)
    empty = copies.registry_of(tmp_path, [])
    for registry, observed in ((newer, "unknown_version"), (empty, "no_entry")):
        changed = setup._replace(registry=registry)
        refused(
            changed, f"registry:{observed}", read_from=setup.published, published=setup.published
        )


def test_a_changed_published_folder_is_refused_when_claude_reads_it(setup: Setup) -> None:
    copies.tamper(setup.published)
    mismatched(setup, setup.published, read_from=setup.published, published=setup.published)


def test_a_published_folder_that_is_a_link_is_refused(setup: Setup, tmp_path: Path) -> None:
    link = tmp_path / "link"
    link.symlink_to(setup.published)
    refused(setup, "path:symlink", read_from=setup.published, published=link)


# --- the list did not confirm the plugin, or names no folder -------------------------------------


@pytest.mark.parametrize("with_published", [False, True])
def test_a_plugin_the_list_did_not_confirm_is_refused(setup: Setup, with_published: bool) -> None:
    published = setup.published if with_published else None
    refused(setup, "registry:unlisted", listed=False, published=published)
    refused(setup, "registry:unlisted", listed=False, published=published, read_from=published)


def test_the_refuse_policy_still_comes_first(setup: Setup) -> None:
    error = copies.refusal_of(lambda: check(setup, listed=False, policy="refuse"))
    copies.assert_refused(error, "native_installs_refused")


def test_with_no_folder_named_a_changed_published_folder_is_refused(setup: Setup) -> None:
    copies.tamper(setup.published)
    mismatched(setup, setup.published, listed=True, published=setup.published)


def test_with_no_folder_named_the_registered_copy_is_still_checked(setup: Setup) -> None:
    verdict = check(setup, listed=True, published=setup.published)
    assert verdict == NativeVerdict(setup.cache, setup.token.source_sha256)
    copies.tamper(setup.cache)
    mismatched(setup, setup.cache, listed=True, published=setup.published)


def test_all_new_arguments_default_to_the_old_behaviour(setup: Setup) -> None:
    old = check(setup)
    assert old == check(setup, read_from=None, listed=None, published=None)
    assert old == NativeVerdict(setup.cache, setup.token.source_sha256)


# --- what the adapter owes the check --------------------------------------------------------------


def project_apply(world: TempWorld, *rows: dict[str, object]) -> OpResult:
    result, _ = lists.apply(world, lists.listing(*rows), scope="project")
    return result


def local_row(**changes: object) -> dict[str, object]:
    return lists.row(scope="local", **{"readFromFolder": lists.READ, **changes})


def test_a_row_with_no_folder_beside_an_unreadable_one_is_not_listed(world: TempWorld) -> None:
    rows = (lists.row(), lists.row(readFromFolder=True))
    result, _ = lists.apply(world, lists.listing(*rows))
    assert (result.ok, result.listed, result.read_from) == (True, False, None)


def test_a_row_of_another_project_does_not_count(world: TempWorld) -> None:
    other = local_row(projectPath=str(world.root / "other"), readFromFolder=lists.ELSEWHERE)
    result = project_apply(world, local_row(), other)
    assert (result.listed, result.read_from) == (True, Path(lists.READ))


def test_a_list_that_names_only_another_project_is_not_listed(world: TempWorld) -> None:
    result = project_apply(world, local_row(projectPath=str(world.root / "other")))
    assert (result.listed, result.read_from, result.notes) == (False, None, ("unlisted",))


def test_the_project_of_a_row_is_compared_by_its_real_path(world: TempWorld) -> None:
    alias = world.root / "alias"
    alias.symlink_to(world.root / "repo")
    other = local_row(projectPath=str(world.root / "other"), readFromFolder=lists.ELSEWHERE)
    result = project_apply(world, local_row(projectPath=str(alias)), other)
    assert (result.listed, result.read_from) == (True, Path(lists.READ))


@pytest.mark.parametrize("value", [True, "relative/path", 7])
def test_an_unreadable_project_path_is_not_listed(world: TempWorld, value: object) -> None:
    result = project_apply(world, local_row(projectPath=value))
    assert (result.listed, result.read_from) == (False, None)


class LinkedSourceProbe(applying.NativeProbe):
    """The run's adapters with the real Claude adapter over a linked marketplace source."""

    def __init__(self, cache: applying.Cache, source: Path) -> None:
        super().__init__(cache)
        self.source = source

    def adapters_for(self, applier: DirectoryApplier) -> Mapping[AgentId, AgentAdapter]:
        claude = ClaudeAdapter(
            FakeRunner(()), marketplace_current=lambda name: self.source, applier=applier
        )
        return {**super().adapters_for(applier), "claude-code": claude}


def test_a_linked_source_reaches_the_run_report_with_its_reason(
    apply_world: aw.ApplyWorld, native: applying.Native
) -> None:
    release = apply_world.world.root / "release"
    release.mkdir()
    current = apply_world.world.root / "current"
    current.symlink_to(release)
    probe = LinkedSourceProbe(native.cache, current)
    report = applying.run_native(apply_world, native, [native.op], probe)
    (outcome,) = report.outcomes
    assert outcome.result is not None and outcome.error is not None
    assert "reason:native_source_is_link" in outcome.result.notes
    assert outcome.error.details["reason"] == "native_source_is_link"
    assert "is a link" in outcome.error.message
