"""`ci.run_ci` with no base: every plugin is added, nothing is compared, the head config judges.

What is pinned here:

- With no base (events `local` and `push`) the context has no base, no base view, no base
  `retired.yaml` and no diff; every plugin is an added change and is selected without `all_plugins`.
- Fake MK-010, MK-019, MK-023 and MK-024 (the rules that compare with the base) report nothing and
  add no skipped entry; the same fakes do report once a base exists, so the quiet run is the
  engine's doing and not an empty fake.
- The judging configuration is the head configuration: `load_ci_config` returns one object twice,
  equal to the file on disk, and `head_cfg` defaults to `cfg` inside the context.
- The head commit is the pull request's `head_sha` when there is one (even when git knows another),
  else `git.rev_parse(head)`; neither a pull request nor a git runner is a `ConfigError`, and a ref
  that git refuses comes out as the `GitError` it is.
"""

from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, prworld
from tests.market.support.fakechecks import FakeCheck
from tests.market.support.fakegit import FakeGit
from tests.market.support.fakes import FakeInspector, FakeScanner
from yakiire.market import ci
from yakiire.market.ci_model import Check, CheckContext, CiEvent, CiOptions, PullContext
from yakiire.market.config import parse_config
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.discover import CoreFolderHasher
from yakiire.market.errors import ConfigError, GitError
from yakiire.market.git_port import GitRunner
from yakiire.market.ports import Ports
from yakiire.market.report import CheckFinding, CiReport, finding

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PR_TOOLS: Final = "plugins/always-on/pr-tools"
CONFIG_FILE: Final = "yakiire.market.yaml"
BASE_RULES: Final = ("MK-010", "MK-019", "MK-023", "MK-024")
PULL: Final = PullContext(
    repo="acme/skills", number=7, head_sha="9f3c1d2" + "0" * 33, author="octo"
)


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


def _now() -> datetime:
    return datetime(2026, 12, 20, tzinfo=UTC)


def _ports(git: GitRunner | None) -> Ports:
    return Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=git,
        clock=_now,
    )


class _NeedsBase:
    """A fake of a rule that compares with the base: it says nothing when there is no base view."""

    def __init__(self, check_id: str) -> None:
        self._id = check_id

    @property
    def id(self) -> str:
        return self._id

    @property
    def name(self) -> str:
        return f"needs a base {self._id}"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        if ctx.base_view is None:
            return ()
        return (finding(self._id, "error", "there is a base to compare with"),)


def _run_local(
    root: Path,
    checks: Sequence[Check],
    *,
    event: CiEvent = CiEvent.LOCAL,
    pr: PullContext | None = None,
    git: GitRunner | None = None,
    head: str = "HEAD",
) -> CiReport:
    return ci.run_ci(
        root,
        DEFAULT_CONFIG,
        base=None,
        head=head,
        event=event,
        pr=pr,
        ports=_ports(git),
        checks=checks,
    )


@pytest.mark.parametrize("event", [CiEvent.LOCAL, CiEvent.PUSH])
def test_with_no_base_every_plugin_is_added_and_selected(tmp_path: Path, event: CiEvent) -> None:
    tree = prworld.copy_fixture(tmp_path / "tree")
    git = FakeGit.from_files({"README.md": b"hello\n"})
    probe = FakeCheck("MK-001")
    report = _run_local(tree, [probe], event=event, git=git)
    ctx = probe.contexts[0]
    assert (ctx.base, ctx.base_view, ctx.base_retired, ctx.diff_paths) == (None, None, None, ())
    assert sorted(item.dir_name for item in ctx.plugins) == ["data-analyst", "pr-tools"]
    assert {item.change for item in report.changed_plugins} == {"added"}
    assert len(report.changed_plugins) == 2
    assert ctx.selected == ctx.plugins
    assert report.plugins_checked == 2
    assert (report.base, report.event, report.pr) == (None, event.value, None)
    assert ctx.head_sha == git.rev_parse("HEAD")


def test_the_rules_that_compare_with_the_base_say_nothing_and_skip_nothing(tmp_path: Path) -> None:
    tree = prworld.copy_fixture(tmp_path / "tree")
    git = FakeGit.from_files({"README.md": b"hello\n"})
    report = _run_local(tree, [_NeedsBase(rule) for rule in BASE_RULES], git=git)
    skipped_entries = [item for item in report.checks if item.skipped]
    assert skipped_entries == []
    assert report.checks == ()
    assert (report.summary.errors, report.summary.warnings, report.summary.passed) == (0, 0, 4)
    assert ci.ci_exit_code(report) == 0


@pytest.mark.git
def test_the_same_fakes_report_once_there_is_a_base(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path, head_files={f"{PR_TOOLS}/NOTES.md": b"edited\n"})
    report = ci.run_ci(
        world.root,
        DEFAULT_CONFIG,
        base=world.base,
        head=world.head,
        event=CiEvent.PULL_REQUEST,
        pr=None,
        ports=_ports(world.git),
        checks=[_NeedsBase(rule) for rule in BASE_RULES],
        options=CiOptions(jobs=2),
    )
    assert [item.id for item in report.checks] == list(BASE_RULES)
    assert report.summary.errors == 4
    assert ci.ci_exit_code(report) == 1


def test_the_head_config_is_the_judging_config(tmp_path: Path) -> None:
    tree = prworld.copy_fixture(tmp_path / "tree")
    judging, head_cfg = ci.load_ci_config(tree, base=None, git=None)
    assert judging is head_cfg
    assert judging == parse_config((tree / CONFIG_FILE).read_text(encoding="utf-8"))
    probe = FakeCheck("MK-001")
    _run_local(tree, [probe], pr=PULL)
    assert probe.contexts[0].head_cfg is probe.contexts[0].cfg


def test_the_pull_request_names_the_head_commit_even_when_git_knows_another(tmp_path: Path) -> None:
    tree = prworld.copy_fixture(tmp_path / "tree")
    git = FakeGit.from_files({"README.md": b"hello\n"})
    probe, no_git = FakeCheck("MK-001"), FakeCheck("MK-001")
    report = _run_local(tree, [probe], event=CiEvent.PUSH, pr=PULL, git=git)
    _run_local(tree, [no_git], event=CiEvent.PUSH, pr=PULL)
    assert probe.contexts[0].head_sha == PULL.head_sha != git.rev_parse("HEAD")
    assert no_git.contexts[0].head_sha == PULL.head_sha
    assert report.pr == PULL.number


def test_no_pull_request_and_no_git_cannot_name_the_head_commit(tmp_path: Path) -> None:
    probe = FakeCheck("MK-001")
    with pytest.raises(ConfigError):
        _run_local(prworld.copy_fixture(tmp_path / "tree"), [probe])
    assert probe.contexts == []


def test_a_head_ref_that_git_refuses_comes_out_as_the_git_error(tmp_path: Path) -> None:
    tree = prworld.copy_fixture(tmp_path / "tree")
    git = FakeGit.from_files({"README.md": b"hello\n"})
    with pytest.raises(GitError) as caught:
        _run_local(tree, [FakeCheck("MK-001")], git=git, head="bad ref!")
    assert "bad ref" not in str(caught.value)
