"""`ci.run_ci`: selection, threads, the shared lock, crash handling and the two configurations.

What is pinned here:

- Only the plugins a change adds, modifies or moves are checked, a moved plugin at its new path, and
  `all_plugins` checks every head plugin and puts every base plugin in the base view.
- `jobs=1` and `jobs=4` give a byte-identical `report_to_json` for fake checks that sleep for
  different times, the findings come out in `sort_findings` order, and the checks run on threads of
  this process (a `ProcessPoolExecutor` would leave the recorded contexts empty).
- A lock probe shows that two port calls never overlap under the engine, and that the probe does
  see an overlap when the ports are not locked; `locked_ports` covers EVERY method of `GitRunner`.
- A check that raises a plain exception, or returns something that is not a finding, ends the run
  with `CheckCrashed('MK-0nn crashed')` (exit 2, no report, no text of the cause); a `MarketError`,
  a `ConfigError` or a `HashRefused` of a check comes out as the very same object; when several
  checks fail the one with the lowest id wins at any `jobs`.
- A base without a git runner is a `ConfigError`; the judging configuration is read at the base ref
  and not from the disk; the injected finder, validator and binary reach the context.
- The engine writes nothing below the root, and `ci.py` names no `multiprocessing` and no
  `ProcessPoolExecutor`.

Mutants this module is written to catch (each is a one-line change to ci.py): a process pool instead
of a thread pool, no `sort_findings`, a check that raises recorded as a pass, no lock around the
ports, the base configuration read from the disk, and a base without git that does not raise.
"""

import ast
import inspect
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, cast

import pytest

from tests.market.support import fakechecks, fixtures, prworld
from tests.market.support.fakechecks import FakeCheck, LockProbe, ProbeCheck
from tests.market.support.fakes import FakeInspector, FakeScanner
from yakiire.core.folderhash import HashRefusalReason, HashRefused
from yakiire.market import ci
from yakiire.market.ci_model import (
    Check,
    CheckContext,
    CheckCrashed,
    CiEvent,
    CiOptions,
    ClaudeMode,
    ClaudeUnavailable,
    PullContext,
    SurfaceHit,
    ValidatorOutcomeLike,
)
from yakiire.market.config import parse_config
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig
from yakiire.market.discover import CoreFolderHasher
from yakiire.market.errors import ConfigError, GitError, GitHubApiError, LayoutError, exit_code_of
from yakiire.market.git_port import (
    ArchiveCaps,
    ArchiveResult,
    DiffEntry,
    GitRunner,
    Identity,
    TreeEntry,
    TreeFile,
)
from yakiire.market.ports import Ports
from yakiire.market.report import (
    CheckFinding,
    CiReport,
    Severity,
    finding,
    report_to_json,
    skipped,
    sort_findings,
)

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PR_TOOLS: Final = "plugins/always-on/pr-tools"
DATA_ANALYST: Final = "plugins/domain/data/data-analyst"
CONFIG_FILE: Final = "yakiire.market.yaml"
ZERO_SHA: Final = "0" * 40
PULL: Final = PullContext(
    repo="acme/skills", number=7, head_sha="9f3c1d2" + "0" * 33, author="octo"
)
HELD_S: Final = 0.05


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


def _now() -> datetime:
    return datetime(2026, 12, 20, tzinfo=UTC)


def _ports(git: GitRunner | None = None) -> Ports:
    return Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=git,
        clock=_now,
    )


def _tree(tmp_path: Path) -> Path:
    return prworld.copy_fixture(tmp_path / "tree")


def _run(
    root: Path,
    checks: Sequence[Check],
    *,
    base: str | None = None,
    head: str = "HEAD",
    event: CiEvent = CiEvent.LOCAL,
    pr: PullContext | None = PULL,
    ports: Ports | None = None,
    cfg: MarketConfig = DEFAULT_CONFIG,
    head_cfg: MarketConfig | None = None,
    options: CiOptions | None = None,
    claude_validate: ClaudeMode | str = ClaudeMode.AUTO,
) -> CiReport:
    """A run with no base and a pull request by default, so that no git runner is needed."""
    return ci.run_ci(
        root,
        cfg,
        base=base,
        head=head,
        event=event,
        pr=pr,
        ports=_ports() if ports is None else ports,
        claude_validate=claude_validate,
        options=options,
        head_cfg=head_cfg,
        checks=checks,
    )


def _suite() -> list[FakeCheck]:
    return [
        FakeCheck("MK-001", [finding("MK-001", "info", "a note", plugin="alpha")], sleep_s=HELD_S),
        FakeCheck("MK-002", [finding("MK-002", "error", "broken", path="plugins/core/beta")]),
        FakeCheck("MK-003", [finding("MK-003", "warn", "careful")], sleep_s=0.02),
        FakeCheck("MK-004", [skipped("MK-004", "missing-capability", "no finder")], sleep_s=0.01),
        FakeCheck(
            "MK-005",
            [skipped("MK-005", "not-applicable", "not here"), finding("MK-005", "warn", "second")],
            sleep_s=0.03,
        ),
    ]


class _Junk:
    """A check whose answer is not a sequence of findings."""

    def __init__(self, check_id: str, answer: object) -> None:
        self._id = check_id
        self._answer = answer

    @property
    def id(self) -> str:
        return self._id

    @property
    def name(self) -> str:
        return "junk"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        return cast(Sequence[CheckFinding], self._answer)


# --- selection ----------------------------------------------------------------------------------


@pytest.mark.git
def test_only_the_changed_plugin_is_checked_unless_all_plugins(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path, head_files={f"{PR_TOOLS}/NOTES.md": b"edited\n"})
    probe, every = FakeCheck("MK-001"), FakeCheck("MK-001")
    event = CiEvent.PULL_REQUEST
    ports = _ports(world.git)
    one = _run(
        world.root, [probe], base=world.base, head=world.head, event=event, pr=None, ports=ports
    )
    both = _run(
        world.root,
        [every],
        base=world.base,
        head=world.head,
        event=event,
        pr=None,
        ports=ports,
        options=CiOptions(all_plugins=True),
    )
    ctx, wide = probe.contexts[0], every.contexts[0]
    assert [item.dir_name for item in ctx.selected] == ["pr-tools"]
    assert one.plugins_checked == 1
    assert sorted(item.dir_name for item in ctx.plugins) == ["data-analyst", "pr-tools"]
    assert [(item.name, item.change) for item in one.changed_plugins] == [("pr-tools", "modified")]
    assert ctx.base_view is not None and set(ctx.base_view.plugins) == {"pr-tools"}
    assert ctx.head_sha == world.head and ctx.base == world.base
    assert sorted(item.dir_name for item in wide.selected) == ["data-analyst", "pr-tools"]
    assert both.plugins_checked == 2
    assert wide.base_view is not None
    assert set(wide.base_view.plugins) == {"data-analyst", "pr-tools"}


@pytest.mark.git
def test_a_moved_plugin_is_checked_at_its_new_path(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path, head_files=[prworld.Move(PR_TOOLS, "plugins/core/pr-tools")])
    probe = FakeCheck("MK-001")
    report = _run(
        world.root,
        [probe],
        base=world.base,
        head=world.head,
        event=CiEvent.PULL_REQUEST,
        pr=None,
        ports=_ports(world.git),
    )
    ctx = probe.contexts[0]
    assert [item.path for item in ctx.selected] == ["plugins/core/pr-tools"]
    assert [(item.path, item.change) for item in report.changed_plugins] == [
        ("plugins/core/pr-tools", "moved")
    ]
    assert {entry.status for entry in ctx.diff_paths} == {"A", "D"}


@pytest.mark.git
def test_the_report_names_the_refs_the_event_and_the_pull_request(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path, head_files={f"{PR_TOOLS}/NOTES.md": b"edited\n"})
    report = _run(
        world.root,
        [],
        base=world.base,
        head=world.head,
        event=CiEvent.PULL_REQUEST,
        ports=_ports(world.git),
    )
    assert (report.base, report.head, report.event, report.pr) == (
        world.base,
        world.head,
        "pull_request",
        7,
    )
    assert report.schema == "yakiire.market.ci/1"


# --- threads, order and the lock ----------------------------------------------------------------


@pytest.mark.parametrize("strict", [False, True])
def test_jobs_one_and_four_give_the_same_bytes_in_sorted_order(
    tmp_path: Path, strict: bool
) -> None:
    tree = _tree(tmp_path)
    serial, parallel = _suite(), _suite()
    one = _run(tree, serial, options=CiOptions(jobs=1, strict_skips=strict))
    four = _run(tree, parallel, options=CiOptions(jobs=4, strict_skips=strict))
    assert report_to_json(one) == report_to_json(four)
    assert one.checks[0].severity is Severity.ERROR
    assert one.summary.errors == (2 if strict else 1)
    assert ci.ci_exit_code(one) == 1
    threads = {name for check in parallel for name in check.threads}
    assert len(threads) > 1
    assert len({name for check in serial for name in check.threads}) == 1
    assert all(name.startswith(ci.THREAD_PREFIX) for name in threads)
    assert all(len(check.contexts) == 1 for check in (*serial, *parallel))


def test_the_findings_are_the_sorted_findings_of_every_check(tmp_path: Path) -> None:
    raw = [item for check in _suite() for item in check.run(fakechecks.make_context())]
    report = _run(_tree(tmp_path), _suite(), options=CiOptions(jobs=4))
    assert report.checks == sort_findings(raw)
    assert list(report.checks) != raw
    assert (report.summary.errors, report.summary.warnings) == (1, 2)


def test_two_port_calls_never_overlap_under_the_engine(tmp_path: Path) -> None:
    probe = LockProbe()
    checks = [ProbeCheck(f"MK-00{number}") for number in range(1, 6)]
    _run(_tree(tmp_path), checks, ports=fakechecks.probe_ports(probe), options=CiOptions(jobs=4))
    inside = [
        (port, thread) for port, thread in probe.visits if thread.startswith(ci.THREAD_PREFIX)
    ]
    assert len(inside) == 5 * 4
    assert len({thread for _, thread in inside}) > 1
    assert probe.max_inside == 1


def test_the_probe_sees_an_overlap_when_the_ports_are_not_locked() -> None:
    probe = LockProbe()
    ctx = fakechecks.make_context(ports=fakechecks.probe_ports(probe))
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda number: ProbeCheck(f"MK-00{number}").run(ctx), range(1, 5)))
    assert probe.max_inside > 1


class _ProbedGit:
    """A `GitRunner` that visits a probe on every method and answers fixed values."""

    def __init__(self, probe: LockProbe) -> None:
        self._probe = probe

    def rev_parse(self, ref: str) -> str:
        self._probe.visit("rev_parse")
        return ZERO_SHA

    def show(self, ref: str, path: str, *, max_bytes: int) -> bytes:
        self._probe.visit("show")
        return b""

    def ls_tree(self, ref: str, *, subpath: str | None = None) -> tuple[TreeEntry, ...]:
        self._probe.visit("ls_tree")
        return ()

    def diff_name_status(self, base: str, head: str) -> tuple[DiffEntry, ...]:
        self._probe.visit("diff_name_status")
        return ()

    def archive_to(self, ref: str, subpath: str, dest: Path, caps: ArchiveCaps) -> ArchiveResult:
        self._probe.visit("archive_to")
        return ArchiveResult(0, 0, ())

    def tag_commit(self, name: str) -> str | None:
        self._probe.visit("tag_commit")
        return None

    def create_tag(self, name: str, commit: str) -> None:
        self._probe.visit("create_tag")

    def hash_object(self, data: bytes) -> str:
        self._probe.visit("hash_object")
        return ZERO_SHA

    def write_tree(self, files: object, *, base_tree: str | None = None) -> str:
        self._probe.visit("write_tree")
        return ZERO_SHA

    def commit_tree(
        self,
        tree: str,
        parents: Sequence[str],
        message: str,
        *,
        identity: Identity,
        when: datetime,
    ) -> str:
        self._probe.visit("commit_tree")
        return ZERO_SHA


GIT_CALLS: Final[dict[str, Callable[[GitRunner], object]]] = {
    "rev_parse": lambda git: git.rev_parse("HEAD"),
    "show": lambda git: git.show("HEAD", "a.txt", max_bytes=1),
    "ls_tree": lambda git: git.ls_tree("HEAD"),
    "diff_name_status": lambda git: git.diff_name_status("main", "HEAD"),
    "archive_to": lambda git: git.archive_to("HEAD", "plugins", Path("dest"), ArchiveCaps()),
    "tag_commit": lambda git: git.tag_commit("x--v1.0.0"),
    "create_tag": lambda git: git.create_tag("x--v1.0.0", ZERO_SHA),
    "hash_object": lambda git: git.hash_object(b"x"),
    "write_tree": lambda git: git.write_tree({"a": TreeFile(b"x")}, base_tree=None),
    "commit_tree": lambda git: git.commit_tree(
        ZERO_SHA, [], "m", identity=Identity("n", "n@example.org"), when=_now()
    ),
}


def test_the_table_of_git_calls_covers_every_method_of_git_runner() -> None:
    methods = {
        name for name, _ in inspect.getmembers(GitRunner, inspect.isfunction) if name[0] != "_"
    }
    assert set(GIT_CALLS) == methods


@pytest.mark.parametrize("name", sorted(GIT_CALLS))
def test_every_git_method_runs_behind_the_shared_lock(name: str) -> None:
    probe = LockProbe(hold_s=0.01)
    ports = ci.locked_ports(_ports(_ProbedGit(probe)))
    git, call = ports.git, GIT_CALLS[name]
    assert git is not None
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda _: call(git), range(4)))
    assert [port for port, _ in probe.visits] == [name] * 4
    assert probe.max_inside == 1


def test_the_git_probe_sees_an_overlap_without_the_lock() -> None:
    probe = LockProbe(hold_s=0.01)
    git = _ProbedGit(probe)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda _: git.rev_parse("HEAD"), range(4)))
    assert probe.max_inside > 1


def test_hasher_inspector_scanner_and_git_share_one_lock() -> None:
    probe = LockProbe(hold_s=0.01)
    ports = ci.locked_ports(replace(fakechecks.probe_ports(probe), git=_ProbedGit(probe)))
    git = ports.git
    assert git is not None
    calls: list[Callable[[], object]] = [
        lambda: ports.hasher.manifest(Path(".")),
        lambda: ports.inspector.inspect(Path(".")),
        lambda: ports.scanner.scan(Path(".")),
        lambda: git.rev_parse("HEAD"),
    ]
    with ThreadPoolExecutor(max_workers=8) as pool:
        for future in [pool.submit(call) for call in calls * 3]:
            future.result()
    assert len(probe.visits) == 12
    assert probe.max_inside == 1
    assert ports.clock() == fakechecks.CLOCK_TIME


def test_a_missing_git_stays_missing_behind_the_lock() -> None:
    assert ci.locked_ports(_ports(None)).git is None


# --- crashes and errors -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "error",
    [ValueError("secret-detail"), KeyError("secret-detail"), OSError("secret-detail")],
    ids=["value", "key", "os"],
)
def test_a_plain_exception_of_a_check_crashes_the_run_with_its_id_only(
    tmp_path: Path, error: Exception
) -> None:
    checks = [FakeCheck("MK-001"), FakeCheck("MK-003", raises=error), FakeCheck("MK-005")]
    with pytest.raises(CheckCrashed) as caught:
        _run(_tree(tmp_path), checks, options=CiOptions(jobs=4))
    assert str(caught.value) == "MK-003 crashed"
    assert "secret-detail" not in str(caught.value)
    assert caught.value.check_id == "MK-003"
    assert exit_code_of(caught.value) == 2


@pytest.mark.parametrize("answer", [None, ("not a finding",), 5], ids=["none", "text", "number"])
def test_an_answer_that_is_not_a_list_of_findings_crashes_the_run(
    tmp_path: Path, answer: object
) -> None:
    with pytest.raises(CheckCrashed, match=r"^MK-007 crashed$"):
        _run(_tree(tmp_path), [_Junk("MK-007", answer)])


RAISED: Final[dict[str, Exception]] = {
    "git": GitError("show", 1, "detail"),
    "layout": LayoutError("bad layout"),
    "config": ConfigError("bad config"),
    "hash": HashRefused(next(iter(HashRefusalReason)), "too big"),
    "github": GitHubApiError("api"),
    "claude": ClaudeUnavailable(),
}


@pytest.mark.parametrize("jobs", [1, 4])
@pytest.mark.parametrize("name", sorted(RAISED))
def test_an_exit_two_error_of_a_check_comes_out_as_the_same_object(
    tmp_path: Path, name: str, jobs: int
) -> None:
    error = RAISED[name]
    checks = [FakeCheck("MK-001"), FakeCheck("MK-002", raises=error)]
    with pytest.raises(type(error)) as caught:
        _run(_tree(tmp_path), checks, options=CiOptions(jobs=jobs))
    assert caught.value is error
    assert exit_code_of(caught.value) == 2


@pytest.mark.parametrize("jobs", [1, 4])
def test_when_several_checks_fail_the_lowest_id_decides(tmp_path: Path, jobs: int) -> None:
    checks = [
        FakeCheck("MK-009", raises=GitError("show", 1)),
        FakeCheck("MK-002", raises=ValueError("slow"), sleep_s=HELD_S),
        FakeCheck("MK-005"),
    ]
    with pytest.raises(CheckCrashed) as caught:
        _run(_tree(tmp_path), checks, options=CiOptions(jobs=jobs))
    assert str(caught.value) == "MK-002 crashed"


# --- the configurations -------------------------------------------------------------------------


def test_a_base_without_a_git_runner_is_a_config_error(tmp_path: Path) -> None:
    probe = FakeCheck("MK-001")
    with pytest.raises(ConfigError, match=f"^{ci.NEEDS_GIT}$"):
        _run(_tree(tmp_path), [probe], base="main", event=CiEvent.PULL_REQUEST)
    with pytest.raises(ConfigError, match=f"^{ci.NEEDS_GIT}$"):
        ci.load_ci_config(_tree(tmp_path / "again"), base="main", git=None)
    assert probe.contexts == []


@pytest.mark.git
def test_the_judging_config_is_read_at_the_base_ref_and_not_from_the_disk(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path)
    disk = world.root / CONFIG_FILE
    text = disk.read_text(encoding="utf-8")
    assert "max_files: 10000" in text
    disk.write_text(text.replace("max_files: 10000", "max_files: 5000"), encoding="utf-8")
    judging, head_cfg = ci.load_ci_config(world.root, base=world.base, git=world.git)
    assert judging.limits.max_files == 10000
    assert head_cfg.limits.max_files == 5000
    assert judging == parse_config(
        world.git.show(world.base, CONFIG_FILE, max_bytes=1 << 20).decode()
    )
    kept, default = FakeCheck("MK-001"), FakeCheck("MK-001")
    for check, own in ((kept, head_cfg), (default, None)):
        _run(
            world.root,
            [check],
            base=world.base,
            head=world.head,
            event=CiEvent.PULL_REQUEST,
            pr=None,
            ports=_ports(world.git),
            cfg=judging,
            head_cfg=own,
        )
    assert kept.contexts[0].cfg is judging and kept.contexts[0].head_cfg is head_cfg
    assert default.contexts[0].head_cfg is judging


def test_the_context_carries_the_injected_helpers_and_the_mode(tmp_path: Path) -> None:
    class _Outcome:
        status = "ok"
        findings: Sequence[object] = ()
        reason = None

    def finder(root: Path) -> Sequence[SurfaceHit]:
        return ()

    def validator(root: Path, model: str | None, timeout: float) -> ValidatorOutcomeLike:
        return cast(ValidatorOutcomeLike, _Outcome())

    probe = FakeCheck("MK-001")
    ci.run_ci(
        _tree(tmp_path),
        DEFAULT_CONFIG,
        base=None,
        head="HEAD",
        event=CiEvent.PUSH,
        pr=PULL,
        ports=_ports(),
        claude_validate="never",
        claude_bin="/opt/claude",
        mcp_finder=finder,
        claude_validator=validator,
        checks=[probe],
    )
    ctx = probe.contexts[0]
    assert (ctx.mcp_finder, ctx.claude_validator, ctx.claude_bin) == (
        finder,
        validator,
        "/opt/claude",
    )
    assert (
        ctx.claude_validate is ClaudeMode.NEVER and ctx.event is CiEvent.PUSH and ctx.github is None
    )


def test_an_unknown_claude_mode_is_a_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        _run(_tree(tmp_path), [], claude_validate="maybe")


# --- exit code, empty runs, the root ------------------------------------------------------------


@pytest.mark.parametrize(
    ("findings", "strict", "exit_code"),
    [
        ([], False, 0),
        ([finding("MK-001", "warn", "only a warning")], False, 0),
        ([finding("MK-001", "error", "broken")], False, 1),
        ([skipped("MK-001", "missing-capability", "no tool")], False, 0),
        ([skipped("MK-001", "missing-capability", "no tool")], True, 1),
        ([skipped("MK-001", "not-applicable", "not here")], True, 0),
    ],
    ids=["clean", "warn", "error", "skip", "strict-skip", "strict-not-applicable"],
)
def test_the_exit_code_is_one_exactly_when_an_error_finding_remains(
    tmp_path: Path, findings: list[CheckFinding], strict: bool, exit_code: int
) -> None:
    report = _run(
        _tree(tmp_path), [FakeCheck("MK-001", findings)], options=CiOptions(strict_skips=strict)
    )
    assert ci.ci_exit_code(report) == exit_code
    assert (report.summary.errors > 0) == (exit_code == 1)


def test_an_explicit_empty_list_of_checks_runs_no_check(tmp_path: Path) -> None:
    report = _run(_tree(tmp_path), [])
    assert report.checks == () and report.summary.passed == 0
    assert ci.ci_exit_code(report) == 0


def test_the_registry_is_used_only_when_no_checks_are_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    registered = FakeCheck("MK-001")
    monkeypatch.setattr(ci, "all_checks", lambda: (registered,))
    tree = _tree(tmp_path)
    empty = _run(tree, [])
    assert registered.contexts == [] and empty.summary.passed == 0
    full = ci.run_ci(
        tree,
        DEFAULT_CONFIG,
        base=None,
        head="HEAD",
        event=CiEvent.LOCAL,
        pr=PULL,
        ports=_ports(),
    )
    assert len(registered.contexts) == 1 and full.summary.passed == 1


def _bytes_below(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_the_engine_writes_nothing_below_the_root(tmp_path: Path) -> None:
    tree = _tree(tmp_path)
    before, folders = _bytes_below(tree), sorted(tree.rglob("*"))
    _run(tree, _suite(), options=CiOptions(jobs=4, all_plugins=True))
    assert _bytes_below(tree) == before
    assert sorted(tree.rglob("*")) == folders


def test_ci_names_no_process_pool_and_uses_threads() -> None:
    names: set[str] = set()
    for node in ast.walk(ast.parse(Path(inspect.getfile(ci)).read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(part for alias in node.names for part in alias.name.split("."))
        elif isinstance(node, ast.ImportFrom):
            names.update((node.module or "").split("."))
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    assert not names & {"multiprocessing", "ProcessPoolExecutor", "subprocess"}
    assert "ThreadPoolExecutor" in names
