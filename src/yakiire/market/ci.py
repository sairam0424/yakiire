"""The CI engine of the marketplace: `run_ci`, the locked ports and the loading of the two configs.

`run_ci` builds one `CheckContext` from a checkout and two refs, runs every check against it and
returns a `CiReport`. It never writes to `root`, starts no process and calls no network; what a
check needs from hashing, linting, scanning and git arrives through the `Ports` of the context.

- Order of work: a base needs a git runner (else `ConfigError`); the head commit is the one of the
  pull request, else `git.rev_parse(head)`; the head plugins are discovered; with a base the diff,
  the base plugins (only the touched ones, or all with `all_plugins`, plus every always-on one) and
  the base `retired.yaml` are read; the change set and the selected plugins follow from them.
- The checks run on a `ThreadPoolExecutor` of `options.jobs` threads, never on processes. Every
  call into a port goes through ONE shared lock (`locked_ports`), so an adapter need not be
  thread-safe, and two checks never overlap inside a hasher, an inspector, a scanner or git.
- The findings of all checks are sorted by `sort_findings`, so `jobs=1` and `jobs=4` give a
  byte-identical `report_to_json`. `options.strict_skips` converts the skips that mean a missing
  capability before the sort, and the summary counts the result.
- A check returns findings for bad plugin content and never raises for it. An error that maps to
  exit code 2 (`MarketError`, `ConfigError`, `HashRefused`: `errors.exit_code_of`) propagates
  unchanged; any other exception becomes `CheckCrashed('MK-0nn')` naming only the check id, and the
  run has no report. Every check is waited for first, then the failure of the check with the lowest
  id wins, so the outcome does not depend on `jobs` or on timing.
- PROPOSAL: `checks=None` means the registry; an explicit empty list means no check at all (the
  literal `checks or all_checks()` would run the registry for an empty list).
- PROPOSAL: the mirror of the base plugins lives in a temporary folder that exists for the whole
  run. Its place is chosen by the standard library (`tempfile`, which looks at the temporary
  directory settings of the platform); the engine itself reads no environment variable.

`load_ci_config` loads the judging configuration (the base ref when there is a base, so a change
cannot loosen the rules it is judged by) and the head configuration (D-S02-8).
"""

import tempfile
import threading
from collections.abc import Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import AbstractContextManager
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Final

from yakiire.market import config_load, snapshot
from yakiire.market.checks.registry import all_checks, ordered_checks
from yakiire.market.ci_model import (
    AreaEntry,
    BaseView,
    Check,
    CheckContext,
    CheckCrashed,
    CiEvent,
    CiOptions,
    ClaudeMode,
    ClaudeValidator,
    McpFinder,
    PullContext,
    RetiredLoad,
)
from yakiire.market.ci_summary import apply_strict_skips, summarize
from yakiire.market.config_model import MarketConfig
from yakiire.market.discover import discover_plugins
from yakiire.market.errors import MARKET_EXIT_CODE, ConfigError, exit_code_of
from yakiire.market.gh_port import GitHubPort
from yakiire.market.git_port import (
    ArchiveCaps,
    ArchiveResult,
    DiffEntry,
    GitRunner,
    Identity,
    TreeEntry,
    TreeFile,
)
from yakiire.market.models import Tier
from yakiire.market.ports import (
    FolderHasherPort,
    LintCounts,
    PluginScannerPort,
    Ports,
    ScanVerdict,
    SkillDoc,
    SkillInspector,
    TreeManifestLike,
)
from yakiire.market.report import CI_SCHEMA, CheckFinding, CiReport, sort_findings

__all__ = [
    "ci_exit_code",
    "load_ci_config",
    "locked_ports",
    "run_ci",
]

EXIT_CLEAN: Final = 0
EXIT_ERRORS: Final = 1
THREAD_PREFIX: Final = "yakiire-market-ci"
WORKDIR_PREFIX: Final = "yakiire-market-base-"
NEEDS_GIT: Final = "a base ref needs a git runner"
NEEDS_HEAD: Final = "the head commit needs a git runner or a pull request"
BAD_CLAUDE_MODE: Final = "--claude-validate must be auto, always or never"

type _Guard = AbstractContextManager[bool]


# --- the configurations -------------------------------------------------------------------------


def load_ci_config(
    root: Path, *, base: str | None, git: GitRunner | None
) -> tuple[MarketConfig, MarketConfig]:
    """The judging configuration and the head configuration of a run, as `(judging, head)`.

    With a base the judging configuration is read at the base ref through `git` (never from the
    disk) and the head configuration from `root`; with no base both are the head configuration, the
    one object twice. A base without a git runner, and any file that cannot be read or parsed, is a
    `ConfigError`.
    """
    if base is None:
        head_cfg = config_load.load_config(root)
        return head_cfg, head_cfg
    if git is None:
        raise ConfigError(NEEDS_GIT)
    judging = config_load.load_config(root, ref=base, git=git)
    return judging, config_load.load_config(root)


# --- the ports behind one lock ------------------------------------------------------------------


class _LockedHasher:
    __slots__ = ("_guard", "_inner")

    def __init__(self, inner: FolderHasherPort, guard: _Guard) -> None:
        self._inner = inner
        self._guard = guard

    def manifest(self, path: Path, *, budget_bytes: int | None = None) -> TreeManifestLike:
        with self._guard:
            return self._inner.manifest(path, budget_bytes=budget_bytes)


class _LockedInspector:
    __slots__ = ("_guard", "_inner")

    def __init__(self, inner: SkillInspector, guard: _Guard) -> None:
        self._inner = inner
        self._guard = guard

    def inspect(self, d: Path) -> SkillDoc:
        with self._guard:
            return self._inner.inspect(d)

    def lint(self, d: Path, tier: Tier) -> LintCounts:
        with self._guard:
            return self._inner.lint(d, tier)


class _LockedScanner:
    __slots__ = ("_guard", "_inner")

    def __init__(self, inner: PluginScannerPort, guard: _Guard) -> None:
        self._inner = inner
        self._guard = guard

    def scan(self, d: Path) -> ScanVerdict:
        with self._guard:
            return self._inner.scan(d)


class _LockedGit:
    """Every method of `GitRunner`, one by one, behind the shared lock (write methods included)."""

    __slots__ = ("_guard", "_inner")

    def __init__(self, inner: GitRunner, guard: _Guard) -> None:
        self._inner = inner
        self._guard = guard

    def rev_parse(self, ref: str) -> str:
        with self._guard:
            return self._inner.rev_parse(ref)

    def show(self, ref: str, path: str, *, max_bytes: int) -> bytes:
        with self._guard:
            return self._inner.show(ref, path, max_bytes=max_bytes)

    def ls_tree(self, ref: str, *, subpath: str | None = None) -> tuple[TreeEntry, ...]:
        with self._guard:
            return self._inner.ls_tree(ref, subpath=subpath)

    def diff_name_status(self, base: str, head: str) -> tuple[DiffEntry, ...]:
        with self._guard:
            return self._inner.diff_name_status(base, head)

    def archive_to(self, ref: str, subpath: str, dest: Path, caps: ArchiveCaps) -> ArchiveResult:
        with self._guard:
            return self._inner.archive_to(ref, subpath, dest, caps)

    def tag_commit(self, name: str) -> str | None:
        with self._guard:
            return self._inner.tag_commit(name)

    def create_tag(self, name: str, commit: str) -> None:
        with self._guard:
            self._inner.create_tag(name, commit)

    def hash_object(self, data: bytes) -> str:
        with self._guard:
            return self._inner.hash_object(data)

    def write_tree(self, files: Mapping[str, TreeFile], *, base_tree: str | None = None) -> str:
        with self._guard:
            return self._inner.write_tree(files, base_tree=base_tree)

    def commit_tree(
        self,
        tree: str,
        parents: Sequence[str],
        message: str,
        *,
        identity: Identity,
        when: datetime,
    ) -> str:
        with self._guard:
            return self._inner.commit_tree(tree, parents, message, identity=identity, when=when)


def locked_ports(ports: Ports) -> Ports:
    """The same ports with ONE shared lock around every call into hasher, inspector, scanner, git.

    The clock is not locked: it is a pure callable. A missing git stays missing.
    """
    guard = threading.RLock()
    return replace(
        ports,
        hasher=_LockedHasher(ports.hasher, guard),
        inspector=_LockedInspector(ports.inspector, guard),
        scanner=_LockedScanner(ports.scanner, guard),
        git=None if ports.git is None else _LockedGit(ports.git, guard),
    )


# --- the snapshot of head and base --------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _BaseSide:
    diff: tuple[DiffEntry, ...]
    view: BaseView
    retired: RetiredLoad


def _need_git(ports: Ports) -> GitRunner:
    if ports.git is None:
        raise ConfigError(NEEDS_GIT)
    return ports.git


def _head_sha(head: str, pr: PullContext | None, ports: Ports) -> str:
    if pr is not None:
        return pr.head_sha
    if ports.git is None:
        raise ConfigError(NEEDS_HEAD)
    return ports.git.rev_parse(head)


def _base_plugin_paths(git: GitRunner, base: str) -> frozenset[str]:
    """Every plugin folder the base tree holds (what `all_plugins` needs in the base view)."""
    roots = (snapshot.plugin_root(entry.path) for entry in git.ls_tree(base))
    return frozenset(root for root in roots if root is not None)


def _base_side(
    base: str,
    head: str,
    cfg: MarketConfig,
    ports: Ports,
    options: CiOptions,
    workdir: Path,
) -> _BaseSide:
    git = _need_git(ports)
    diff = tuple(git.diff_name_status(base, head))
    wanted = (
        _base_plugin_paths(git, base)
        if options.all_plugins
        else snapshot.touched_plugin_paths(diff)
    )
    view = snapshot.build_base_view(git, base, cfg, ports, wanted_paths=wanted, workdir=workdir)
    retired = snapshot.read_retired_at(git, base, max_bytes=cfg.limits.max_config_bytes)
    return _BaseSide(diff, view, retired)


# --- running the checks -------------------------------------------------------------------------


def _collect(check: Check, future: Future[Sequence[CheckFinding]]) -> tuple[CheckFinding, ...]:
    """The findings of one finished check; its failure ends the run as the contract says."""
    try:
        found = tuple(future.result())
    except Exception as exc:
        if exit_code_of(exc) == MARKET_EXIT_CODE:
            raise
        raise CheckCrashed(check.id) from exc
    if not all(isinstance(item, CheckFinding) for item in found):
        raise CheckCrashed(check.id)
    return found


def _run_checks(checks: Sequence[Check], ctx: CheckContext, jobs: int) -> tuple[CheckFinding, ...]:
    if not checks:
        return ()
    with ThreadPoolExecutor(max_workers=jobs, thread_name_prefix=THREAD_PREFIX) as pool:
        futures = [pool.submit(check.run, ctx) for check in checks]
    chunks = [_collect(check, future) for check, future in zip(checks, futures, strict=True)]
    return tuple(item for chunk in chunks for item in chunk)


def _as_mode(value: ClaudeMode | str) -> ClaudeMode:
    try:
        return ClaudeMode(value)
    except ValueError:
        raise ConfigError(BAD_CLAUDE_MODE) from None


def run_ci(
    root: Path,
    cfg: MarketConfig,
    *,
    base: str | None,
    head: str,
    event: CiEvent,
    pr: PullContext | None,
    ports: Ports,
    claude_validate: ClaudeMode | str = ClaudeMode.AUTO,
    github: GitHubPort | None = None,
    options: CiOptions | None = None,
    head_cfg: MarketConfig | None = None,
    claude_bin: str | None = None,
    mcp_finder: McpFinder | None = None,
    claude_validator: ClaudeValidator | None = None,
    checks: Sequence[Check] | None = None,
) -> CiReport:
    """Run the checks of the marketplace against `root` and return the report.

    `cfg` is the JUDGING configuration (the base one when there is a base); `head_cfg` is the
    configuration at head and defaults to `cfg`. `checks` defaults to the registry. Raises
    `ConfigError` for a base without git (or a head commit that cannot be resolved), lets every
    exit-2 error of git, discovery or a check through unchanged and raises `CheckCrashed` for any
    other exception of a check.
    """
    opts = options if options is not None else CiOptions()
    mode = _as_mode(claude_validate)
    chosen = all_checks() if checks is None else ordered_checks(checks)
    if base is not None:
        _need_git(ports)
    head_sha = _head_sha(head, pr, ports)
    with tempfile.TemporaryDirectory(prefix=WORKDIR_PREFIX) as workdir:
        side = None if base is None else _base_side(base, head, cfg, ports, opts, Path(workdir))
        plugins = discover_plugins(root, cfg, ports)
        base_view = None if side is None else side.view
        diff = () if side is None else side.diff
        changes = snapshot.detect_changes(plugins, base_view, diff)
        ctx = CheckContext(
            root=root,
            cfg=cfg,
            head_cfg=cfg if head_cfg is None else head_cfg,
            base=base,
            head=head,
            head_sha=head_sha,
            event=event,
            pr=pr,
            ports=locked_ports(ports),
            github=github,
            options=opts,
            claude_validate=mode,
            claude_bin=claude_bin,
            plugins=plugins,
            selected=snapshot.select_plugins(plugins, changes, all_plugins=opts.all_plugins),
            changes=changes,
            diff_paths=diff,
            base_view=base_view,
            areas=_areas_of(root, cfg),
            retired=snapshot.read_retired_file(root, max_bytes=cfg.limits.max_config_bytes),
            base_retired=None if side is None else side.retired,
            mcp_finder=mcp_finder,
            claude_validator=claude_validator,
        )
        findings = _run_checks(chosen, ctx, opts.jobs)
    return _report(ctx, chosen, findings)


def _areas_of(root: Path, cfg: MarketConfig) -> Mapping[str, AreaEntry]:
    return {entry.name: entry for entry in snapshot.load_areas(root, cfg)}


def _report(
    ctx: CheckContext, checks: Sequence[Check], findings: Sequence[CheckFinding]
) -> CiReport:
    merged = apply_strict_skips(findings) if ctx.options.strict_skips else tuple(findings)
    ordered = sort_findings(merged)
    return CiReport(
        schema=CI_SCHEMA,
        base=ctx.base,
        head=ctx.head,
        event=ctx.event.value,
        pr=None if ctx.pr is None else ctx.pr.number,
        changed_plugins=ctx.changes,
        checks=ordered,
        summary=summarize(ordered, check_ids=[check.id for check in checks]),
        plugins_checked=len(ctx.selected),
    )


def ci_exit_code(report: CiReport) -> int:
    """0 when the report has no error finding (a strict-skips error counts), 1 otherwise."""
    return EXIT_CLEAN if report.summary.errors == 0 else EXIT_ERRORS
