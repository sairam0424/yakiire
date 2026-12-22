"""The agent app: `list`, `detect` and `run AGENT` (W9-U6).

NOT REGISTERED: `src/yakiire/cli.py` is not edited. `build_agent_app(deps)` returns a Typer app of
three commands over the injected dependencies (`deps` None is the inert `default_deps()`, so every
command ends in the refusal "not wired in this build" until a later wave writes the composition
root). Every command takes its own `--home`, `--cwd`, `--json` or `--format` and `-q`, and every
one resolves its roots through `deps.roots_for`, so a bad `--home` or `--cwd` is refused the same
way everywhere.

LIST shows the five agents and the programs each one is found by. DETECT runs `detect.detect_agent`
(through `deps.runner_for`) for every agent, or for the agents named with `--agent` (`claude` is an
alias of `claude-code`). Neither starts a sync, writes a file or runs anything but
`<bin> --version`; the version text, a reason and a path are untrusted and are shown through
`cli_out`.

RUN brings ONE agent in line with the configuration, then replaces this process with it. The steps,
in this order:

1. the agent is parsed and the option pairs that make no sense are refused (usage error, exit 2):
   `--ephemeral` is for claude only and is a `--no-exec` feature only (no option of this build
   skips the native installs of a real claude run, so it promises nothing more);
2. the roots are resolved. `agent run` has no `--scope`: it covers the whole effective
   configuration of ONE agent, so there is no scope to check up front, and a configured row of a
   project scope without a project root is judged by the planner, as it is for `install`;
3. the exec preflight, only when the agent is to be started, BEFORE anything is read or written:
   for claude the argument rules of `core.proc_rules.claude_violation` (today they refuse every
   interactive claude start, so `agent run claude` without `--no-exec` ends here with
   E_AGENT_CMD_FAILED, exit 1, a fixed text and the index of the argument, never its text), then
   the detection of the binary (not found, or found but not runnable, is E_AGENT_CMD_FAILED too);
4. the background sync policy (`auto_sync.maybe_spawn_sync("agent run", ...)`, through the injected
   `deps.spawn`), unless `--no-sync` or `--no-exec`. PROPOSAL: a `--no-exec` run is a preview
   (the plan only, nothing written, nothing started), so it never starts a sync;
5. `run_items.reconcile_config(only_agent=A)`: only agent A is planned, gated and applied. With
   `--no-exec` the same call is a DRY RUN (the plan is printed and nothing is written). A failed
   reconcile never starts the agent: its report is printed and the run exits with
   `ApplyReport.exit_status` (a security class failure is 3), or with the error line of a typed
   error before the apply;
6. `--no-exec` prints the plan and exits 0; for claude with `--ephemeral` it also prints the
   `CLAUDE_CODE_PLUGIN_DIRS` value (the real folders of the plugins the plan holds for claude,
   joined with `os.pathsep`; only plugin ops of the kinds install, update, repair and noop, chosen
   by an allowlist, never the folder of a plugin for the sake of one skill) and
   `CLAUDE_CODE_SYNC_PLUGIN_INSTALL=1` when `-p` is in ARGS. Only those additions are printed,
   never the environment. BEFORE a folder is printed every plugin of the list goes through the
   read-only gate (the noop ones too): a plugin folder that holds `os.pathsep` is refused
   (E_PATH_ESCAPE, it would split into two entries), and a deny or an ask (a preview can approve
   nothing) is E_SECURITY_GATE, so a revoked plugin is never listed. Otherwise
   `core.proc.exec_replace` is the ONLY exec path:
   argv[0] is the detected absolute path, the folder of that path (resolved) is the one trusted
   folder, the environment is `deps.environ()` and the function that replaces the process is
   `deps.exec_fn`, so no test replaces the test run. `ProcRefused`, `ProgramNotFound` and any
   other `ProcError` are E_AGENT_CMD_FAILED (exit 1) with the program name and the index of the
   argument at most, never its text.

BEFORE the start, and after the report, every item that is installed for this agent and loaded by
this run is asked of `deps.gate.decide`, with no question put to anyone: the noop ops of the plan
(drifted ones included) AND every live row of the installed state (status installed or drifted, in
the home scope, the project scope or a scope root the plan names) that this agent LOADS, so a row
added by hand with `skill add` or `plugin add`, or one that the configuration no longer names, is
checked too. Rows are chosen by the FOLDERS THE AGENT READS, not by the agent a row was written
for: a row of the agent itself, and a row of ANY agent whose target lies under `.agents/skills`
(when the capability table says this agent reads it) or `.claude/skills` (likewise) of a loaded
scope, because those folders are shared (a revoked codex copy stops `agent run opencode`). A row
of an agent whose private folder this agent does not read is not asked. A skill is judged by the
copy on disk (the resolved target folder, so a drifted copy is hashed as it is) AND by the hashes
its row recorded (`source_sha256`, `installed_sha256`, those that are digests), which reach the
gate as member hashes, so a feed that lists the recorded hash still stops a copy whose bytes were
edited after the install; a native plugin is judged by its catalog folder, the hash of each of its
member skill folders and the hashes its row recorded. ANY deny stops the start with E_SECURITY_GATE
(exit 3) and nothing is started; the text
says `revoked` when that is the reason. PROPOSAL (owner decision): the library gate asks its
revocation hook only for a scan that would allow, and no revocation-only seam exists outside
`gate.py`, so a deny of any other reason (do_not_install, scan_incomplete, scan_failed,
scanner_broken, ...) means the hook was never asked and cannot be read as "not revoked": the run
fails closed. The price: an installed item that the scanner now rates DO_NOT_INSTALL, or any
install while the scanner is broken or missing, refuses the start until the item is removed. An
`ask` does not stop the start. LIMITS: the native copy of a plugin is not hashed on disk; a
plugin that is no longer in the catalog has nothing to judge; a live row that cannot be named to
the gate (a skills-dir row with no skill, a native row with no plugin) is refused. KNOWN LIMIT: a
folder that sits under a read folder and has NO row (never installed by yakiire) is not listed or
gated; the adapters' `list_installed` would name it, and that enumeration is left to a later wave.

D-8: claude is vetted by the rows of `core.proc_rules` (twice: the preflight above and
`exec_replace` itself). The other agent programs (codex, opencode, cursor-agent or agent, gemini)
have no rows: `exec_replace` gives them the generic checks only (every string encodable and
without NUL, argv[0] a PROGRAM_NAMES name found in a trusted folder). A NUL in ARGS is therefore
refused when the agent is started, after the reconcile, and never reaches a process.

OPEN POINT for the owner: `exec_replace` has no working-folder argument, so the agent starts in the
folder yakiire was started in; `--cwd` only selects the roots (the project lookup).

Every engine module is imported inside a function body (IC-13). This module reads no process
environment, starts no process and writes no stream: `cli_report` and `cli_out` print, and a typed
error becomes one `error:` line through `cli_exit.guarded`.
"""

from __future__ import annotations

import functools
import json
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

import typer

from yakiire.cli_common import OutputFormat
from yakiire.install import cli_report
from yakiire.install.cli_args import (
    CwdOption,
    HomeOption,
    InstallFormatOption,
    InstallJsonOption,
    QuietOption,
    parse_agent,
    resolve_format,
)
from yakiire.install.cli_ask import gate_choice
from yakiire.install.cli_deps import InstallCliDeps, default_deps, engine_of
from yakiire.install.cli_exit import guarded, usage_error
from yakiire.install.cli_help import APP_HELP, ARGUMENT_HELP, COMMAND_HELP, OPTION_HELP
from yakiire.install.cli_install import AgentOption, NoSyncOption, StrictOption
from yakiire.install.cli_out import say, say_json
from yakiire.install.errors import InstallError, install_error
from yakiire.install.seam import AGENT_IDS, AgentId

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from yakiire.install.add_skill import InstallDeps, InstallResult
    from yakiire.install.catalog_model import Catalog, CatalogPlugin, CatalogSkill
    from yakiire.install.cli_deps import ConfigBundle, EngineParts
    from yakiire.install.gate import GateCandidate
    from yakiire.install.gate_plan import GateKey
    from yakiire.install.member_gate import MemberCandidate
    from yakiire.install.plan_model import InstallPlan
    from yakiire.install.roots import Roots
    from yakiire.install.seam import AgentDetection, InstalledRow

__all__ = ["RunFlags", "build_agent_app", "run_agent"]

AGENT_RUN_COMMAND: Final = "agent run"
CLAUDE_AGENT: Final[AgentId] = "claude-code"
PLUGIN_DIRS_VARIABLE: Final = "CLAUDE_CODE_PLUGIN_DIRS"
SYNC_INSTALL_VARIABLE: Final = "CLAUDE_CODE_SYNC_PLUGIN_INSTALL"
# The op kinds whose plugin folder an ephemeral run may list: an ALLOWLIST (never "not remove").
EPHEMERAL_OPS: Final = frozenset({"install", "update", "repair", "noop"})
# The op kinds that name an item that is already installed and that `gate_plan` did not gate.
INSTALLED_OPS: Final = frozenset({"noop"})
# The row statuses of an item that is on disk now (a missing or removed row has nothing to judge).
LIVE_ROW_STATUSES: Final = frozenset({"installed", "drifted"})
REASON_REVOKED: Final = "revoked"
PRINT_FLAG: Final = "-p"
MS_PER_SECOND: Final = 1000
CLI_AGENT_INDEX_PATTERN: Final = re.compile(r"argument number (\d+)")
CLI_AGENT_DIGEST_PATTERN: Final = re.compile(r"[0-9a-f]{64}")

EPHEMERAL_CLAUDE_ONLY: Final = "--ephemeral applies to claude only"
EPHEMERAL_NEEDS_NO_EXEC: Final = "--ephemeral is shown with --no-exec only"
CLAUDE_REFUSED: Final = "claude is not started: its argument number {index} is not an allowed shape"
NOT_FOUND_MESSAGE: Final = "{agent} is not found on the search path"
NOT_RUNNABLE_MESSAGE: Final = "{agent} was found but does not run"
NOT_STARTED_MESSAGE: Final = "{program} was not started: {kind}"
NOT_STARTED_AT: Final = "{program} was not started: {kind} at argument number {index}"
SEPARATOR_REFUSED: Final = "a plugin folder holds the path-list separator and cannot be listed"
REVOKED_REFUSED: Final = "{kind} {name} is revoked: the agent is not started"
DENIED_REFUSED: Final = "{kind} {name} is refused by the security gate: the agent is not started"
UNNAMEABLE_REFUSED: Final = (
    "an installed item cannot be named to the gate: the agent is not started"
)

ArgsArgument = Annotated[
    list[str] | None, typer.Argument(metavar="ARGS", help=ARGUMENT_HELP["ARGS"], show_default=False)
]
AgentArgument = Annotated[str, typer.Argument(metavar="AGENT", help=ARGUMENT_HELP["AGENT"])]
NoExecOption = Annotated[bool, typer.Option("--no-exec", help=OPTION_HELP["--no-exec"])]
EphemeralOption = Annotated[bool, typer.Option("--ephemeral", help=OPTION_HELP["--ephemeral"])]


@dataclass(frozen=True, slots=True)
class _ReadFlags:
    """The raw values of `agent list` and `agent detect`."""

    agents: tuple[str, ...]
    home: Path | None
    cwd: Path | None
    as_json: bool
    fmt: OutputFormat | None


@dataclass(frozen=True, slots=True)
class RunFlags:
    """The raw values of `agent run`, before they are parsed."""

    agent: str
    args: tuple[str, ...]
    no_exec: bool
    ephemeral: bool
    no_sync: bool
    strict: bool
    home: Path | None
    cwd: Path | None
    as_json: bool
    fmt: OutputFormat | None
    quiet: bool


def _is_json(fmt: OutputFormat | None, as_json: bool) -> bool:
    return resolve_format(fmt, as_json) is OutputFormat.JSON


# --- list and detect ---------------------------------------------------------------------------


def _agents_of(values: tuple[str, ...]) -> tuple[AgentId, ...]:
    """The agents named with `--agent` (an alias is accepted), or every agent."""
    if not values:
        return AGENT_IDS
    return tuple(dict.fromkeys(parse_agent(value) for value in values))


def _list(deps: InstallCliDeps, flags: _ReadFlags) -> None:
    from yakiire.install.capabilities import capabilities_for

    deps.roots_for(flags.home, flags.cwd)
    rows = [(agent, capabilities_for(agent).detect_binaries) for agent in AGENT_IDS]
    if _is_json(flags.fmt, flags.as_json):
        say_json({"agents": [{"agent": agent, "binaries": list(names)} for agent, names in rows]})
        return
    for agent, names in rows:
        say(f"{agent:<12} {', '.join(names)}")


def _detect_line(agent: AgentId, found: AgentDetection) -> str:
    if not found.found:
        return f"{agent:<12} not found"
    shown = f"{agent:<12} found     {found.path}"
    if not found.runnable:
        return f"{shown}  does not run ({found.reason})"
    return f"{shown}  {found.version or '-'}"


def _detect_json(agent: AgentId, found: AgentDetection) -> dict[str, object]:
    return {
        "agent": agent,
        "found": found.found,
        "path": None if found.path is None else str(found.path),
        "version": found.version,
        "runnable": found.runnable,
        "reason": found.reason,
    }


def _detect(deps: InstallCliDeps, flags: _ReadFlags) -> None:
    from yakiire.install.detect import detect_agent

    agents = _agents_of(flags.agents)
    roots = deps.roots_for(flags.home, flags.cwd)
    environ = deps.environ()
    runner = deps.runner_for(roots)
    found = [(agent, detect_agent(agent, environ, runner)) for agent in agents]
    if _is_json(flags.fmt, flags.as_json):
        say_json({"agents": [_detect_json(agent, seen) for agent, seen in found]})
        return
    for agent, seen in found:
        say(_detect_line(agent, seen))


# --- run: the preflight ------------------------------------------------------------------------


def _refuse_option_pairs(flags: RunFlags, agent: AgentId) -> None:
    if flags.ephemeral and agent != CLAUDE_AGENT:
        usage_error(EPHEMERAL_CLAUDE_ONLY)
    if flags.ephemeral and not flags.no_exec:
        usage_error(EPHEMERAL_NEEDS_NO_EXEC)


def _refuse_claude_shape(args: tuple[str, ...]) -> None:
    """The rows of `core.proc_rules` for claude: a violation is a refusal before any change."""
    from yakiire.core.proc_rules import claude_violation

    violation = claude_violation(args)
    if violation is not None:
        index = violation[0]
        raise install_error(
            "E_AGENT_CMD_FAILED",
            CLAUDE_REFUSED.format(index=index),
            {"reason": "claude_rules", "index": index},
        )


def _binary_of(
    deps: InstallCliDeps, roots: Roots, agent: AgentId, environ: Mapping[str, str]
) -> Path:
    """The detected binary of `agent`; not found, or found and not runnable, is a refusal."""
    from yakiire.install.detect import detect_agent

    found = detect_agent(agent, environ, deps.runner_for(roots))
    if not found.found or found.path is None:
        raise install_error(
            "E_AGENT_CMD_FAILED", NOT_FOUND_MESSAGE.format(agent=agent), {"reason": "not_found"}
        )
    if not found.runnable:
        raise install_error(
            "E_AGENT_CMD_FAILED",
            NOT_RUNNABLE_MESSAGE.format(agent=agent),
            {"reason": "not_runnable", "detail": found.reason},
        )
    return found.path


def _preflight(
    deps: InstallCliDeps,
    roots: Roots,
    agent: AgentId,
    environ: Mapping[str, str],
    args: tuple[str, ...],
) -> Path:
    if agent == CLAUDE_AGENT:
        _refuse_claude_shape(args)
    return _binary_of(deps, roots, agent, environ)


# --- run: sync, reconcile, show and exec -------------------------------------------------------


def _maybe_sync(
    deps: InstallCliDeps,
    roots: Roots,
    bundle: ConfigBundle,
    environ: Mapping[str, str],
    *,
    no_sync: bool,
) -> None:
    """Let the sync policy decide whether one background sync starts, through `deps.spawn` only."""
    if no_sync:
        return
    from yakiire.install import auto_sync

    state_dir = auto_sync.state_dir_of(roots)
    last_ok_at = (
        None if state_dir is None else auto_sync.read_trusted_last_ok_at(state_dir, bundle.docs)
    )
    auto_sync.maybe_spawn_sync(
        AGENT_RUN_COMMAND,
        docs=bundle.docs,
        cfg=bundle.cfg,
        roots=roots,
        no_sync=no_sync,
        last_ok_at=last_ok_at,
        now=deps.clock.now_ms() / MS_PER_SECOND,
        spawn=deps.spawn,
        environ=environ,
    )


def _reconcile(
    deps: InstallCliDeps, roots: Roots, agent: AgentId, flags: RunFlags
) -> tuple[InstallResult, EngineParts]:
    """Plan, gate and apply the configuration for `agent` ONLY (a dry run under `--no-exec`)."""
    from yakiire.install.run_items import ReconcileOptions, reconcile_config

    choice = gate_choice(yes=False, no_scan=False, prompt=deps.prompt)
    parts = engine_of(deps, roots, choice)
    options = ReconcileOptions(only_agent=agent, dry_run=flags.no_exec, strict=flags.strict)
    result = reconcile_config(
        deps=parts.install_deps, engine=parts, choice=choice, options=options, roots=roots
    )
    return result, parts


def _member_candidate(catalog: Catalog, plugin: CatalogPlugin) -> MemberCandidate:
    """The gate candidate of a plugin: its folder and the strict hash of every member skill."""
    from yakiire.install.member_gate import MemberCandidate, members_of

    return MemberCandidate(
        kind="plugin",
        name=plugin.name,
        origin=catalog.name,
        tier=plugin.tier,
        tree=plugin.path,
        version=plugin.version,
        member_hashes=members_of(plugin),
    )


def _ephemeral_plugins(plan: InstallPlan, catalog: Catalog) -> tuple[CatalogPlugin, ...]:
    """The plugins whose folder an ephemeral run would list: claude plugin ops of the allowlist."""
    names = dict.fromkeys(
        op.name
        for op in plan.ops
        if op.kind == "plugin" and op.agent == CLAUDE_AGENT and op.op in EPHEMERAL_OPS
    )
    return tuple(plugin for name in names if (plugin := catalog.plugin(name)) is not None)


def _require_listable(plugins: tuple[CatalogPlugin, ...]) -> None:
    """A folder that holds the list separator would split into two entries: refuse it."""
    for plugin in plugins:
        if os.pathsep in str(plugin.path):
            raise install_error(
                "E_PATH_ESCAPE",
                SEPARATOR_REFUSED,
                {"reason": "path_separator", "plugin": plugin.name},
            )


def _ephemeral_env(plan: InstallPlan, deps: InstallDeps, args: tuple[str, ...]) -> dict[str, str]:
    """The additions of a claude `--ephemeral` run: the folders of the plugins the plan holds.

    Every plugin to be listed is gated first, read-only and without an asker or an override: a
    deny, or an ask that nobody can answer in a preview, is E_SECURITY_GATE and nothing is listed.
    """
    from yakiire.install.gate import gate_all

    catalog = deps.catalog_for(None)
    plugins = _ephemeral_plugins(plan, catalog)
    _require_listable(plugins)
    gate_all(deps.gate, [_member_candidate(catalog, plugin) for plugin in plugins])
    env: dict[str, str] = {}
    if plugins:
        env[PLUGIN_DIRS_VARIABLE] = os.pathsep.join(str(plugin.path) for plugin in plugins)
    if PRINT_FLAG in args:
        env[SYNC_INSTALL_VARIABLE] = "1"
    return env


def _catalog_skill(catalog: Catalog, key: GateKey) -> CatalogSkill | None:
    """The one skill folder of the catalog that `key` names, or None."""
    if key.plugin is not None:
        owner = catalog.plugin(key.plugin)
        found = () if owner is None else tuple(s for s in owner.skills if s.name == key.name)
    else:
        found = tuple(catalog.skills_named(key.name))
    return found[0] if len(found) == 1 else None


def _on_disk_trees(targets: tuple[Path, ...]) -> tuple[Path, ...]:
    """The installed copies of a skill as they are on disk now (links resolved)."""
    real = (Path(os.path.realpath(target)) for target in targets)
    return tuple(tree for tree in real if tree.is_dir())


@dataclass(frozen=True, slots=True)
class _Installed:
    """One installed item this run loads: its gate key, folders and the hashes its rows recorded."""

    key: GateKey
    targets: tuple[Path, ...]
    recorded: tuple[str, ...] = ()


@functools.cache
def _recorded_skill_type() -> type[MemberCandidate]:
    """The candidate type of a skill whose rows recorded hashes: they travel as member hashes.

    The revocation wrapper of the library reads `member_hashes` of a `MemberCandidate` after the
    inner gate decided, and its constructor allows plugins only, so a skill takes a subclass that
    keeps the digest check and allows the skill kind.
    """
    from yakiire.install.member_gate import MemberCandidate

    class RecordedSkillCandidate(MemberCandidate):
        __slots__ = ()

        def __post_init__(self) -> None:
            for digest in self.member_hashes:
                if CLI_AGENT_DIGEST_PATTERN.fullmatch(digest) is None:
                    raise ValueError("a recorded hash is 64 lowercase hex characters")

    return RecordedSkillCandidate


def _skill_candidates(catalog: Catalog, item: _Installed) -> list[GateCandidate | MemberCandidate]:
    """One candidate per installed copy of the skill, else one over the catalog folder."""
    from yakiire.install.gate import GateCandidate

    key = item.key
    skill = _catalog_skill(catalog, key)
    parent = None if skill is None else catalog.plugin(skill.plugin)
    trees = _on_disk_trees(item.targets) or (() if skill is None else (skill.path,))
    tier = None if parent is None else parent.tier
    version = None if parent is None else parent.version
    candidates: list[GateCandidate | MemberCandidate] = []
    for tree in trees:
        if item.recorded:
            candidates.append(
                _recorded_skill_type()(
                    kind="skill",
                    name=key.name,
                    origin=key.marketplace,
                    tier=tier,
                    tree=tree,
                    version=version,
                    member_hashes=item.recorded,
                )
            )
        else:
            candidates.append(
                GateCandidate(
                    kind="skill",
                    name=key.name,
                    origin=key.marketplace,
                    tier=tier,
                    tree=tree,
                    version=version,
                )
            )
    return candidates


def _installed_candidates(
    catalog: Catalog, item: _Installed
) -> list[GateCandidate | MemberCandidate]:
    if item.key.kind != "plugin":
        return _skill_candidates(catalog, item)
    plugin = catalog.plugin(item.key.name)
    if plugin is None:
        return []
    member = _member_candidate(catalog, plugin)
    hashes = tuple(dict.fromkeys((*member.member_hashes, *item.recorded)))
    return [replace(member, member_hashes=hashes)]


def _row_key(row: InstalledRow) -> GateKey | None:
    """The gate key of an installed row, as `gate_plan.key_of` builds it for an op, or None."""
    from yakiire.install.gate_plan import NATIVE_MODE, GateKey

    if row.mode == NATIVE_MODE:
        return None if row.plugin is None else GateKey("plugin", row.marketplace, row.plugin, None)
    return None if row.skill is None else GateKey("skill", row.marketplace, row.skill, row.plugin)


def _recorded_hashes(row: InstalledRow) -> tuple[str, ...]:
    """The hashes a row recorded that a revocation feed could list: digests only, each once."""
    named = (row.source_sha256, row.installed_sha256)
    return tuple(dict.fromkeys(h for h in named if CLI_AGENT_DIGEST_PATTERN.fullmatch(h)))


def _loaded_scopes(plan: InstallPlan, roots: Roots, agent: AgentId) -> frozenset[Path]:
    """The scope roots this run loads for `agent`: the home, the project and those of the plan."""
    scopes = {roots.home, *(op.scope_root for op in plan.ops if op.agent == agent)}
    if roots.project is not None:
        scopes.add(roots.project)
    return frozenset(scopes)


def _read_folders(agent: AgentId, scopes: frozenset[Path]) -> tuple[Path, ...]:
    """The skill folders `agent` reads in each loaded scope, as its capability set names them."""
    from yakiire.install.adapters.base import AGENTS_SKILLS, CLAUDE_SKILLS
    from yakiire.install.capabilities import capabilities_for

    caps = capabilities_for(agent)
    names = (
        *((AGENTS_SKILLS,) if caps.reads_agents_skills else ()),
        *((CLAUDE_SKILLS,) if caps.reads_claude_skills else ()),
    )
    return tuple(scope / name for scope in sorted(scopes) for name in names)


def _is_under(path: Path, folders: tuple[Path, ...]) -> bool:
    """True when `path` lies under one of `folders`, as written or with every link resolved."""
    shapes = (Path(os.path.normpath(path)), Path(os.path.realpath(path)))
    places = {*folders, *(Path(os.path.realpath(folder)) for folder in folders)}
    return any(shape.is_relative_to(place) for shape in shapes for place in places)


def _installed_items(
    plan: InstallPlan, deps: InstallDeps, agent: AgentId, roots: Roots
) -> tuple[_Installed, ...]:
    """Every item this run loads for `agent`: the noop ops AND the live state rows it reads.

    The rows matter because the plan does not hold them all: a row added by hand, or one that the
    configuration no longer names (`agent run` does not prune), is loaded by the agent all the same.
    A row is chosen by the folders the agent reads (`_read_folders`), whoever it was written for:
    the skill folders under `.agents/skills` are shared by several agents.
    """
    from yakiire.install.gate_plan import key_of

    found: dict[tuple[GateKey, tuple[Path, ...]], tuple[str, ...]] = {}
    for op in plan.ops:
        if op.agent == agent and op.op in INSTALLED_OPS:
            found.setdefault((key_of(op), op.targets), ())
    scopes = _loaded_scopes(plan, roots, agent)
    folders = _read_folders(agent, scopes)
    for row in deps.state_for().rows:
        if row.status not in LIVE_ROW_STATUSES or row.scope_root not in scopes:
            continue
        if row.agent != agent and not _is_under(row.target_path, folders):
            continue
        key = _row_key(row)
        if key is None:
            raise install_error("E_SECURITY_GATE", UNNAMEABLE_REFUSED, {"reason": "unnameable_row"})
        slot = (key, (row.target_path,))
        found[slot] = tuple(dict.fromkeys((*found.get(slot, ()), *_recorded_hashes(row))))
    return tuple(_Installed(key, targets, hashes) for (key, targets), hashes in found.items())


def _refused_installed(candidate: GateCandidate | MemberCandidate, reason: str) -> InstallError:
    """E_SECURITY_GATE for a deny of an installed item: the text says `revoked` only for that."""
    template = REVOKED_REFUSED if reason == REASON_REVOKED else DENIED_REFUSED
    return install_error(
        "E_SECURITY_GATE",
        template.format(kind=candidate.kind, name=candidate.name),
        {"reason": reason, "item": candidate.name, "kind": candidate.kind},
    )


def _require_installed_not_revoked(
    plan: InstallPlan, deps: InstallDeps, agent: AgentId, roots: Roots
) -> None:
    """A deny of an item that is already installed for `agent` stops the start (see the module).

    One answer per item and installed copy, through `deps.gate.decide`; no question is put to
    anyone and nothing is written. ANY deny is E_SECURITY_GATE (exit 3): the library gate reads
    its revocation hook only for a scan that allows, so a deny of another reason is a revocation
    answer that was never given.
    """
    catalog = deps.catalog_for(None)
    for item in _installed_items(plan, deps, agent, roots):
        for candidate in _installed_candidates(catalog, item):
            outcome = deps.gate.decide(candidate)
            if outcome.decision == "deny":
                raise _refused_installed(candidate, outcome.reason)


def _show_plan(plan: InstallPlan, roots: Roots, env: Mapping[str, str], *, as_json: bool) -> None:
    """The `--no-exec` output: the plan, then only the environment additions of the run."""
    if as_json:
        from yakiire.install.plan_render import render_plan_json

        say_json({"plan": json.loads(render_plan_json(plan, roots)), "env": dict(env)})
        return
    cli_report.print_plan(plan, roots, as_json=False)
    for name, value in env.items():
        say(f"env      {name}={value}")


def _not_started(program: str, error: Exception) -> Exception:
    """E_AGENT_CMD_FAILED for a `core.proc` refusal: the program and an argument index only."""
    from yakiire.core.proc import ProcRefused, ProgramNotFound

    kind = "refused" if isinstance(error, ProcRefused) else "failed"
    kind = "not found" if isinstance(error, ProgramNotFound) else kind
    seen = CLI_AGENT_INDEX_PATTERN.search(str(error))
    text = (
        NOT_STARTED_MESSAGE.format(program=program, kind=kind)
        if seen is None
        else NOT_STARTED_AT.format(program=program, kind=kind, index=seen.group(1))
    )
    return install_error("E_AGENT_CMD_FAILED", text, {"reason": kind.replace(" ", "_")})


def _start(
    deps: InstallCliDeps, binary: Path, args: tuple[str, ...], environ: Mapping[str, str]
) -> None:
    """Replace this process with the agent, through `core.proc.exec_replace` and nothing else."""
    from yakiire.core.proc import ProcError, exec_replace

    try:
        exec_replace(
            [str(binary), *args],
            dict(environ),
            trusted_dirs=(os.path.realpath(binary.parent),),
            execvpe=deps.exec_fn,
        )
    except ProcError as error:
        raise _not_started(binary.name, error) from None


def run_agent(deps: InstallCliDeps, flags: RunFlags) -> None:
    """Bring one agent in line with the configuration, then start it (see the module)."""
    as_json = _is_json(flags.fmt, flags.as_json)
    agent = parse_agent(flags.agent)
    _refuse_option_pairs(flags, agent)
    roots = deps.roots_for(flags.home, flags.cwd)
    environ = deps.environ()
    binary = None if flags.no_exec else _preflight(deps, roots, agent, environ, flags.args)
    if not flags.no_exec:
        _maybe_sync(deps, roots, deps.config_for(roots, environ), environ, no_sync=flags.no_sync)
    result, parts = _reconcile(deps, roots, agent, flags)
    if binary is None:
        env = _ephemeral_env(result.plan, parts.install_deps, flags.args) if flags.ephemeral else {}
        _show_plan(result.plan, roots, env, as_json=as_json)
        return
    if result.report is None:
        raise ValueError("a run that applied has a report")
    status = cli_report.print_report(result.report, as_json=as_json, quiet=flags.quiet)
    if status:
        raise typer.Exit(status)
    _require_installed_not_revoked(result.plan, parts.install_deps, agent, roots)
    _start(deps, binary, flags.args, environ)


# --- the app -----------------------------------------------------------------------------------


def _bind_list(deps: InstallCliDeps) -> Callable[..., None]:
    def list_command(
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = _ReadFlags((), home, cwd, as_json, fmt)
        guarded(lambda: _list(deps, flags))

    return list_command


def _bind_detect(deps: InstallCliDeps) -> Callable[..., None]:
    def detect_command(
        agent: AgentOption = None,
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = _ReadFlags(tuple(agent or ()), home, cwd, as_json, fmt)
        guarded(lambda: _detect(deps, flags))

    return detect_command


def _bind_run(deps: InstallCliDeps) -> Callable[..., None]:
    def run_command(
        agent: AgentArgument,
        args: ArgsArgument = None,
        no_exec: NoExecOption = False,
        ephemeral: EphemeralOption = False,
        no_sync: NoSyncOption = False,
        strict: StrictOption = False,
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = RunFlags(
            agent,
            tuple(args or ()),
            no_exec,
            ephemeral,
            no_sync,
            strict,
            home,
            cwd,
            as_json,
            fmt,
            quiet,
        )
        guarded(lambda: run_agent(deps, flags))

    return run_command


def build_agent_app(deps: InstallCliDeps | None = None) -> typer.Typer:
    """The agent app: `list`, `detect` and `run` (`deps` None is the inert `default_deps()`)."""
    bound = default_deps() if deps is None else deps
    app = typer.Typer(add_completion=False, no_args_is_help=False, help=APP_HELP["agent"])
    app.command(name="list", help=COMMAND_HELP["agent list"])(_bind_list(bound))
    app.command(name="detect", help=COMMAND_HELP["agent detect"])(_bind_detect(bound))
    app.command(name="run", help=COMMAND_HELP["agent run"])(_bind_run(bound))
    return app
