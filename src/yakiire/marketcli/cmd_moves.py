"""`market graduate`, `demote` and `retire`: a move of one plugin, as a commit object.

Each command writes git objects only. No ref is written, nothing is pushed and no working tree is
touched: the command prints the commit, the branch name of the library and the `git branch` line
for the user to run. Opening a pull request is not in this build.

The commit is built on HEAD, and the configuration of HEAD judges it. The plugin record is read
from the checkout, so changes to the plugin must be committed first.

What needs no git is refused first: the usage, `--open-pr`, `--to always-on`, the missing signals
file and the missing identity, in that order. Exit codes: 0 the commit is written, 1 a graduation
gate failed, 2 a usage error or a refusal (`--auto` with no fired trigger is one).
"""

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

import typer

from yakiire.marketcli import common, identity, inputs, ports

if TYPE_CHECKING:
    from yakiire.market.config_model import MarketConfig
    from yakiire.market.gitrunner import SubprocessGit
    from yakiire.market.gittree import GitTreeEditor
    from yakiire.market.models import PluginRecord

GRADUATE_TARGETS: Final = ("core", "always-on")
DEMOTE_TARGETS: Final = ("domain", "core")
HEAD: Final = "HEAD"
AREA_ONLY: Final = "--area is only for a move into the domain tier"

PluginName = Annotated[str, typer.Argument(metavar="PLUGIN", help="The name of one plugin.")]
TargetTier = Annotated[str | None, typer.Option("--to", metavar="TIER", help="The target tier.")]
SignalsFile = Annotated[
    Path | None,
    typer.Option("--signals-file", metavar="FILE", help="The evidence, as a JSON file."),
]
AreaName = Annotated[
    str | None,
    typer.Option("--area", metavar="AREA", help="The area of a move into the domain tier."),
]
Root = Annotated[Path, typer.Option("--root", help="The folder of the marketplace repository.")]


@dataclass(frozen=True, slots=True)
class _Head:
    """What a move is built from: git, the commit of HEAD, its configuration and the plugin."""

    git: "SubprocessGit"
    editor: "GitTreeEditor"
    commit: str
    cfg: "MarketConfig"
    record: "PluginRecord"
    now: datetime


def _at_head(root: Path, plugin: str) -> _Head:
    from yakiire.market.config_load import load_config
    from yakiire.market.gitexec import GitExec
    from yakiire.market.gittree import GitTreeEditor

    git = ports.open_git(root)
    built = ports.build_ports(git)
    commit = git.rev_parse(HEAD)
    cfg = load_config(root, ref=commit, git=git)
    record = inputs.find_record(root, cfg, built, plugin)
    top = root.absolute()
    git_dir = top / ".git"
    # In a linked worktree `.git` is a file, which cannot be the working folder of a program.
    editor = GitTreeEditor(GitExec(git_dir, cwd=None if git_dir.is_dir() else top))
    return _Head(git, editor, commit, cfg, record, built.clock().replace(microsecond=0))


def _target(to: str | None, targets: tuple[str, ...]) -> str:
    if to is None:
        common.usage("--to is needed: " + " or ".join(targets))
    if to not in targets:
        common.usage("--to must be " + " or ".join(targets))
    return to


def _report(commit: str, branch: str) -> None:
    typer.echo(f"commit: {commit}")
    typer.echo(f"branch: {branch}")
    typer.echo(f"run: git branch {branch} {commit}")


@common.guard
def graduate(
    plugin: PluginName,
    to: TargetTier = None,
    signals_file: SignalsFile = None,
    open_pr: Annotated[
        bool, typer.Option("--open-pr", help="Open a pull request; not in this build.")
    ] = False,
    area: AreaName = None,
    root: Root = Path("."),
) -> None:
    """Write the commit that moves a plugin up a tier, once its gates pass."""
    target = _target(to, GRADUATE_TARGETS)
    if area is not None:
        common.usage(AREA_ONLY)
    if open_pr:
        raise common.Unavailable("opening a pull request")
    if target == "always-on":
        raise common.Unavailable("the always-on budget input")
    if signals_file is None:
        raise common.Unavailable("live signals")
    who = identity.identity_from_env()

    from yakiire.market.config_hash import config_sha256
    from yakiire.market.gates import evaluate_gates
    from yakiire.market.gittree import MoveError
    from yakiire.market.graduate import graduate_plugin
    from yakiire.market.models import TIER_RANK, Tier

    head = _at_head(root, plugin)
    # Asked before the gates: a move that cannot exist is a refusal, not a failed gate.
    if TIER_RANK[head.record.tier] >= TIER_RANK[Tier.CORE]:
        raise MoveError("a graduation moves a plugin up")
    evidence = inputs.anchored(head.record, signals_file, now=head.now)
    result = evaluate_gates(Tier.CORE, evidence, head.cfg, now=head.now)
    if not result.passed:
        failed = ", ".join(row.id for row in result.rows if not row.passed)
        typer.echo(f"error: the graduation gates did not pass: {failed}", err=True)
        raise typer.Exit(1)
    moved = graduate_plugin(
        git=head.git,
        editor=head.editor,
        base_commit=head.commit,
        record=head.record,
        ev=evidence,
        cfg=head.cfg,
        to_tier=Tier.CORE,
        config_sha256=config_sha256(head.cfg),
        now=head.now,
        identity=who,
    )
    _report(moved.commit, moved.branch)


@common.guard
def demote(
    plugin: PluginName,
    to: TargetTier = None,
    reason: Annotated[
        str | None, typer.Option("--reason", metavar="TEXT", help="Why, for a manual demotion.")
    ] = None,
    auto: Annotated[bool, typer.Option("--auto", help="Demote for a fired trigger.")] = False,
    area: AreaName = None,
    signals_file: SignalsFile = None,
    root: Root = Path("."),
) -> None:
    """Write the commit that moves a plugin down a tier."""
    target = _target(to, DEMOTE_TARGETS)
    if (reason is None) is not auto:
        common.usage("give --reason or --auto, exactly one of the two")
    if target == "domain" and area is None:
        common.usage("--area is needed with --to domain")
    if target != "domain" and area is not None:
        common.usage(AREA_ONLY)
    if signals_file is None:
        raise common.Unavailable("live signals")
    who = identity.identity_from_env()

    from yakiire.market.config_hash import config_sha256
    from yakiire.market.demote import demote_plugin
    from yakiire.market.models import Tier

    head = _at_head(root, plugin)
    moved = demote_plugin(
        git=head.git,
        editor=head.editor,
        base_commit=head.commit,
        record=head.record,
        ev=inputs.anchored(head.record, signals_file, now=head.now),
        cfg=head.cfg,
        to_tier=Tier(target),
        area=area,
        config_sha256=config_sha256(head.cfg),
        now=head.now,
        identity=who,
        reason=reason,
        auto=auto,
    )
    _report(moved.commit, moved.branch)


@common.guard
def retire(
    plugin: PluginName,
    reason: Annotated[
        str | None, typer.Option("--reason", metavar="TEXT", help="Why the plugin is retired.")
    ] = None,
    replaced_by: Annotated[
        str | None,
        typer.Option("--replaced-by", metavar="NAME", help="The plugin to use instead."),
    ] = None,
    root: Root = Path("."),
) -> None:
    """Write the commit that removes a plugin and records it as retired."""
    if reason is None:
        common.usage("--reason is needed")
    who = identity.identity_from_env()

    from yakiire.market.retire import retire_plugin

    head = _at_head(root, plugin)
    retired = retire_plugin(
        git=head.git,
        editor=head.editor,
        base_commit=head.commit,
        record=head.record,
        reason=reason,
        replaced_by=replaced_by,
        cfg=head.cfg,
        now=head.now,
        identity=who,
    )
    _report(retired.commit, retired.branch)


def register(app: typer.Typer) -> None:
    """Add `graduate`, `demote` and `retire` to the `market` group."""
    app.command("graduate")(graduate)
    app.command("demote")(demote)
    app.command("retire")(retire)
