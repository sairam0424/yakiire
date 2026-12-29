"""`market graduate`, `demote` and `retire`: a move of one plugin, as a commit object.

Each command writes git objects only. No ref is written, nothing is pushed and no working tree is
touched: the command prints the commit, the branch name of the library and the `git branch` line
for the user to run. Opening a pull request is not in this build.

The commit is built on HEAD, and the configuration of HEAD judges it. The plugin record is read
from the checkout, and the evidence of `graduate` and `demote` holds the hash of the folder on
disk. So both refuse a plugin folder that is not the one of HEAD, before any object is written:
an edited, missing or extra file (an ignored one too), link or execute bit.

What needs no git is refused first: the usage with the shape of `--area` and the text of
`--reason` and `--replaced-by`,
`--open-pr`, `--to always-on`, the missing signals file and the missing identity, in that order.
Exit codes: 0 the commit is written, 1 a graduation gate failed, 2 a usage error or a refusal
(`--auto` with no fired trigger is one).
"""

import hashlib
import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

import typer

from yakiire.core.redact import redact_text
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
REGULAR_MODE: Final = "100644"
EXECUTABLE_MODE: Final = "100755"
LINK_MODE: Final = "120000"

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
    editor = GitTreeEditor(GitExec(git_dir, cwd=None if os.path.isdir(git_dir) else top))
    return _Head(git, editor, commit, cfg, record, built.clock().replace(microsecond=0))


def _blob_id(data: bytes) -> str:
    """The id git gives a blob of `data`, computed here so that no object is written."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def _shown(text: str) -> str:
    """`text` as it is, or escaped when it holds a character that cannot be printed."""
    return text if text.isprintable() else ascii(text)


def _on_disk(folder: Path) -> dict[str, tuple[str, str]]:
    """The mode and blob id of every file and link below `folder`, by relative path."""
    from yakiire.core.folderhash import MAX_FILE_BYTES, HashRefused, tree_manifest
    from yakiire.market.gittree import MoveError
    from yakiire.market.safe_io import UnsafeFile, read_regular_file

    try:
        manifest = tree_manifest(folder)
    except HashRefused as refusal:
        # A refusal (exit 2), not the exit 1 of the hasher, which here means a failed gate.
        why = f"{refusal.reason.value}: {_shown(refusal.detail)}"
        raise MoveError(f"the plugin folder cannot be hashed: {why}") from None
    try:
        found = {
            entry.rel: (
                EXECUTABLE_MODE if entry.executable else REGULAR_MODE,
                _blob_id(read_regular_file(folder / entry.rel, max_bytes=MAX_FILE_BYTES)),
            )
            for entry in manifest.files
        }
        for rel in manifest.symlinks:
            found[rel] = (LINK_MODE, _blob_id(os.fsencode(os.readlink(folder / rel))))
    except (UnsafeFile, OSError):
        raise MoveError("the plugin folder changed while it was read") from None
    return found


def _difference(committed: tuple[str, str] | None, found: tuple[str, str] | None) -> str:
    if committed is None:
        return "is not in HEAD"
    return "is missing from the folder" if found is None else "differs from HEAD"


def _require_committed(head: _Head, root: Path) -> None:
    """Refuse a plugin folder that is not the one of HEAD.

    The evidence records the hash of the folder on disk and the commit moves the folder of HEAD,
    so the two have to hold the same files.
    """
    from yakiire.market.gittree import MoveError

    prefix = head.record.path + "/"
    committed = {
        entry.path.removeprefix(prefix): (entry.mode, entry.oid)
        for entry in head.git.ls_tree(head.commit)
        if entry.kind == "blob" and entry.path.startswith(prefix)
    }
    found = _on_disk(root / head.record.path)
    for path in sorted(committed.keys() | found.keys()):
        if committed.get(path) != found.get(path):
            raise MoveError(
                "the plugin folder does not match HEAD: "
                f"{_shown(prefix + path)} "
                f"{_difference(committed.get(path), found.get(path))}; "
                "commit the change or remove the file first"
            )


def _check_reason(reason: str, limit: int) -> str:
    """The reason as it is written: held to the rule of the library before anything is read, then
    with what looks like a secret redacted, because a commit keeps it.
    """
    if not reason.strip() or len(reason) > limit or not reason.isprintable():
        common.usage(f"reason must be printable text of 1 to {limit} characters")
    return redact_text(reason, limit)


def _check_replacement(replaced_by: str, plugin: str) -> None:
    """The rule the library holds `--replaced-by` to, asked before anything is read."""
    from yakiire.market.layout import MK_KEBAB, PLUGIN_NAME_MAX

    if redact_text(replaced_by) != replaced_by:
        # a commit would keep it and can be pushed
        common.usage("replaced_by looks like a secret and is not written")
    if len(replaced_by) > PLUGIN_NAME_MAX or MK_KEBAB.fullmatch(replaced_by) is None:
        common.usage("replaced_by must be a kebab-case plugin name")
    if replaced_by == plugin:
        common.usage("a plugin cannot be replaced by itself")


def _target(to: str | None, targets: tuple[str, ...]) -> str:
    if to is None:
        common.usage("--to is needed: " + " or ".join(targets))
    if to not in targets:
        common.usage("--to must be " + " or ".join(targets))
    return to


def _report(commit: str, branch: str) -> None:
    common.echo(f"commit: {commit}")
    common.echo(f"branch: {branch}")
    common.echo(f"run: git branch {branch} {commit}")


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
    _require_committed(head, root)
    # Asked before the gates: a move that cannot exist is a refusal, not a failed gate.
    if TIER_RANK[head.record.tier] >= TIER_RANK[Tier.CORE]:
        raise MoveError("a graduation moves a plugin up")
    evidence = inputs.anchored(head.record, signals_file, now=head.now)
    result = evaluate_gates(Tier.CORE, evidence, head.cfg, now=head.now)
    if not result.passed:
        failed = ", ".join(row.id for row in result.rows if not row.passed)
        common.echo(f"error: the graduation gates did not pass: {failed}", err=True)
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
    if area is not None:
        from yakiire.market.layout import AREA_NAME_MAX, MK_KEBAB

        if len(area) > AREA_NAME_MAX or not MK_KEBAB.fullmatch(area):
            common.usage("a domain folder needs a kebab-case area")
    if reason is not None:
        from yakiire.market.evidence_write import REASON_MAX_CHARS

        reason = _check_reason(reason, REASON_MAX_CHARS)
    if signals_file is None:
        raise common.Unavailable("live signals")
    who = identity.identity_from_env()

    from yakiire.market.config_hash import config_sha256
    from yakiire.market.demote import demote_plugin
    from yakiire.market.models import Tier

    head = _at_head(root, plugin)
    _require_committed(head, root)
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
    from yakiire.market.area import MAX_REASON_CHARS

    reason = _check_reason(reason, MAX_REASON_CHARS)
    if replaced_by is not None:
        _check_replacement(replaced_by, plugin)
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
