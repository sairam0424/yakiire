"""`market release plan` and `publish`: what the next release would hold, and its release.

The release is built from the commit of HEAD, while the index is read from the checkout. So a
checkout that is not that commit is refused first: the plugin folders of HEAD and of the checkout
are compared by content hash, and the configuration, the area files, the graduation files and
`retired.yaml` byte by byte with `git show`. A change, an extra file and a deletion all refuse.

Then the remote is read: the release branch and, when there is one, its index, fetched into a
private ref of this repository. The release branch is the fixed `refs/heads/release`. A
configuration that names another is refused before the remote is asked, because publishing and
syncing use that branch.

`publish` makes that plan and hands it to the publisher of the library, which creates the missing
tags and the release commit and pushes them in one fast-forward only call, with the git credential
of the user or job. No refspec is built here and nothing is forced. A commit that the release
branch holds already is not released again. With `--dry-run` the plan is printed and nothing else
happens.

The author of the release commit is the one the two git author variables state. With both unset it
is a fixed name of the tool; one variable alone, or an unusable value, is refused before the remote
is asked.

Exit codes: 0 the plan is printed or the release is pushed, 2 a usage error or a refusal (a
conflict with a tag or with the previous release, and a push the remote refuses, are ones).

Nothing of `yakiire.market` is imported at module level, so loading the command group stays cheap.
"""

import os
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, ClassVar, Final

import typer

from yakiire.core.errors import YakiireError
from yakiire.marketcli import common, identity, indexing, ports

if TYPE_CHECKING:
    from yakiire.market.config_model import MarketConfig
    from yakiire.market.git_port import Identity, TreeEntry
    from yakiire.market.gitexec import GitExec
    from yakiire.market.gitrunner import SubprocessGit
    from yakiire.market.index import MarketIndex
    from yakiire.market.ports import Ports
    from yakiire.market.release import ReleasePlan
    from yakiire.market.release_retry import ReleaseResult
    from yakiire.market.remote_port import GitRun, RemoteGit

DEFAULT_REMOTE: Final = "origin"
PREVIOUS_REF: Final = "refs/yakiire/previous-release"
MAX_INPUT_BYTES: Final = 4_194_304
REGULAR_MODES: Final = frozenset({"100644", "100755"})
RELEASE_AUTHOR: Final = "yakiire release"
RELEASE_EMAIL: Final = "release@yakiire.invalid"
NOTHING_PUSHED: Final = "nothing was pushed: this commit is released already"

Root = Annotated[Path, typer.Option("--root", help="The folder of the marketplace repository.")]
Remote = Annotated[
    str, typer.Option("--remote", metavar="NAME", help="The remote, by name or URL.")
]
DryRun = Annotated[
    bool, typer.Option("--dry-run", help="Push nothing; a plan never pushes, with or without.")
]
PublishDryRun = Annotated[
    bool, typer.Option("--dry-run", help="Print the plan; tag nothing and push nothing.")
]


def _shown(text: str) -> str:
    """`text` as it is, or escaped when it holds a character that cannot be printed."""
    return text if text.isprintable() else ascii(text)


class DirtyCheckout(YakiireError):
    """The checkout holds something else than HEAD where the index reads it."""

    exit_code: ClassVar[int] = 2

    def __init__(self, path: str) -> None:
        super().__init__(
            f"the checkout does not match HEAD: {_shown(path)}; commit or remove the change first"
        )


def _remote(run: "GitRun") -> "RemoteGit":
    """The remote of a release, over git."""
    from yakiire.market.gitremote import GitRemote

    return GitRemote(run)


def _git_run(root: Path) -> "GitExec":
    from yakiire.market.gitexec import GitExec

    top = root.absolute()
    git_dir = top / ".git"
    # In a linked worktree `.git` is a file, which cannot be the working folder of a program.
    return GitExec(git_dir, cwd=None if os.path.isdir(git_dir) else top)


def _require_same_plugins(
    git: "SubprocessGit",
    commit: str,
    listing: Iterable["TreeEntry"],
    cfg: "MarketConfig",
    built: "Ports",
    head: "MarketIndex",
) -> None:
    """Refuse a plugin folder that was added, deleted or changed since the commit."""
    from yakiire.market import snapshot

    committed = {root for e in listing if (root := snapshot.plugin_root(e.path)) is not None}
    indexed = {plugin.path: plugin.content_hash for plugin in head.plugins}
    wanted = committed | indexed.keys()
    with tempfile.TemporaryDirectory(prefix="yakiire-release-") as work:
        view = snapshot.build_base_view(
            git, commit, cfg, built, wanted_paths=wanted, workdir=Path(work)
        )
    hashes = {record.path: record.content_hash for record in view.plugins.values()}
    for path in sorted(wanted):
        if path not in committed or path not in indexed or hashes.get(path) != indexed[path]:
            raise DirtyCheckout(path)


def _is_input(path: str) -> bool:
    """True for a file the index reads besides the plugin folders."""
    from yakiire.market.area import RETIRED_FILE
    from yakiire.market.config import SOURCE
    from yakiire.market.evidence_write import GRADUATIONS_DIR
    from yakiire.market.layout import classify_path
    from yakiire.market.models import PathKind

    if path in (SOURCE, RETIRED_FILE):
        return True
    parts = path.split("/")
    if parts[0] == GRADUATIONS_DIR:
        return len(parts) == 3 and path.endswith(".json")
    return classify_path(path).kind is PathKind.AREA_FILE


def _inputs_on_disk(root: Path, head: "MarketIndex") -> set[str]:
    """The paths of those files in the checkout."""
    from yakiire.market.area import AREA_FILE, RETIRED_FILE
    from yakiire.market.config import SOURCE
    from yakiire.market.layout import PLUGINS_DIR
    from yakiire.market.models import Tier
    from yakiire.market.scaffold_new import read_areas

    domain = f"{PLUGINS_DIR}/{Tier.DOMAIN.value}"
    found = {SOURCE, *(ref.path for ref in head.evidence)}
    found |= {f"{domain}/{area.name}/{AREA_FILE}" for area in read_areas(root)}
    if os.path.lexists(root / RETIRED_FILE):
        found.add(RETIRED_FILE)
    return found


def _holds(path: Path, data: bytes) -> bool:
    """True when `path` is a regular file with exactly these bytes."""
    from yakiire.market.safe_io import UnsafeFile, read_regular_file

    try:
        return read_regular_file(path, max_bytes=len(data)) == data
    except UnsafeFile:
        return False


def _require_same_inputs(
    root: Path,
    git: "SubprocessGit",
    commit: str,
    listing: Iterable["TreeEntry"],
    head: "MarketIndex",
) -> None:
    """Refuse a configuration, area, graduation or retired file that is not the committed one."""
    committed = {e.path: e.mode for e in listing if e.kind == "blob" and _is_input(e.path)}
    for path in sorted(committed.keys() | _inputs_on_disk(root, head)):
        if committed.get(path) not in REGULAR_MODES or not _holds(
            root / path, git.show(commit, path, max_bytes=MAX_INPUT_BYTES)
        ):
            raise DirtyCheckout(path)


def _marketplace_bytes(root: Path, cfg: "MarketConfig", head: "MarketIndex") -> bytes:
    from yakiire.market.errors import LayoutError
    from yakiire.market.index import marketplace_to_bytes, render_marketplace_json
    from yakiire.market.snapshot import read_retired_file

    retired = read_retired_file(root, max_bytes=cfg.limits.max_config_bytes)
    if retired.error is not None:
        raise LayoutError(retired.error)
    return marketplace_to_bytes(render_marketplace_json(head, cfg, retired.entries))


@dataclass(frozen=True, slots=True)
class _Planned:
    """A plan, the ports it was made over, and the remote tip when that releases this commit."""

    release: "ReleasePlan"
    git: "SubprocessGit"
    run: "GitExec"
    remote: "RemoteGit"
    released_as: str | None


def _plan(root: Path, remote_name: str) -> _Planned:
    """The plan of the next release of the checkout `root`; nothing is pushed or tagged."""
    from yakiire.market.index_read import read_release_index
    from yakiire.market.release import plan_release
    from yakiire.market.remote_port import BRANCH_PREFIX, RELEASE_REF, validate_remote

    # Refused here, before anything is read and before a process starts.
    validate_remote(remote_name)
    cfg = common.load(root)
    if BRANCH_PREFIX + cfg.marketplace.release_branch != RELEASE_REF:
        raise common.Unavailable("a release branch other than release")

    git = ports.open_git(root)
    built = ports.build_ports(git)
    commit = git.rev_parse(indexing.HEAD)
    head = indexing.build_head_index(root, cfg, built, source_commit=commit)
    listing = tuple(git.ls_tree(commit))
    _require_same_plugins(git, commit, listing, cfg, built, head)
    _require_same_inputs(root, git, commit, listing, head)
    marketplace = _marketplace_bytes(root, cfg, head)

    run = _git_run(root)
    remote = _remote(run)
    tip = remote.remote_head(remote_name, RELEASE_REF)
    previous = None
    if tip is not None:
        # one local name per tip: git refuses a fetch into a ref that holds another history, and
        # the branch may have been rewritten or the remote changed since the last run
        remote.fetch(remote_name, f"{RELEASE_REF}:{PREVIOUS_REF}-{tip}")
        previous = read_release_index(git, tip)
    release = plan_release(
        previous, head, git, marketplace_bytes=marketplace, previous_release_commit=tip
    )
    released_as = tip if previous is not None and previous.source_commit == commit else None
    return _Planned(release, git, run, remote, released_as)


def _render(plan: "ReleasePlan") -> str:
    """The plan as text. A name can come from the remote, so every line is escaped if need be."""
    lines = [
        f"marketplace: {plan.marketplace}",
        f"source commit: {plan.source_commit}",
        f"previous release: {plan.previous_release_commit or 'none'}",
        f"index sha256: {plan.index_sha256}",
        f"new versions: {len(plan.new_versions)}",
    ]
    for (name, version), tag in zip(plan.new_versions, plan.tags, strict=True):
        lines.append(f"  {name} {version} tag {tag.name} ({'exists' if tag.exists else 'new'})")
    lines.append(f"tier changes: {len(plan.tier_changes)}")
    lines += [
        f"  {move.plugin} {move.from_tier} -> {move.to_tier} ({move.version})"
        for move in plan.tier_changes
    ]
    lines.append(f"retirements: {len(plan.retirements)}")
    lines += [f"  {name}" for name in plan.retirements]
    return "\n".join(_shown(line) for line in lines)


def _release_identity() -> "Identity":
    """The author of the release commit: the one the environment states, or the fixed one."""
    stated = (identity.NAME_VARIABLE, identity.EMAIL_VARIABLE)
    if any(name in os.environ for name in stated):
        return identity.identity_from_env()
    from yakiire.market.git_port import Identity

    return Identity(RELEASE_AUTHOR, RELEASE_EMAIL)


def _outcome(result: "ReleaseResult") -> str:
    """What `publish` did, as text."""
    lines = [f"release commit: {result.release_commit}"]
    if result.noop:
        lines.append(NOTHING_PUSHED)
    else:
        lines.append(f"created tags: {', '.join(result.created_tags) or 'none'}")
        lines.append(f"attempts: {result.attempts}")
    return "\n".join(_shown(line) for line in lines)


@common.guard
def plan(root: Root = Path("."), remote: Remote = DEFAULT_REMOTE, dry_run: DryRun = False) -> None:
    """Print what the next release would hold. Nothing is pushed or tagged."""
    common.echo(_render(_plan(root, remote).release))


@common.guard
def publish(
    root: Root = Path("."), remote: Remote = DEFAULT_REMOTE, dry_run: PublishDryRun = False
) -> None:
    """Tag the new versions and push them with the release branch."""
    # Resolved first, so an unusable author is refused before any process starts.
    author = None if dry_run else _release_identity()
    planned = _plan(root, remote)
    common.echo(_render(planned.release))
    if author is None:
        return
    if planned.released_as is not None:
        common.echo(f"release commit: {planned.released_as}\n{NOTHING_PUSHED}")
        return
    from yakiire.market.release_retry import publish_release

    result = publish_release(
        planned.release,
        planned.git,
        planned.remote,
        identity=author,
        remote_name=remote,
        run=planned.run,
    )
    common.echo(_outcome(result))


def register(app: typer.Typer) -> None:
    """Add `release plan` and `release publish` to the `market` group."""
    release = typer.Typer(help="The releases of the marketplace.", no_args_is_help=True)
    release.command("plan")(plan)
    release.command("publish")(publish)
    app.add_typer(release, name="release")
