"""Plan a release: new versions, their tags, tier moves and retirements (S02 5.9, OD-W2-30).

`plan_release(prev, head, git, ...)` is pure planning. It reads two `MarketIndex` values and asks
git three questions (`rev_parse` of the source commit, `ls_tree` of it, `tag_commit` of each new
tag) and writes nothing: no tag, no blob, no commit. The release step that acts on a plan comes
later and gets the same plan again if it is interrupted, so planning twice gives equal plans.

What a plan holds:

- `new_versions`: the `(name, version)` pairs of `head` that `prev` does not have, sorted. Without
  a previous index every version of `head` is new. A plugin whose version did not change is not
  listed, even when its tag exists at an older commit.
- `tags`: one `TagAction` per new version, in the same order. The tag `IndexPlugin.tag` must be
  absent (`exists=False`, the release step creates it) or already at `head.source_commit`
  (`exists=True`, an interrupted release resumes). A tag at any other commit is a
  `ReleaseConflict` and nothing has been created, because planning creates nothing.
- `tier_changes`: plugins present in both indexes whose tier differs, sorted by plugin.
- `retirements`: names in `prev` that `head` no longer has, sorted.
- `head`, `index_bytes` (`index_to_bytes(head)`), `index_sha256` (64 bare hex, contract C4),
  `marketplace_bytes` as the caller rendered them, and `message`, the release commit message of
  `index_read.release_message(source_commit, index_sha256)`. `generated_at` is the head's.

Two refusals happen at plan time and not at release time (OD-W2-30, a strengthening of S02 5.9): a
`(name, version)` that `prev` already has with a different `content_hash` raises
`VersionContentConflict` (a published version never changes), and a `source_commit` that git does
not resolve to itself raises `ReleasePlanError`. `previous_release_commit` must be `None` exactly
when `prev` is `None`; the first release has no parent release and every later one needs it.

A `source_commit` whose tree holds a submodule entry (gitlink) under `plugins/` also raises
`ReleasePlanError`: the content of a gitlink is never read, hashed or scanned, and a release tree
built on the commit would carry the entry (MK-002 refuses it on the pull request and names it).

Messages name a plugin, a version, a tag or a field, never a hash, a file text or a path.

PROPOSALS where the spec is silent: (c) the marketplace bytes, the previous release commit and the
git runner are arguments the spec signature does not carry (the caller renders the marketplace
with `render_marketplace_json` and `marketplace_to_bytes`, which need the configuration and
`retired.yaml`); the marketplace bytes must not be empty, the previous release commit must be 40
lowercase hex, and the previous index must belong to the same marketplace as the head.

The module is pure: standard library and `yakiire.market` only; git is reached through the port.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from yakiire.market.errors import MarketError, ReleaseConflict, VersionContentConflict
from yakiire.market.git_port import GitRunner
from yakiire.market.gitlinks import plugin_gitlinks
from yakiire.market.index import IndexPlugin, MarketIndex, index_sha256, index_to_bytes
from yakiire.market.index_read import release_message

__all__ = [
    "ReleasePlan",
    "ReleasePlanError",
    "TagAction",
    "TierChange",
    "plan_release",
]

_MK_COMMIT: Final = re.compile(r"[0-9a-f]{40}")


class ReleasePlanError(MarketError):
    """The inputs of a release plan do not fit together."""


@dataclass(frozen=True, slots=True)
class TagAction:
    """A tag of the release: its name, the commit it must point at, and whether it exists there."""

    name: str
    commit: str
    exists: bool


@dataclass(frozen=True, slots=True)
class TierChange:
    """A plugin that moved from one tier to another between two releases."""

    plugin: str
    from_tier: str
    to_tier: str
    version: str


@dataclass(frozen=True, slots=True)
class ReleasePlan:
    """Everything the release step needs to write a release, and nothing it has to decide."""

    marketplace: str
    source_commit: str
    generated_at: str
    previous_release_commit: str | None
    head: MarketIndex
    index_bytes: bytes
    marketplace_bytes: bytes
    index_sha256: str
    message: str
    new_versions: tuple[tuple[str, str], ...]
    tags: tuple[TagAction, ...]
    tier_changes: tuple[TierChange, ...]
    retirements: tuple[str, ...]


def _by_name(index: MarketIndex | None) -> dict[str, IndexPlugin]:
    if index is None:
        return {}
    return {plugin.name: plugin for plugin in index.plugins}


def _check_inputs(
    prev: MarketIndex | None,
    head: MarketIndex,
    marketplace_bytes: bytes,
    previous_release_commit: str | None,
) -> None:
    if not marketplace_bytes:
        raise ReleasePlanError("the marketplace bytes are empty")
    if prev is None:
        if previous_release_commit is not None:
            raise ReleasePlanError("a first release has no previous release commit")
        return
    if previous_release_commit is None:
        raise ReleasePlanError("a later release needs the previous release commit")
    if _MK_COMMIT.fullmatch(previous_release_commit) is None:
        raise ReleasePlanError("the previous release commit is not 40 lowercase hex characters")
    if prev.marketplace != head.marketplace:
        raise ReleasePlanError("the previous index belongs to another marketplace")


def _is_released(previous: Mapping[str, IndexPlugin], plugin: IndexPlugin) -> bool:
    before = previous.get(plugin.name)
    return before is not None and before.version == plugin.version


def _check_contents(previous: Mapping[str, IndexPlugin], head: MarketIndex) -> None:
    """A version the previous index has must keep its content hash (OD-W2-30)."""
    clashes: list[tuple[str, str]] = []
    for plugin in head.plugins:
        before = previous.get(plugin.name)
        if before is None or before.version != plugin.version:
            continue
        if before.content_hash != plugin.content_hash:
            clashes.append((plugin.name, plugin.version))
    if clashes:
        listed = ", ".join(f"{name} {version}" for name, version in sorted(clashes))
        raise VersionContentConflict(f"released versions would change their content: {listed}")


def _tag_actions(
    head: MarketIndex, new_plugins: Sequence[IndexPlugin], git: GitRunner
) -> tuple[TagAction, ...]:
    actions: list[TagAction] = []
    clashes: list[str] = []
    for plugin in new_plugins:
        at = git.tag_commit(plugin.tag)
        if at is not None and at != head.source_commit:
            clashes.append(plugin.tag)
        else:
            actions.append(TagAction(plugin.tag, head.source_commit, at is not None))
    if clashes:
        raise ReleaseConflict(f"tags already point at another commit: {', '.join(clashes)}")
    return tuple(actions)


def _tier_changes(previous: Mapping[str, IndexPlugin], head: MarketIndex) -> tuple[TierChange, ...]:
    changes: list[TierChange] = []
    for plugin in head.plugins:
        before = previous.get(plugin.name)
        if before is not None and before.tier != plugin.tier:
            changes.append(TierChange(plugin.name, before.tier, plugin.tier, plugin.version))
    return tuple(sorted(changes, key=lambda change: change.plugin))


def plan_release(
    prev: MarketIndex | None,
    head: MarketIndex,
    git: GitRunner,
    *,
    marketplace_bytes: bytes,
    previous_release_commit: str | None = None,
) -> ReleasePlan:
    """The plan of the release that turns `prev` into `head`; it creates nothing.

    `ReleasePlanError` for inputs that do not fit (see the module text), `VersionContentConflict`
    for a released version with new content, `ReleaseConflict` for a tag at another commit, and
    `GitError` when git cannot answer.
    """
    _check_inputs(prev, head, marketplace_bytes, previous_release_commit)
    previous = _by_name(prev)
    _check_contents(previous, head)
    if git.rev_parse(head.source_commit) != head.source_commit:
        raise ReleasePlanError("source_commit does not resolve to itself")
    if plugin_gitlinks(git.ls_tree(head.source_commit)):
        raise ReleasePlanError(
            "source_commit holds a submodule (gitlink) under plugins/; remove it and release again"
        )
    new_plugins = sorted(
        (plugin for plugin in head.plugins if not _is_released(previous, plugin)),
        key=lambda plugin: (plugin.name, plugin.version),
    )
    tags = _tag_actions(head, new_plugins, git)
    retired = set(previous) - {plugin.name for plugin in head.plugins}
    digest = index_sha256(head)
    return ReleasePlan(
        marketplace=head.marketplace,
        source_commit=head.source_commit,
        generated_at=head.generated_at,
        previous_release_commit=previous_release_commit,
        head=head,
        index_bytes=index_to_bytes(head),
        marketplace_bytes=marketplace_bytes,
        index_sha256=digest,
        message=release_message(head.source_commit, digest),
        new_versions=tuple((plugin.name, plugin.version) for plugin in new_plugins),
        tags=tags,
        tier_changes=_tier_changes(previous, head),
        retirements=tuple(sorted(retired)),
    )
