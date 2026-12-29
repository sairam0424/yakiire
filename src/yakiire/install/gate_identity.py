"""Every name and hash an item can be refused as, and the one place that asks about them.

`identities_of` gives the names of an item, each with its asset kind, and its hashes.
`refusal_of_identities` asks the revocation view and the policy about all of them, every name bare
and as `name@origin`. `S12Gate.decide`, `S12Gate.revoked` and `S12LockVerifier.check` use both;
for a member hash that a candidate states, `S12Gate.revoked` asks that hash with the item's own
name and origin.

The names and hashes of an item:

- its own name, the folder hash of its tree and the hashes of its files, and the member hashes a
  candidate states or a lock entry lists;
- for a plugin, its folder name, its plugin.json name and the names the catalog has for that
  folder, all as plugin names;
- for a plugin, every folder directly in `skills/` (matched in any letter case): its name, the
  name its SKILL.md declares and its folder hash. `skills/` itself has its folder hash asked too,
  and is a skill when it holds a SKILL.md;
- for a plugin, the name the SKILL.md at its root declares. With no `skills/` folder that file is
  the skill, under the folder, plugin, plugin.json and catalog names too;
- for a skill, its folder name and the name its SKILL.md declares;
- for a skill, the `CatalogSkill.plugin` the catalog has for its tree, as a plugin name. For a
  skill at `<plugin>/skills/<name>`, that plugin under its folder name and plugin.json name, with
  its folder hash when it has a plugin.json or the catalog has the skill.

A plugin.json or SKILL.md that is read for these and cannot be parsed raises `UncheckedTreeError`,
and so does the plugin.json of a plugin item that sets `skills`.

The engine modules are imported inside the functions, so importing this module loads no scanner,
no database and no policy.
"""

import json
import os
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Final

from yakiire.core.folderhash import HashRefused, folder_hash, tree_manifest
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.install.catalog import MANIFEST_FILE, MAX_MANIFEST_BYTES, SKILLS_DIR

if TYPE_CHECKING:
    from yakiire.install.catalog_model import Catalog
    from yakiire.supplychain.policy import Policy
    from yakiire.supplychain.views import RevocationHit, RevocationView

# What the outcome says could not be checked.
_BAD_MANIFEST: Final = "plugin_manifest"
_BAD_SKILL_MD: Final = "skill_md"
_CUSTOM_SKILLS: Final = "custom_skills_path"
_NO_TREE: Final = Path(os.devnull)  # not a folder, so the engine hashes nothing for it
_ANY_TIME: Final = datetime(2000, 1, 1, tzinfo=UTC)  # the forbidden rule reads no time


class UncheckedTreeError(Exception):
    """A file that gives a tree its names cannot be parsed, or the plugin.json of a plugin item
    sets a skills path. The message is the word the outcome reports."""


@dataclass(frozen=True, slots=True)
class Named:
    """A name to ask about; `kind` is "skill" or "plugin"."""

    kind: str
    name: str


@dataclass(frozen=True, slots=True)
class Identities:
    """What an item from `origin` is known as. `names[0]` is its own name; `digest` and `files` are
    the hashes of its tree; `members` the folder hashes of the skills of a plugin; `others` any
    other folder hash. `tree` is the folder the item was read from."""

    origin: str
    names: tuple[Named, ...]
    digest: str | None = None
    files: tuple[str, ...] = ()
    members: tuple[str, ...] = ()
    others: tuple[str, ...] = ()
    tree: Path = _NO_TREE


def content_of(tree: Path) -> tuple[str | None, tuple[str, ...]]:
    """The folder hash and the file hashes of `tree`, or nothing when it cannot be hashed (the
    gate then denies `tree_unhashable`)."""
    try:
        manifest = tree_manifest(tree)
    except HashRefused:
        return None, ()
    return manifest.folder_hash, tuple(each.sha256 for each in manifest.files)


def _plugin_manifest(plugin: Path) -> dict[str, object] | None:
    """The object of the plugin.json of `plugin`, or None when it has none. A link is not
    followed. Raises `UncheckedTreeError` for one that cannot be parsed or whose name is not text,
    and `OSError` when it cannot be looked for."""
    path = plugin / MANIFEST_FILE
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    if path.parent.is_symlink():
        raise UncheckedTreeError(_BAD_MANIFEST)
    try:
        raw = read_untrusted_bytes(path, max_bytes=MAX_MANIFEST_BYTES)
        value = json.loads(raw.decode("utf-8"))
    except (UnsafeFile, ValueError, RecursionError) as exc:
        raise UncheckedTreeError(_BAD_MANIFEST) from exc
    if not isinstance(value, dict) or not isinstance(value.get("name", ""), str):
        raise UncheckedTreeError(_BAD_MANIFEST)
    return value


def _declared_name(folder: Path) -> str | None:
    """The name the SKILL.md in `folder` declares (the folder's when it declares none), or None
    without a SKILL.md. Raises `UncheckedTreeError` when the file or its frontmatter cannot be
    parsed, or the declared name is not text."""
    from yakiire.core.skillfmt.errors import SkillIOError
    from yakiire.core.skillfmt.parser import parse_skill

    if not folder.is_dir():
        return None
    try:
        parsed = parse_skill(folder)
    except SkillIOError as exc:
        raise UncheckedTreeError(_BAD_SKILL_MD) from exc
    if parsed.skill_md_name is None:
        return None
    found = parsed.frontmatter
    declared = None if found is None else found.get("name", folder.name)
    if not isinstance(declared, str):
        raise UncheckedTreeError(_BAD_SKILL_MD)
    return declared


def _skills_dirs(plugin: Path) -> tuple[Path, ...]:
    """The folders of `plugin` named `skills` in any letter case; a link is not followed."""
    if not plugin.is_dir():
        return ()
    return tuple(
        each
        for each in sorted(plugin.iterdir())
        if each.name.casefold() == SKILLS_DIR and each.is_dir() and not each.is_symlink()
    )


def _skill_folders(containers: tuple[Path, ...]) -> tuple[Path, ...]:
    """Each of `containers` and every folder in it. Raises `OSError` when one cannot be listed."""
    found: list[Path] = []
    for container in containers:
        inside = sorted(container.iterdir())
        found.append(container)
        found += (each for each in inside if each.is_dir() and not each.is_symlink())
    return tuple(found)


def _catalog_plugins(catalog: "Catalog | None", folder: Path) -> tuple[str, ...]:
    """The names the catalog has for the plugin folder `folder`."""
    if catalog is None:
        return ()
    paths = (folder, Path(os.path.realpath(folder)))
    return tuple(each.name for each in catalog.plugins if each.path in paths)


def _catalog_holders(catalog: "Catalog | None", folder: Path) -> tuple[str, ...]:
    """The `plugin` of every catalog skill whose tree is `folder`."""
    if catalog is None:
        return ()
    paths = (folder, Path(os.path.realpath(folder)))
    return tuple(
        skill.plugin for plugin in catalog.plugins for skill in plugin.skills if skill.path in paths
    )


def _of_plugin(
    name: str, tree: Path, catalog: "Catalog | None"
) -> tuple[tuple[Named, ...], tuple[str, ...]]:
    """The names of the plugin `name` at `tree` and of its skills, and the folder hash of every
    skill folder."""
    manifest = _plugin_manifest(tree) or {}
    if SKILLS_DIR in manifest:
        raise UncheckedTreeError(_CUSTOM_SKILLS)
    containers = _skills_dirs(tree)
    folders = _skill_folders(containers)
    # hashed before any SKILL.md is read, so a file that cannot be read is `tree_unhashable`
    hashes = tuple(folder_hash(each) for each in folders)
    plugins = (tree.name, str(manifest.get("name", tree.name)), *_catalog_plugins(catalog, tree))
    skills: list[str] = []
    for folder in folders:
        declared = _declared_name(folder)
        if declared is not None:
            skills += (folder.name, declared)
        elif folder not in containers:
            skills.append(folder.name)
    root = _declared_name(tree)
    if root is not None:
        skills.append(root)
        if not (tree / SKILLS_DIR).is_dir():
            skills += (name, *plugins)
    names = (
        *(Named("plugin", each) for each in plugins),
        *(Named("skill", each) for each in skills),
    )
    return names, hashes


def _of_skill(tree: Path, catalog: "Catalog | None") -> tuple[tuple[Named, ...], tuple[str, ...]]:
    """The names of the skill at `tree` and of the plugin that holds it, and the folder hash of
    that plugin."""
    declared = _declared_name(tree)
    skills = (tree.name,) if declared is None else (tree.name, declared)
    holders = _catalog_holders(catalog, tree)
    names = tuple(Named("skill", each) for each in skills)
    names += tuple(Named("plugin", each) for each in holders)
    if tree.parent.name.casefold() != SKILLS_DIR:
        return names, ()
    plugin = tree.parent.parent
    manifest = _plugin_manifest(plugin)
    stated = plugin.name if manifest is None else str(manifest.get("name", plugin.name))
    names += (Named("plugin", plugin.name), Named("plugin", stated))
    if manifest is None and not holders:
        return names, ()
    return names, (folder_hash(plugin),)


def identities_of(
    kind: str,
    name: str,
    origin: str,
    tree: Path,
    *,
    catalog: "Catalog | None" = None,
    stated: Iterable[str] = (),
) -> Identities:
    """The identities of the item `name` of `kind` from `origin` at `tree`. `stated` are the member
    hashes a candidate states or a lock entry lists. Raises `UncheckedTreeError`, `HashRefused` or
    `OSError`."""
    digest, files = content_of(tree)
    members: tuple[str, ...] = ()
    others: tuple[str, ...] = ()
    if kind == "plugin":
        names, members = _of_plugin(name, tree, catalog)
    else:
        names, others = _of_skill(tree, catalog)
    return Identities(
        origin,
        tuple(dict.fromkeys((Named(kind, name), *names))),
        digest,
        files,
        tuple(dict.fromkeys((*stated, *members))),
        others,
        tree,
    )


def _written(found: Identities) -> tuple[tuple[str, str], ...]:
    """Every name of `found` with its asset kind, bare and as `name@origin`."""
    return tuple(
        (each.kind, text)
        for each in found.names
        for text in (each.name, f"{each.name}@{found.origin}")
    )


def _recorded(store: "RevocationView", found: Identities) -> "RevocationHit | None":
    """The first recorded revocation: of the tree (hash, files, own name, origin), then of another
    folder hash, then of a name."""
    own = found.names[0]
    hit = store.is_revoked(
        skill_sha256=found.digest,
        file_sha256s=found.files,
        name=own.name,
        asset_kind=own.kind,
        origin=found.origin,
        identity=None,
    )
    asks: list[tuple[str | None, str | None, str | None]] = [
        (digest, None, None) for digest in (*found.members, *found.others)
    ]
    asks += [(None, text, kind) for kind, text in _written(found)]
    for digest, name, kind in asks:
        if hit is not None:
            break
        hit = store.is_revoked(
            skill_sha256=digest,
            file_sha256s=(),
            name=name,
            asset_kind=kind,
            origin=None,
            identity=None,
        )
    return hit


def _forbidden(policy: "Policy", found: Identities) -> bool:
    """Whether the engine refuses a name of `found`, bare or as `name@origin`, or one of its hashes,
    for the policy. `evaluate_install` is asked with no revocation view and no scan, so its reason
    `revoked` stands for a forbidden asset. It hashes the tree for the first name only."""
    from yakiire.supplychain.gate import InstallCandidate, SourceRef, evaluate_install
    from yakiire.supplychain.lock_context import EmptyApprovals

    hashes = (found.digest, *found.members, *found.others)
    known = tuple(each for each in hashes if each is not None)
    for index, (kind, text) in enumerate(_written(found)):
        subject = InstallCandidate(
            kind="plugin" if kind == "plugin" else "skill",
            name=text,
            origin=found.origin,
            tier="external",
            tree=found.tree if index == 0 else _NO_TREE,
            version=None,
            source=SourceRef(type="marketplace"),
            provenance=None,
            member_hashes=known,
        )
        decision = evaluate_install(
            subject,
            policy=policy,
            ledger=EmptyApprovals(),
            scan=None,
            now=_ANY_TIME,
            revocations=None,
        )
        if decision.reason == "revoked":
            return True
    return False


def refusal_of_identities(
    store: "RevocationView", policy: "Policy", found: Identities
) -> str | None:
    """Why the item is refused: the `<source>:<kind>` of a recorded revocation,
    `policy:forbidden`, or None."""
    hit = _recorded(store, found)
    if hit is not None:
        return f"{hit.source}:{hit.kind}"
    return "policy:forbidden" if _forbidden(policy, found) else None
