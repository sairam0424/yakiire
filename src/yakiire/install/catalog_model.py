"""The typed catalog of one marketplace release: plain frozen values that `catalog.load_catalog`
builds and the planner, `plugin list` and `config show` read (spec 2.1, 5.3 step 5 and 4.4).

A catalog holds the names, versions, tiers and skill folders of a release and never the hash of a
skill: the source hash is computed when it is first asked for (`Catalog.source_sha256`), because a
catalog of 4,600 skills must be listable without reading every file. The one mutable part is the
memo of those hashes, a dictionary keyed by (release id, path relative to the release root); it is
filled by `source_sha256`, read by nothing else, and takes no part in equality.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from yakiire.core.folderhash import folder_hash
from yakiire.install.persona import CONFIG_DIR
from yakiire.install.seam import CatalogItem

ALWAYS_ON_TIER: Final = "always-on"

type SkillHasher = Callable[[Path], str]


@dataclass(frozen=True, slots=True)
class CatalogSkill:
    """One skill folder of a plugin; `rel_path` is posix and relative to the release root."""

    name: str
    plugin: str
    rel_path: str
    path: Path


@dataclass(frozen=True, slots=True)
class PluginDependency:
    """One entry of a plugin's `dependencies`: a name, the marketplace it names (None = the same
    one) and the version range text when one was given (never evaluated, spec 5.4)."""

    name: str
    marketplace: str | None = None
    version_range: str | None = None


@dataclass(frozen=True, slots=True)
class CatalogPlugin:
    """One plugin entry: `path` is the real folder its relative `source` points at."""

    name: str
    source: str
    rel_path: str
    path: Path
    version: str
    tier: str | None = None
    area: str | None = None
    owners: tuple[str, ...] = ()
    skills: tuple[CatalogSkill, ...] = ()
    dependencies: tuple[PluginDependency, ...] = ()

    @property
    def is_always_on(self) -> bool:
        return self.tier == ALWAYS_ON_TIER


@dataclass(frozen=True, slots=True)
class Catalog:
    """A parsed release: `root` is its real path and `release_id` the folder name (the sha12)."""

    name: str
    owner: str
    root: Path
    release_id: str
    plugins: tuple[CatalogPlugin, ...]
    hasher: SkillHasher = field(default=folder_hash, compare=False, repr=False)
    hash_memo: dict[tuple[str, str], str] = field(default_factory=dict, compare=False, repr=False)

    @property
    def config_dir(self) -> Path:
        """Where group, persona and company files are looked up: the release's `config` folder."""
        return self.root / CONFIG_DIR

    def plugin(self, name: str) -> CatalogPlugin | None:
        return next((plugin for plugin in self.plugins if plugin.name == name), None)

    def always_on(self) -> tuple[CatalogPlugin, ...]:
        """The plugins whose `metadata.tier` is exactly `always-on`, in catalog order."""
        return tuple(plugin for plugin in self.plugins if plugin.is_always_on)

    def skills_named(self, name: str) -> tuple[CatalogSkill, ...]:
        return tuple(
            skill for plugin in self.plugins for skill in plugin.skills if skill.name == name
        )

    def source_sha256(self, node: CatalogSkill | CatalogPlugin) -> str:
        """The source hash of a skill or plugin tree, computed once per (release, path)."""
        key = (self.release_id, node.rel_path)
        known = self.hash_memo.get(key)
        if known is None:
            known = self.hasher(node.path)
            self.hash_memo[key] = known
        return known

    def plugin_item(self, plugin: CatalogPlugin) -> CatalogItem:
        return CatalogItem(
            kind="plugin",
            name=plugin.name,
            marketplace=self.name,
            version=plugin.version,
            source_dir=plugin.path,
            skills=tuple(skill.name for skill in plugin.skills),
            tier=plugin.tier,
            area=plugin.area,
            owners=plugin.owners,
        )

    def skill_item(self, skill: CatalogSkill) -> CatalogItem:
        parent = self.plugin(skill.plugin)
        return CatalogItem(
            kind="skill",
            name=skill.name,
            marketplace=self.name,
            version=None if parent is None else parent.version,
            source_dir=skill.path,
            skills=(skill.name,),
            tier=None if parent is None else parent.tier,
            area=None if parent is None else parent.area,
            owners=() if parent is None else parent.owners,
        )
