"""The release index and the generated `marketplace.json` (S02 4.2, D-S02-13, D-S02-24).

`build_index` turns the plugins discovery found into one `MarketIndex`: plugins sorted by name,
the three tier counters, and the evidence entries of the tier moves already merged. Nothing here
reads a clock, a file, a process or the network: the time of the release (`generated_at`, the
committer time of the source commit, OD-W2-30) and the commit come in as arguments, so the same
input gives the same bytes on every machine and on every run, whatever order the plugins come in.

`render_marketplace_json` gives the dict of the file Claude Code reads: entries sorted by name,
`category` the area name of a domain plugin and the tier name of a core or always-on one,
`defaultEnabled` true only for always-on, `renames` from the retired entries that name a
replacement, `forceRemoveDeletedPlugins` only when the configuration asks for it.

The two writers (`index_to_bytes`, `marketplace_to_bytes`) put the keys in the order of the spec
excerpt, indent by two spaces, keep non-ASCII text as it is and end with exactly one newline.

Hash forms (contract H): `PluginRecord.content_hash` and `SkillRecord.content_hash` already carry
the `sha256:` prefix when discovery gives them, and are copied as they are, so a hash is never
prefixed twice; one that is bare or malformed refuses the build. An evidence digest may come bare
or prefixed and is written prefixed once. `index_sha256` is a digest, so it is 64 bare hex
characters, like the other digests of this package.

PROPOSALS where the spec is silent, recorded in the unit notes:
- `maintainers` are the declared `metadata.maintainers` when there are any, else the tier owners
  (the reviewers of the area for a domain plugin, `github.platform_owners` for the others); the
  `owners` of the marketplace metadata are always the tier owners, kept on `IndexPlugin.owners`
  and not written to `index.json`;
- a domain plugin whose area is not among the `areas` given, a duplicate plugin name or area name,
  a record with an issue, a missing name, version, hash or tag, a tag that is not
  `<name>--v<version>` and a malformed hash refuse the whole build with `IndexBuildError`, which
  names the plugin folders and never a hash or a path outside the repository;
- a retired entry without a replacement adds no `renames` entry, and the key is left out when
  there is none.

The module is pure: no file, process, network or clock.
"""

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Final

from yakiire.market.area import AreaSpec, RetiredEntry
from yakiire.market.config_model import MarketConfig
from yakiire.market.errors import MarketError
from yakiire.market.models import PluginRecord, SkillRecord, Tier

__all__ = [
    "INDEX_SCHEMA",
    "EvidenceRef",
    "IndexBuildError",
    "IndexPlugin",
    "IndexSkill",
    "MarketIndex",
    "TierStats",
    "build_index",
    "index_sha256",
    "index_to_bytes",
    "marketplace_to_bytes",
    "render_marketplace_json",
]

INDEX_SCHEMA: Final = "yakiire.market.index/1"
HASH_PREFIX: Final = "sha256:"
TIMESTAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"
JSON_INDENT: Final = 2
SOURCE_PREFIX: Final = "./"

TIER_ORDER: Final[tuple[Tier, ...]] = (Tier.ALWAYS_ON, Tier.CORE, Tier.DOMAIN)
TIER_NAMES: Final[tuple[str, ...]] = tuple(tier.value for tier in TIER_ORDER)

_MK_PREFIXED_HASH: Final = re.compile(r"sha256:[0-9a-f]{64}")
_MK_ANY_HASH: Final = re.compile(r"(?:sha256:)?[0-9a-f]{64}")
_MK_COMMIT: Final = re.compile(r"[0-9a-f]{40}")
_MK_TIMESTAMP: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


class IndexBuildError(MarketError):
    """The index or the marketplace file cannot be built from what was given."""


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    """One tier move already merged: the plugin, its evidence file and the digest of that file."""

    plugin: str
    path: str
    evidence_sha256: str


@dataclass(frozen=True, slots=True)
class IndexSkill:
    """One skill of an indexed plugin."""

    name: str
    qualified: str
    path: str
    description: str
    when_to_use: str | None
    lines: int
    has_scripts: bool
    content_hash: str
    listing_chars: int


@dataclass(frozen=True, slots=True)
class IndexPlugin:
    """One indexed plugin. `owners` feeds `marketplace.json` and is not part of `index.json`."""

    name: str
    version: str
    tier: str
    area: str | None
    path: str
    description: str | None
    license: str | None
    maintainers: tuple[str, ...]
    content_hash: str
    tag: str
    has_scripts: bool
    code_components: tuple[str, ...]
    dependencies: tuple[str, ...]
    listing_chars: int
    skills: tuple[IndexSkill, ...]
    owners: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class TierStats:
    """What one tier holds: plugins, skills and the characters they add to the listing."""

    plugins: int
    skills: int
    listing_chars: int


@dataclass(frozen=True, slots=True)
class MarketIndex:
    """The release index; `tiers` is read-only and holds all three tiers, empty ones as zeros."""

    schema: str
    marketplace: str
    generated_at: str
    source_commit: str
    tiers: Mapping[str, TierStats]
    plugins: tuple[IndexPlugin, ...]
    evidence: tuple[EvidenceRef, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.plugins, tuple) or not isinstance(self.evidence, tuple):
            raise TypeError("MarketIndex.plugins and .evidence must be tuples")
        if tuple(self.tiers) != TIER_NAMES:
            raise ValueError("MarketIndex.tiers must hold always-on, core and domain, in order")
        object.__setattr__(self, "tiers", MappingProxyType(dict(self.tiers)))

    def __hash__(self) -> int:
        return hash(
            (
                self.schema,
                self.marketplace,
                self.generated_at,
                self.source_commit,
                tuple(self.tiers.items()),
                self.plugins,
                self.evidence,
            )
        )


# --- building ---------------------------------------------------------------------------------


def _is_timestamp(value: str) -> bool:
    if _MK_TIMESTAMP.fullmatch(value) is None:
        return False
    try:
        datetime.strptime(value, TIMESTAMP_FORMAT)
    except ValueError:
        return False
    return True


def _index_skill(skill: SkillRecord) -> IndexSkill | None:
    digest = skill.content_hash
    if digest is None or _MK_PREFIXED_HASH.fullmatch(digest) is None:
        return None
    return IndexSkill(
        name=skill.name,
        qualified=skill.qualified,
        path=skill.path,
        description=skill.description,
        when_to_use=skill.when_to_use,
        lines=skill.lines,
        has_scripts=skill.has_scripts,
        content_hash=digest,
        listing_chars=skill.listing_chars,
    )


def _index_skills(skills: Iterable[SkillRecord]) -> tuple[IndexSkill, ...] | None:
    built = [_index_skill(skill) for skill in skills]
    kept = tuple(skill for skill in built if skill is not None)
    if len(kept) != len(built):
        return None
    return tuple(sorted(kept, key=lambda skill: (skill.name, skill.path)))


def _tier_owners(
    record: PluginRecord, cfg: MarketConfig, reviewers: Mapping[str, tuple[str, ...]]
) -> tuple[str, ...]:
    if record.tier is Tier.DOMAIN:
        return reviewers.get(record.area, ()) if record.area is not None else ()
    return cfg.github.platform_owners


def _index_plugin(
    record: PluginRecord, cfg: MarketConfig, reviewers: Mapping[str, tuple[str, ...]]
) -> IndexPlugin | None:
    name, version, digest = record.name, record.version, record.content_hash
    if name is None or version is None or digest is None or record.issues:
        return None
    if record.tag != f"{name}--v{version}" or _MK_PREFIXED_HASH.fullmatch(digest) is None:
        return None
    skills = _index_skills(record.skills)
    owners = _tier_owners(record, cfg, reviewers)
    if skills is None or not owners:
        return None
    return IndexPlugin(
        name=name,
        version=version,
        tier=record.tier.value,
        area=record.area if record.tier is Tier.DOMAIN else None,
        path=record.path,
        description=record.description,
        license=record.license,
        maintainers=record.maintainers or owners,
        content_hash=digest,
        tag=record.tag,
        has_scripts=record.has_scripts,
        code_components=record.code_components,
        dependencies=record.dependencies,
        listing_chars=record.listing_chars,
        skills=skills,
        owners=owners,
    )


def _area_reviewers(areas: Iterable[AreaSpec]) -> Mapping[str, tuple[str, ...]]:
    reviewers: dict[str, tuple[str, ...]] = {}
    for area in areas:
        if area.name in reviewers:
            raise IndexBuildError(f"area {area.name} is listed twice")
        reviewers[area.name] = area.reviewers
    return reviewers


def _tier_stats(plugins: Iterable[IndexPlugin]) -> dict[str, TierStats]:
    held = tuple(plugins)
    stats: dict[str, TierStats] = {}
    for tier in TIER_NAMES:
        of_tier = tuple(plugin for plugin in held if plugin.tier == tier)
        stats[tier] = TierStats(
            plugins=len(of_tier),
            skills=sum(len(plugin.skills) for plugin in of_tier),
            listing_chars=sum(plugin.listing_chars for plugin in of_tier),
        )
    return stats


def _evidence_ref(ref: EvidenceRef) -> EvidenceRef:
    digest = ref.evidence_sha256
    path = PurePosixPath(ref.path)
    if (
        not ref.plugin
        or _MK_ANY_HASH.fullmatch(digest) is None
        or not ref.path
        or path.is_absolute()
        or ".." in path.parts
        or "\\" in ref.path
    ):
        raise IndexBuildError(
            f"an evidence entry of plugin {ref.plugin or '(unnamed)'} is malformed"
        )
    return EvidenceRef(
        plugin=ref.plugin,
        path=ref.path,
        evidence_sha256=HASH_PREFIX + digest.removeprefix(HASH_PREFIX),
    )


def _checked_inputs(source_commit: str, generated_at: str) -> None:
    if _MK_COMMIT.fullmatch(source_commit) is None:
        raise IndexBuildError("source_commit is not 40 lowercase hex characters")
    if not _is_timestamp(generated_at):
        raise IndexBuildError("generated_at is not a UTC time written YYYY-MM-DDTHH:MM:SSZ")


def build_index(
    plugins: Iterable[PluginRecord],
    cfg: MarketConfig,
    *,
    source_commit: str,
    generated_at: str,
    evidence: Iterable[EvidenceRef] = (),
    areas: Iterable[AreaSpec] = (),
) -> MarketIndex:
    """The index of `plugins`, deterministic: plugins by name, evidence by (plugin, path)."""
    _checked_inputs(source_commit, generated_at)
    reviewers = _area_reviewers(areas)
    pairs = [(record, _index_plugin(record, cfg, reviewers)) for record in plugins]
    unusable = sorted(record.dir_name for record, built in pairs if built is None)
    if unusable:
        raise IndexBuildError(
            "plugins that cannot be indexed (name, version, tag, hash, area or skill hash "
            f"missing or malformed, or discovery issues): {', '.join(unusable)}"
        )
    built_plugins = tuple(sorted((built for _, built in pairs if built is not None), key=_by_name))
    names = [plugin.name for plugin in built_plugins]
    duplicated = sorted({name for name in names if names.count(name) > 1})
    if duplicated:
        raise IndexBuildError(f"plugin names used more than once: {', '.join(duplicated)}")
    refs = tuple(sorted((_evidence_ref(ref) for ref in evidence), key=_by_plugin_and_path))
    return MarketIndex(
        schema=INDEX_SCHEMA,
        marketplace=cfg.marketplace.name,
        generated_at=generated_at,
        source_commit=source_commit,
        tiers=_tier_stats(built_plugins),
        plugins=built_plugins,
        evidence=refs,
    )


def _by_name(plugin: IndexPlugin) -> str:
    return plugin.name


def _by_plugin_and_path(ref: EvidenceRef) -> tuple[str, str]:
    return ref.plugin, ref.path


# --- serialising ------------------------------------------------------------------------------


def _skill_dict(skill: IndexSkill) -> dict[str, object]:
    return {
        "name": skill.name,
        "qualified": skill.qualified,
        "path": skill.path,
        "description": skill.description,
        "when_to_use": skill.when_to_use,
        "lines": skill.lines,
        "has_scripts": skill.has_scripts,
        "content_hash": skill.content_hash,
        "listing_chars": skill.listing_chars,
    }


def _plugin_dict(plugin: IndexPlugin) -> dict[str, object]:
    return {
        "name": plugin.name,
        "version": plugin.version,
        "tier": plugin.tier,
        "area": plugin.area,
        "path": plugin.path,
        "description": plugin.description,
        "license": plugin.license,
        "maintainers": list(plugin.maintainers),
        "content_hash": plugin.content_hash,
        "tag": plugin.tag,
        "has_scripts": plugin.has_scripts,
        "code_components": list(plugin.code_components),
        "dependencies": list(plugin.dependencies),
        "listing_chars": plugin.listing_chars,
        "skills": [_skill_dict(skill) for skill in plugin.skills],
    }


def _stats_dict(stats: TierStats) -> dict[str, object]:
    return {"plugins": stats.plugins, "skills": stats.skills, "listing_chars": stats.listing_chars}


def _index_dict(index: MarketIndex) -> dict[str, object]:
    return {
        "schema": index.schema,
        "marketplace": index.marketplace,
        "generated_at": index.generated_at,
        "source_commit": index.source_commit,
        "tiers": {tier: _stats_dict(index.tiers[tier]) for tier in TIER_NAMES},
        "plugins": [_plugin_dict(plugin) for plugin in index.plugins],
        "evidence": [
            {"plugin": ref.plugin, "path": ref.path, "evidence_sha256": ref.evidence_sha256}
            for ref in index.evidence
        ],
    }


def _dump(document: Mapping[str, object]) -> bytes:
    text = json.dumps(document, indent=JSON_INDENT, ensure_ascii=False, allow_nan=False)
    return (text + "\n").encode("utf-8")


def index_to_bytes(index: MarketIndex) -> bytes:
    """The bytes of `index.json`: the spec key order, indent 2, UTF-8, one trailing newline."""
    return _dump(_index_dict(index))


def index_sha256(index: MarketIndex) -> str:
    """The SHA-256 of `index_to_bytes(index)` as 64 lowercase hex characters, no prefix."""
    return hashlib.sha256(index_to_bytes(index)).hexdigest()


# --- marketplace.json -------------------------------------------------------------------------


def _marketplace_entry(plugin: IndexPlugin) -> dict[str, object]:
    entry: dict[str, object] = {"name": plugin.name, "source": SOURCE_PREFIX + plugin.path}
    if plugin.description is not None:
        entry["description"] = plugin.description
    entry["version"] = plugin.version
    entry["category"] = plugin.area if plugin.area is not None else plugin.tier
    entry["defaultEnabled"] = plugin.tier == Tier.ALWAYS_ON.value
    entry["metadata"] = {
        "tier": plugin.tier,
        "area": plugin.area,
        "owners": list(plugin.owners),
        "content_hash": plugin.content_hash,
    }
    return entry


def _renames(retired: Iterable[RetiredEntry]) -> dict[str, str]:
    renames: dict[str, str] = {}
    for entry in sorted(retired, key=lambda item: item.name):
        if entry.replaced_by is None:
            continue
        if entry.name in renames:
            raise IndexBuildError(f"retired plugin {entry.name} is listed twice")
        renames[entry.name] = entry.replaced_by
    return renames


def render_marketplace_json(
    index: MarketIndex, cfg: MarketConfig, retired: Iterable[RetiredEntry] = ()
) -> dict[str, object]:
    """The generated `marketplace.json` as a new dict whose key order is the written order."""
    if index.marketplace != cfg.marketplace.name:
        raise IndexBuildError("the index and the configuration name different marketplaces")
    document: dict[str, object] = {
        "name": cfg.marketplace.name,
        "owner": {"name": cfg.marketplace.owner.name},
        "description": cfg.marketplace.description,
        "plugins": [_marketplace_entry(plugin) for plugin in sorted(index.plugins, key=_by_name)],
    }
    renames = _renames(retired)
    if renames:
        document["renames"] = renames
    if cfg.marketplace.force_remove_deleted:
        document["forceRemoveDeletedPlugins"] = True
    return document


def marketplace_to_bytes(marketplace: Mapping[str, object]) -> bytes:
    """The bytes of `marketplace.json` for the dict of `render_marketplace_json`, same writer."""
    return _dump(marketplace)
