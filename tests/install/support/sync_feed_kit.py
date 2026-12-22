"""Builders for the experiment-feed tests: a release with one skill, its catalog, feed archives.

`build_world` makes the arena of `sync_release_kit.build_kit`, a real release folder holding the
skill `slugify` (the control body of S07 T28) and a catalog over it whose plugin declares a tier.
`call_feed` runs `run_feed` over a `FakeRemote` that holds the hand-built feed archive, with the
catalog lowered to `cap` the way `merge_layers_capped` does it.
"""

from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.install.support import pure_arms
from tests.install.support.sync_fakes import FakeRemote
from tests.install.support.sync_gate_double import FixedGate
from tests.install.support.sync_release_kit import Kit, build_kit, make_sha
from tests.install.support.sync_tars import tree
from yakiire.core.folderhash import folder_hash
from yakiire.install import gate as gate_mod
from yakiire.install.catalog_model import (
    Catalog,
    CatalogPlugin,
    CatalogSkill,
    SkillHasher,
)
from yakiire.install.sync.feed import EXPERIMENTS_REF, FEED_RELATIVE, FeedOutcome, run_feed
from yakiire.install.sync.gitrun import GitTransport
from yakiire.install.sync.tarsafe import TarCaps
from yakiire.install.tiers import cap_catalog

URL: Final = "https://example.invalid/acme.git"
SKILL: Final = "slugify"
SHA: Final = make_sha(0xE1)
CONTROL_BODY: Final = "control"
CANDIDATE_BODY: Final = "candidate"
PREFIX: Final = pure_arms.PREFIX


@dataclass(frozen=True, slots=True)
class FeedWorld:
    kit: Kit
    release_dir: Path
    catalog: Catalog
    control_hash: str
    candidate_hash: str


def skill_text(body: str, skill: str = SKILL) -> str:
    return f"---\nname: {skill}\ndescription: d\n---\n{body}\n"


def write_skill(parent: Path, body: str, skill: str = SKILL) -> Path:
    folder = parent / skill
    folder.mkdir(parents=True)
    (folder / "SKILL.md").write_text(skill_text(body, skill))
    (folder / "SKILL.md").chmod(0o644)
    return folder


def make_catalog(release_dir: Path, skills: tuple[str, ...], tier: str | None) -> Catalog:
    plugin_dir = release_dir / "plugins" / "p"
    members = tuple(
        CatalogSkill(
            name=name,
            plugin="p",
            rel_path=f"plugins/p/skills/{name}",
            path=plugin_dir / "skills" / name,
        )
        for name in skills
    )
    plugin = CatalogPlugin(
        name="p",
        source="./plugins/p",
        rel_path="plugins/p",
        path=plugin_dir,
        version="1.0.0",
        tier=tier,
        skills=members,
    )
    return Catalog(
        name="acme", owner="Acme", root=release_dir, release_id="a" * 12, plugins=(plugin,)
    )


def build_world(
    tmp_path: Path, *, tier: str | None = "domain", skills: tuple[str, ...] = (SKILL,)
) -> FeedWorld:
    kit = build_kit(tmp_path)
    release_dir = kit.base / "release"
    for name in skills:
        write_skill(release_dir / "plugins" / "p" / "skills", CONTROL_BODY, name)
    candidate = write_skill(kit.base / "candidate", CANDIDATE_BODY)
    control = release_dir / "plugins" / "p" / "skills" / skills[0]
    return FeedWorld(
        kit,
        release_dir,
        make_catalog(release_dir, skills, tier),
        folder_hash(control),
        folder_hash(candidate),
    )


def exp_entry(world: FeedWorld, **changes: object) -> dict[str, object]:
    fields: dict[str, object] = {
        "control_hash": PREFIX + world.control_hash,
        "candidate_hash": PREFIX + world.candidate_hash,
        **changes,
    }
    return pure_arms.entry(**fields)


def feed_bytes(
    world: FeedWorld,
    *,
    serial: int = pure_arms.SERIAL,
    experiments: list[dict[str, object]] | None = None,
    **top: object,
) -> bytes:
    listed = [exp_entry(world)] if experiments is None else experiments
    return pure_arms.render(pure_arms.doc(experiments=listed, serial=serial, **top))


def feed_archive(feed: bytes, body: str = CANDIDATE_BODY) -> bytes:
    """The tar of the `experiments` ref: the feed file and the candidate tree of 01JEXP."""
    return tree(
        {
            FEED_RELATIVE: feed,
            f"trees/{pure_arms.EXP_ID}/{SKILL}/SKILL.md": skill_text(body).encode(),
        }
    )


def call_feed(
    world: FeedWorld,
    feed: bytes | None,
    *,
    sha: str = SHA,
    body: str = CANDIDATE_BODY,
    archive: bytes | None = None,
    remote: GitTransport | None = None,
    catalog: Catalog | None = None,
    cap: str | None = "always-on",
    gate: gate_mod.InstallGate | None = None,
    revoked: gate_mod.Revoked | None = None,
    user_ref: str | None = "user-1",
    wanted: Collection[str] = (SKILL,),
    native: Collection[str] = (),
    hasher: SkillHasher = folder_hash,
) -> FeedOutcome:
    """Run the feed over a remote that holds `feed` (None: a remote without the ref)."""
    data = archive if archive is not None else feed_archive(feed or b"", body)
    refs = {EXPERIMENTS_REF: sha} if (feed is not None or archive is not None) else {}
    transport = remote if remote is not None else FakeRemote(refs, {sha: data})
    capped = catalog if catalog is not None else cap_catalog(world.catalog, cap)
    return run_feed(
        transport=transport,
        layout=world.kit.layout,
        jail=world.kit.jail,
        name=world.kit.name,
        url=URL,
        capped_catalog=capped,
        release_dir=world.release_dir,
        gate=gate if gate is not None else FixedGate(),
        revoked=revoked,
        hasher=hasher,
        user_ref=user_ref,
        wanted_skills=wanted,
        native_only_skills=native,
        caps=TarCaps(),
    )
