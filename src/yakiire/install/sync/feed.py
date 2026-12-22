"""The experiment feed, pull side (S03 5.8a): fetch ref `experiments`, check it, decide arms.

`run_feed` runs inside a sync after the `current` flip. It never raises for a feed fault: every
fault is a note (a fixed slug, never text from the feed) and the release is untouched.

Order, whole file first: the ref is asked (`remote_sha`); a missing ref is no experiments and NO
note. The archive is extracted into `experiments/<sha12>` (the newest one is kept), the file
`.yakiire/experiments.json` is read through `safeio.read_untrusted_bytes` and checked by
`core.arms.parse_feed` against the serial stored for THIS marketplace in
`state/experiments/<name>.json` (one record per marketplace: `sync` runs the feed of every
marketplace, and a shared record let the sync of B overwrite the serial of A). `FeedRejected`
becomes the note of its reason, exactly, and the last accepted feed stays in force.

Then, per experiment of a wanted skill and in this order, a failure ignores only that experiment
and gives the note `<exp_id>:<slug>`: `unknown_skill`, `control_stale`, `candidate_hash_mismatch`,
`candidate_revoked`, then the provenance floor and the gate (`candidate_gate_deny`,
`candidate_gate_ask`, or `candidate_revoked` when the gate says so). Both `deny` and `ask` leave
the user on control, because a sync cannot ask.

The candidate tree is joined in ONE helper, `tree_of`, that feeds the hash and the gate alike. The
gate candidate is a `FeedCandidate`: the capped tier of the skill's plugin, provenance level 1
(an unsigned feed), subject `experiments.json` and the 40-hex commit of the fetched ref.

PROVENANCE FLOOR (spec line 480): the interim `ScanGate` ignores provenance, so this module
applies the floor itself, before the gate: an unsigned feed (level 1) reaches only the tiers below
`core`. A tier outside `TIER_ORDER[:2]` (core, always-on, a missing or unknown one) is
`candidate_gate_deny` whatever the gate answers. The real S12 gate is bound to the same
attributes in CT-08 (plan step 22); a present `.yakiire/experiments.sigstore.json` is ignored in
this wave (D-6: the unsigned trust-on-first-use feed is documented, not fixed).

The raw `user_ref` is read once (`read_user_ref`, only when `enabled` is true) and goes into
`resolve_arm` and nowhere else: reports carry the experiment-scoped `subject`.
"""

import hashlib
import json
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Final

from yakiire.core.arms import (
    MAX_FEED_BYTES,
    MAX_SERIAL,
    ArmDecision,
    ExperimentFeed,
    FeedExperiment,
    FeedRejected,
    parse_feed,
    resolve_arm,
)
from yakiire.core.errors import YakiireError
from yakiire.core.folderhash import HashRefused
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.install import gate as gate_mod
from yakiire.install.catalog_model import Catalog, CatalogSkill, SkillHasher
from yakiire.install.errors import InstallError
from yakiire.install.fsjail import FsJail
from yakiire.install.roots import is_within, real
from yakiire.install.state_file import encode_document, ensure_private_directory, write_private
from yakiire.install.sync.gitrun import GitRunError, GitTransport
from yakiire.install.sync.release import (
    EXPERIMENTS_DIR,
    KEEP_EXPERIMENTS,
    SyncLayout,
    install_archive,
    prune,
)
from yakiire.install.sync.tarsafe import TarCaps, archive_output_limit
from yakiire.install.sync.urls import check_name, check_sha
from yakiire.install.tiers import TIER_ORDER

SYNC_EXP_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SYNC_SKILL_KEY_PATTERN: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")

EXPERIMENTS_REF: Final = "experiments"
FEED_RELATIVE: Final = ".yakiire/experiments.json"
FEED_SUBJECT: Final = "experiments.json"
FEED_PROVENANCE_LEVEL: Final = 1
FEED_STATE_SCHEMA: Final = 1
# the tiers an unsigned feed may reach: below `core` (spec line 480)
FEED_FLOOR_TIERS: Final = frozenset(TIER_ORDER[:2])
TREES_DIR: Final = "trees"
FEED_STATE_DIR: Final = "experiments"
FEED_STATE_SUFFIX: Final = ".json"
STATE_MAX_BYTES: Final = 4096
IDENTITY_MAX_BYTES: Final = 64 * 1024
MAX_USER_REF_CHARS: Final = 512
NATIVE_NOTE: Final = "experiment_skipped:native"
REVOKED_REASON: Final = "revoked"
SKILL_KEY_SEPARATOR: Final = ":"
FORBIDDEN_PATH_PARTS: Final = frozenset({"", ".", ".."})


@dataclass(frozen=True, slots=True)
class FeedCandidate:
    """What the gate reads of one feed candidate: the `CandidateLike` fields plus the provenance."""

    kind: str
    name: str
    origin: str
    tier: str | None
    tree: Path
    version: str | None
    provenance_level: int
    subject: str
    commit: str


@dataclass(frozen=True, slots=True)
class ArmReport:
    """One arm entry of `sync_completed.attrs.arms`: exactly six keys, never the raw user ref."""

    exp_id: str
    skill_key: str
    arm: str
    bucket: int
    step_idx: int
    subject: str

    def as_mapping(self) -> dict[str, object]:
        return {
            "exp_id": self.exp_id,
            "skill_key": self.skill_key,
            "arm": self.arm,
            "bucket": self.bucket,
            "step_idx": self.step_idx,
            "subject": self.subject,
        }


@dataclass(frozen=True, slots=True)
class FeedOutcome:
    """The result of one feed run: the decisions by skill key, their reports and the notes."""

    decisions: Mapping[str, ArmDecision]
    reports: tuple[ArmReport, ...]
    notes: tuple[str, ...]
    serial: int | None
    accepted: bool

    def __post_init__(self) -> None:
        object.__setattr__(self, "decisions", MappingProxyType(dict(self.decisions)))


@dataclass(frozen=True, slots=True)
class _Run:
    folder: Path
    commit: str
    catalog: Catalog
    release_root: Path
    gate: gate_mod.InstallGate
    revoked: gate_mod.Revoked | None
    hasher: SkillHasher


def _quiet() -> FeedOutcome:
    return FeedOutcome({}, (), (), None, False)


def _noted(*notes: str) -> FeedOutcome:
    return FeedOutcome({}, (), notes, None, False)


# --- stored state and identity -----------------------------------------------------------------


def _json_of(path: Path, max_bytes: int) -> object | None:
    try:
        loaded: object = json.loads(read_untrusted_bytes(path, max_bytes=max_bytes).decode("utf-8"))
        return loaded
    except (UnsafeFile, OSError, UnicodeDecodeError, ValueError, RecursionError):
        return None


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_SERIAL


def feed_state_path(layout: SyncLayout, name: str) -> Path:
    """`state/experiments/<name>.json`: the anti-rollback record of ONE marketplace. The name goes
    through the one-component guard of `urls`, so it cannot leave the folder, and no write of one
    marketplace can reach the record of another."""
    return layout.state_dir / FEED_STATE_DIR / f"{check_name(name)}{FEED_STATE_SUFFIX}"


def read_stored_serial(state_file: Path, marketplace: str | None = None) -> int:
    """The stored serial; a missing, corrupt or foreign (names another marketplace) record reads
    as 0."""
    document = _json_of(state_file, STATE_MAX_BYTES)
    if not isinstance(document, dict) or document.get("schema") != FEED_STATE_SCHEMA:
        return 0
    serial = document.get("serial")
    if not isinstance(serial, int) or not _is_count(serial):
        return 0
    if marketplace is not None and document.get("marketplace") != marketplace:
        return 0
    return serial


def write_feed_state(
    state_file: Path, *, marketplace: str, commit: str, serial: int, raw: bytes
) -> None:
    """Write the state of an accepted feed: call it only after `parse_feed` passed."""
    document: dict[str, object] = {
        "schema": FEED_STATE_SCHEMA,
        "marketplace": marketplace,
        "commit": commit,
        "serial": serial,
        "feed_sha256": hashlib.sha256(raw).hexdigest(),
    }
    ensure_private_directory(state_file.parent)
    write_private(state_file, encode_document(document))


def read_user_ref(identity_path: Path) -> str | None:
    """The `user_ref` of `identity.json`, only when `enabled` is the JSON value true."""
    document = _json_of(identity_path, IDENTITY_MAX_BYTES)
    if not isinstance(document, dict) or document.get("enabled") is not True:
        return None
    user_ref = document.get("user_ref")
    if not isinstance(user_ref, str) or not 0 < len(user_ref) <= MAX_USER_REF_CHARS:
        return None
    return user_ref


# --- the candidate tree and the gate candidate -------------------------------------------------


def tree_of(folder: Path, exp: FeedExperiment) -> Path | None:
    """The one place the candidate tree is joined: `folder/<path>`, which must lie below
    `folder/trees`. None when the experiment names anything else, so the hash and the gate both
    refuse the same escapes."""
    if SYNC_EXP_ID_PATTERN.fullmatch(exp.exp_id) is None:
        return None
    parts = exp.path.split("/")
    if any(part in FORBIDDEN_PATH_PARTS or "\\" in part or "\x00" in part for part in parts):
        return None
    trees = real(folder / TREES_DIR)
    tree = real(folder / exp.path)
    return tree if tree != trees and is_within(trees, tree) else None


def _feed_candidate(
    capped_catalog: Catalog, skill: CatalogSkill, tree: Path, commit: str
) -> FeedCandidate:
    """The gate candidate of one skill: built from the CAPPED catalog, tree = the feed tree."""
    item = replace(capped_catalog.skill_item(skill), source_dir=tree)
    base = gate_mod.candidate_of(item)
    return FeedCandidate(
        kind=base.kind,
        name=base.name,
        origin=base.origin,
        tier=base.tier,
        tree=base.tree,
        version=base.version,
        provenance_level=FEED_PROVENANCE_LEVEL,
        subject=FEED_SUBJECT,
        commit=commit,
    )


def _find_skill(catalog: Catalog, skill_key: str) -> CatalogSkill | None:
    if SYNC_SKILL_KEY_PATTERN.fullmatch(skill_key) is None:
        return None
    plugin_name, separator, skill_name = skill_key.partition(SKILL_KEY_SEPARATOR)
    if separator:
        owner = catalog.plugin(plugin_name)
        found = () if owner is None else tuple(s for s in owner.skills if s.name == skill_name)
    else:
        found = catalog.skills_named(skill_key)
    return found[0] if len(found) == 1 else None


# --- the per-experiment checks -----------------------------------------------------------------


def _hash_of(hasher: SkillHasher, tree: Path | None) -> str | None:
    if tree is None:
        return None
    try:
        return hasher(tree)
    except (HashRefused, OSError):
        return None


def _control_matches(run: _Run, skill: CatalogSkill, exp: FeedExperiment) -> bool:
    try:
        return run.catalog.source_sha256(skill) == exp.control_hash
    except (HashRefused, OSError):
        return False


def _gate_slug(run: _Run, candidate: FeedCandidate, digest: str) -> str | None:
    """The slug of the first gate refusal, or None when the candidate may be planned."""
    try:
        if run.revoked is not None and run.revoked(candidate, digest) is not None:
            return "candidate_revoked"
        if candidate.tier not in FEED_FLOOR_TIERS:
            return "candidate_gate_deny"
        outcome = run.gate.decide(candidate)
    except (YakiireError, OSError):
        return "candidate_gate_deny"
    if outcome.reason == REVOKED_REASON:
        return "candidate_revoked"
    if outcome.decision == "deny":
        return "candidate_gate_deny"
    return "candidate_gate_ask" if outcome.decision == "ask" else None


def _judge(run: _Run, exp: FeedExperiment) -> str | None:
    """None when the experiment may take part, else the slug of the first check it fails."""
    skill = _find_skill(run.catalog, exp.skill_key)
    if skill is None or not is_within(run.release_root, skill.path):
        return "unknown_skill"
    if not _control_matches(run, skill, exp):
        return "control_stale"
    tree = tree_of(run.folder, exp)
    digest = _hash_of(run.hasher, tree)
    if tree is None or digest is None or digest != exp.candidate_hash:
        return "candidate_hash_mismatch"
    return _gate_slug(run, _feed_candidate(run.catalog, skill, tree, run.commit), digest)


# --- the run -----------------------------------------------------------------------------------


def _fetch_experiments(
    transport: GitTransport,
    layout: SyncLayout,
    jail: FsJail,
    name: str,
    url: str,
    caps: TarCaps,
) -> tuple[Path, str] | None:
    """The extracted experiments folder and the 40-hex commit it is, or None without the ref."""
    git_dir = layout.repo_git(name)
    if transport.remote_sha(git_dir, url, EXPERIMENTS_REF) is None:
        return None
    commit = check_sha(transport.fetch(git_dir, url, EXPERIMENTS_REF))
    data = transport.archive(git_dir, commit, max_bytes=archive_output_limit(caps))
    folder = install_archive(
        layout, jail, name, commit, data, caps, folder=EXPERIMENTS_DIR, validate=None
    )
    prune(layout, jail, name, keep=KEEP_EXPERIMENTS, folder=EXPERIMENTS_DIR)
    return folder, commit


def _read_feed(folder: Path) -> tuple[bytes | None, str | None]:
    """The raw feed, or the note that says why it could not be read."""
    try:
        return read_untrusted_bytes(folder / FEED_RELATIVE, max_bytes=MAX_FEED_BYTES), None
    except UnsafeFile as error:
        reason = "too_large" if error.reason == "too_large" else f"schema_invalid:{error.reason}"
        return None, reason


def _report_of(decision: ArmDecision) -> ArmReport:
    return ArmReport(
        exp_id=decision.exp_id,
        skill_key=decision.skill_key,
        arm=decision.arm,
        bucket=decision.bucket,
        step_idx=decision.step_idx,
        subject=decision.subject,
    )


def _decide(
    run: _Run,
    feed: ExperimentFeed,
    user_ref: str | None,
    wanted: Collection[str],
    native: Collection[str],
) -> tuple[dict[str, ArmDecision], list[str]]:
    decisions: dict[str, ArmDecision] = {}
    notes: list[str] = []
    for exp in feed.experiments:
        if exp.skill_key in native and NATIVE_NOTE not in notes:
            notes.append(NATIVE_NOTE)
            continue
        if exp.skill_key not in wanted or exp.skill_key in native:
            continue
        slug = _judge(run, exp)
        if slug is not None:
            notes.append(f"{exp.exp_id}:{slug}")
            continue
        if user_ref is None:
            continue
        alone = ExperimentFeed(feed.marketplace, feed.serial, (exp,))
        decision = resolve_arm(alone, exp.skill_key, user_ref)
        if decision is not None:
            decisions[exp.skill_key] = decision
    return decisions, notes


def run_feed(
    *,
    transport: GitTransport,
    layout: SyncLayout,
    jail: FsJail,
    name: str,
    url: str,
    capped_catalog: Catalog,
    release_dir: Path,
    gate: gate_mod.InstallGate,
    revoked: gate_mod.Revoked | None,
    hasher: SkillHasher,
    user_ref: str | None,
    wanted_skills: Collection[str],
    caps: TarCaps,
    native_only_skills: Collection[str] = (),
) -> FeedOutcome:
    """Read the experiment feed of the marketplace and decide the arms of this sync.

    `wanted_skills` are the skill keys the effective config installs or has installed through a
    skills-dir or symlink row; `native_only_skills` are those reached only through a Claude native
    plugin row: they are skipped with the note `experiment_skipped:native`. `capped_catalog` must
    be the catalog lowered to the local tier cap, so the gate sees the capped tier.
    """
    try:
        fetched = _fetch_experiments(transport, layout, jail, name, url, caps)
    except GitRunError as error:
        return _quiet() if error.kind == "ref_missing" else _noted(f"git:{error.kind}")
    except InstallError as error:
        return _noted(f"error:{error.code}")
    except OSError:
        return _noted("io_error")
    if fetched is None:
        return _quiet()
    folder, commit = fetched
    raw, why = _read_feed(folder)
    if raw is None:
        return _noted(why or "schema_invalid:unreadable")
    state_file = feed_state_path(layout, name)
    try:
        feed = parse_feed(raw, marketplace=name, min_serial=read_stored_serial(state_file, name))
    except FeedRejected as error:
        return _noted(error.reason)
    run = _Run(folder, commit, capped_catalog, real(release_dir), gate, revoked, hasher)
    decisions, notes = _decide(run, feed, user_ref, wanted_skills, native_only_skills)
    try:
        # the leaf is made private by write_feed_state; `state/` above it is ours too
        ensure_private_directory(layout.state_dir)
        write_feed_state(state_file, marketplace=name, commit=commit, serial=feed.serial, raw=raw)
    except (InstallError, OSError):
        return _noted(*notes, "state_write_failed")
    reports = tuple(_report_of(decision) for decision in decisions.values())
    return FeedOutcome(decisions, reports, tuple(notes), feed.serial, True)
