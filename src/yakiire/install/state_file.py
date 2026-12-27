"""`state/installed-skills.json` and the doctor read-models (S03 step 9, OD-S03-12).

`installed-skills.json` is the contract the telemetry hook reads (S05): `{"schema":1,"skills":
{"<skill_key>":{"version","sha256","agents"}}}`, `sha256` being the SOURCE hash. A skill key
claimed from more than one scope root also gets an additive top-level `scoped` map (`<scope_key>:
<skill_key>` -> the same three fields, per scope), which the hook ignores. The two read-models
for doctor (`install-state.json`, `sync-status.json`) are regenerated beside it. The documents are
pure functions of the committed rows, so any run can rewrite them: that is how a crash between the
database commit and the file write heals. Every file is written through `safeio.write_private_file`
(temporary file, fsync, replace; 0600) in a state directory that must be a real directory owned by
the user (a symlinked state directory is refused, never followed).
"""

import os
import stat
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.canonical_json import canonical_json
from yakiire.core.clock import parse_utc
from yakiire.core.safeio import UnsafeFile, write_private_file
from yakiire.install.errors import install_error
from yakiire.install.roots import scope_key
from yakiire.install.seam import InstalledRow

SCHEMA: Final = 1
PRIVATE_DIR_MODE: Final = 0o700
NativeSkills = Callable[[InstalledRow], Mapping[str, str]]


def skill_key(plugin: str | None, skill: str) -> str:
    """`<plugin>:<skill>` for a plugin member, the bare `<skill>` otherwise."""
    return f"{plugin}:{skill}" if plugin else skill


def ensure_private_directory(path: Path) -> None:
    """Make `path` a real directory of this user with mode 0700, never following a link."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        # A mode reaches the last folder only, so a missing parent gets its own call.
        if not os.path.lexists(path.parent):
            os.makedirs(path.parent, mode=PRIVATE_DIR_MODE, exist_ok=True)
        os.makedirs(path, mode=PRIVATE_DIR_MODE, exist_ok=True)
        os.chmod(path, PRIVATE_DIR_MODE)
        info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise install_error(
            "E_PATH_ESCAPE",
            "yakiire's own directory is a link, not a directory, or not owned by this user",
            {"path": os.fspath(path)},
        )
    if stat.S_IMODE(info.st_mode) != PRIVATE_DIR_MODE:
        os.chmod(path, PRIVATE_DIR_MODE)


def write_private(path: Path, data: bytes) -> None:
    """`write_private_file` with its refusals reported as `E_PATH_ESCAPE` (nothing is followed)."""
    try:
        write_private_file(path, data)
    except UnsafeFile as exc:
        raise install_error(
            "E_PATH_ESCAPE",
            "a state file is a link or not a plain file and was not touched",
            {"path": os.fspath(path), "reason": exc.reason},
        ) from exc


def encode_document(document: Mapping[str, object]) -> bytes:
    """Canonical JSON (sorted keys, no spaces, UTF-8) and one newline."""
    return canonical_json(document) + b"\n"


def _stamp(item: InstalledRow) -> tuple[int, str]:
    try:
        return parse_utc(item.updated_at), item.id
    except ValueError:
        return 0, item.id


@dataclass(frozen=True, slots=True)
class _Claim:
    agent: str
    version: str
    sha256: str
    stamp: tuple[int, str]
    scope: str


def _newest(claims: Sequence[_Claim]) -> _Claim:
    """The claim with the newest `updated_at`; equal times go to the larger row id."""
    return max(claims, key=lambda claim: claim.stamp)


def _entry(claims: Sequence[_Claim], winner: _Claim) -> dict[str, object]:
    agreeing = sorted({claim.agent for claim in claims if claim.sha256 == winner.sha256})
    return {"agents": agreeing, "sha256": winner.sha256, "version": winner.version}


def _collect_claims(
    rows: Sequence[InstalledRow], native_skills: NativeSkills | None
) -> dict[str, list[_Claim]]:
    """Every live claim by skill key, each tagged with the `scope_key` of its scope root."""
    scopes: dict[Path, str] = {}

    def scope_of(item: InstalledRow) -> str:
        if item.scope_root not in scopes:
            scopes[item.scope_root] = scope_key(item.scope_root)
        return scopes[item.scope_root]

    claims: dict[str, list[_Claim]] = {}
    for item in rows:
        if item.status == "removed":
            continue
        stamp = _stamp(item)
        if item.mode == "native" and item.kind == "plugin":
            if native_skills is None or item.plugin is None:
                continue
            for name, sha in native_skills(item).items():
                key = skill_key(item.plugin, name)
                claim = _Claim(item.agent, item.version, sha, stamp, scope_of(item))
                claims.setdefault(key, []).append(claim)
        elif item.skill is not None:
            key = skill_key(item.plugin, item.skill)
            claim = _Claim(item.agent, item.version, item.source_sha256, stamp, scope_of(item))
            claims.setdefault(key, []).append(claim)
    return claims


def _agent_note(key: str, members: Sequence[_Claim], scope: str | None) -> str | None:
    """The note for agents that disagree on the hash inside one group; None when they agree."""
    winner = _newest(members)
    others = sorted({claim.agent for claim in members if claim.sha256 != winner.sha256})
    if not others:
        return None
    where = "" if scope is None else f" in scope {scope}"
    return (
        f"{key}: agents disagree on the hash{where}; {', '.join(others)} differ from"
        f" {winner.agent} (newest updated_at wins)"
    )


def _scope_view(
    key: str, group: Sequence[_Claim], winner: _Claim
) -> tuple[dict[str, object], list[str]]:
    """The `scoped` entries of a key claimed from several scopes, and the notes about them."""
    by_scope: dict[str, list[_Claim]] = {}
    for claim in group:
        by_scope.setdefault(claim.scope, []).append(claim)
    entries: dict[str, object] = {}
    notes: list[str] = []
    for scope in sorted(by_scope):
        members = by_scope[scope]
        top = _newest(members)
        entries[f"{scope}:{key}"] = _entry(members, top)
        agent_note = _agent_note(key, members, scope)
        if agent_note is not None:
            notes.append(agent_note)
        if top.sha256 != winner.sha256:
            notes.append(f"{key}: scopes disagree on the hash; {scope} differs from {winner.scope}")
    return entries, notes


def installed_skills_document(
    rows: Sequence[InstalledRow], native_skills: NativeSkills | None = None
) -> tuple[dict[str, object], tuple[str, ...]]:
    """The hook's registry and the notes about skills the agents or the scopes disagree on.

    Removed rows add nothing; a link row (the Claude Code install of a bare skill) counts for its
    agent like any other. A native plugin row adds one entry per skill the provider lists (their
    release hashes); without a provider it adds none. Claims are grouped by scope root and skill
    key, but the hook-facing `skills` map stays one entry per skill key: when claims disagree on the
    hash the newest `updated_at` wins (ties: the larger row id), `agents` lists the agents that
    agree with the winner, and a note names the rest. A key claimed from more than one scope root
    also appears in the additive `scoped` map, keyed `<scope_key>:<skill_key>`, with each scope's
    own winner and agents, and one note per scope whose hash differs from the overall winner's. A
    document whose keys each come from a single scope has no `scoped` key and is unchanged.
    """
    claims = _collect_claims(rows, native_skills)
    skills: dict[str, object] = {}
    scoped: dict[str, object] = {}
    notes: list[str] = []
    for key in sorted(claims):
        group = claims[key]
        winner = _newest(group)
        skills[key] = _entry(group, winner)
        if len({claim.scope for claim in group}) < 2:
            agent_note = _agent_note(key, group, None)
            notes.extend([] if agent_note is None else [agent_note])
            continue
        entries, scope_notes = _scope_view(key, group, winner)
        scoped.update(entries)
        notes.extend(scope_notes)
    document: dict[str, object] = {"schema": SCHEMA, "skills": skills}
    if scoped:
        document["scoped"] = scoped
    return document, tuple(notes)


def install_state_document(rows: Sequence[InstalledRow], notes: Sequence[str]) -> dict[str, object]:
    """`state/install-state.json`: one record per live row, sorted, for doctor."""
    live = sorted(
        (item for item in rows if item.status != "removed"),
        key=lambda item: (str(item.scope_root), item.agent, str(item.target_path)),
    )
    records = [
        {
            "agent": item.agent,
            "installed_sha256": item.installed_sha256,
            "kind": item.kind,
            "mode": item.mode,
            "scope_key": scope_key(item.scope_root),
            "scope_root": str(item.scope_root),
            "skill_key": None if item.skill is None else skill_key(item.plugin, item.skill),
            "source_sha256": item.source_sha256,
            "target_path": str(item.target_path),
            "updated_at": item.updated_at,
        }
        for item in live
    ]
    return {"notes": list(notes), "rows": records, "schema": SCHEMA}


@dataclass(frozen=True, slots=True)
class SyncStatusInput:
    """What doctor needs of one marketplace; `interval` is the sync interval in minutes."""

    name: str
    last_ok_at: str | None
    last_status: str | None
    current_sha: str | None
    interval: int | None


def sync_status_document(entries: Sequence[SyncStatusInput]) -> dict[str, object]:
    """`state/sync-status.json`: marketplace name -> its last sync facts."""
    marketplaces = {
        entry.name: {
            "current_sha": entry.current_sha,
            "interval": entry.interval,
            "last_ok_at": entry.last_ok_at,
            "last_status": entry.last_status,
        }
        for entry in sorted(entries, key=lambda e: e.name)
    }
    return {"marketplaces": marketplaces, "schema": SCHEMA}


@dataclass(frozen=True, slots=True)
class StateWrite:
    notes: tuple[str, ...]


class StateFiles:
    """The three state files under `<yakiire_home>/state`."""

    def __init__(self, yakiire_home: Path) -> None:
        self._home = yakiire_home

    @property
    def state_dir(self) -> Path:
        return self._home / "state"

    @property
    def installed_skills_path(self) -> Path:
        return self.state_dir / "installed-skills.json"

    @property
    def install_state_path(self) -> Path:
        return self.state_dir / "install-state.json"

    @property
    def sync_status_path(self) -> Path:
        return self.state_dir / "sync-status.json"

    def write(
        self,
        rows: Sequence[InstalledRow],
        sync: Sequence[SyncStatusInput],
        native_skills: NativeSkills | None = None,
    ) -> StateWrite:
        """Regenerate all three files from `rows`; each is replaced atomically."""
        ensure_private_directory(self._home)
        ensure_private_directory(self.state_dir)
        skills, notes = installed_skills_document(rows, native_skills)
        write_private(self.installed_skills_path, encode_document(skills))
        write_private(self.install_state_path, encode_document(install_state_document(rows, notes)))
        write_private(self.sync_status_path, encode_document(sync_status_document(sync)))
        return StateWrite(notes)
