"""`lock.json` (S03 step 9, spec 4.2): the reproducible record `install --frozen` checks.

The bytes are deterministic (sorted keys, sorted entries and skills, two-space indent, one
newline) so the file diffs cleanly in a repository, and a rewrite that only changes
`generatedAt` is skipped. A lock with an unknown `lockVersion`, a wrong shape or invalid JSON is
refused and never rewritten. The file and its directory are lstat-verified real entries (LENS-4):
a link or pipe is refused, never followed.
"""

import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

from yakiire.core.canonical_json import canonical_sha256
from yakiire.core.clock import parse_utc
from yakiire.core.safeio import UnsafeFile, read_untrusted_text
from yakiire.install.errors import InstallError, install_error
from yakiire.install.roots import Scope
from yakiire.install.seam import AGENT_IDS, InstalledRow
from yakiire.install.state_file import NativeSkills, ensure_private_directory, write_private

LOCK_VERSION: Final = 1
LOCK_MAX_BYTES: Final = 4 * 1024 * 1024
_HEX64: Final = frozenset("0123456789abcdef")
_MODES: Final = ("native", "skills-dir", "symlink")
_KINDS: Final = ("plugin", "skill")
_TOP_KEYS: Final = frozenset({"lockVersion", "generatedAt", "marketplaces", "entries"})
_ENTRY_KEYS: Final = frozenset(
    {"kind", "name", "marketplace", "version", "sourceSha256", "agents", "skills"}
)


@dataclass(frozen=True, slots=True)
class LockMarketplace:
    url: str
    sha: str


@dataclass(frozen=True, slots=True)
class LockAgent:
    """`installed_sha256` is None for a native install (the agent's own cache holds the copy)."""

    mode: str
    installed_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class LockEntry:
    kind: str
    name: str
    marketplace: str
    version: str
    source_sha256: str
    agents: Mapping[str, LockAgent]
    skills: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class LockFile:
    generated_at: str
    marketplaces: Mapping[str, LockMarketplace]
    entries: tuple[LockEntry, ...]


def lock_path(scope: Scope, scope_root: Path, yakiire_home: Path) -> Path:
    """`$YAKIIRE_HOME/lock.json` for the user scope, `<repo>/.yakiire/lock.json` for a project."""
    return yakiire_home / "lock.json" if scope == "user" else scope_root / ".yakiire" / "lock.json"


def _entry_document(entry: LockEntry) -> dict[str, object]:
    agents: dict[str, object] = {}
    for name, agent in entry.agents.items():
        found: dict[str, object] = {"mode": agent.mode}
        if agent.installed_sha256 is not None:
            found["installedSha256"] = agent.installed_sha256
        agents[name] = found
    return {
        "kind": entry.kind,
        "name": entry.name,
        "marketplace": entry.marketplace,
        "version": entry.version,
        "sourceSha256": entry.source_sha256,
        "agents": agents,
        "skills": sorted(entry.skills),
    }


def lock_to_bytes(lock: LockFile) -> bytes:
    ordered = sorted(lock.entries, key=lambda e: (e.marketplace, e.name, e.kind))
    document = {
        "lockVersion": LOCK_VERSION,
        "generatedAt": lock.generated_at,
        "marketplaces": {n: {"url": m.url, "sha": m.sha} for n, m in lock.marketplaces.items()},
        "entries": [_entry_document(entry) for entry in ordered],
    }
    return (json.dumps(document, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()


def _refuse(reason: str, message: str) -> InstallError:
    return install_error("E_CONFIG_PARSE", message, {"reason": reason})


def _invalid(message: str) -> InstallError:
    return _refuse("invalid_lock", f"lock.json is not valid: {message}")


def _hex(value: object, length: int, label: str) -> str:
    if not (isinstance(value, str) and len(value) == length and set(value) <= _HEX64):
        raise _invalid(f"{label} must be {length} lowercase hex characters")
    return value


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise _invalid(f"{label} must be a non-empty string")
    return value


def _mapping(value: object, label: str, keys: frozenset[str] | None = None) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(k, str) for k in value):
        raise _invalid(f"{label} must be an object")
    if keys is not None and set(value) != keys:
        raise _invalid(f"{label} must have exactly the keys {sorted(keys)}")
    return value


def _agent(name: str, value: object) -> LockAgent:
    if name not in AGENT_IDS:
        raise _invalid(f"agent {name!r} is not one of the five agent ids")
    found = _mapping(value, f"agents.{name}")
    if "mode" not in found or set(found) - {"mode", "installedSha256"}:
        raise _invalid(f"agents.{name} must have `mode` and may have `installedSha256`")
    if found["mode"] not in _MODES:
        raise _invalid(f"agents.{name}.mode must be one of {_MODES}")
    sha = found.get("installedSha256")
    return LockAgent(str(found["mode"]), None if sha is None else _hex(sha, 64, "installedSha256"))


def _entry(value: object) -> LockEntry:
    found = _mapping(value, "an entry", _ENTRY_KEYS)
    if found["kind"] not in _KINDS:
        raise _invalid(f"entry kind must be one of {_KINDS}")
    skills = found["skills"]
    if not isinstance(skills, list) or any(not isinstance(s, str) for s in skills):
        raise _invalid("skills must be a list of strings")
    agents = _mapping(found["agents"], "agents")
    return LockEntry(
        kind=str(found["kind"]),
        name=_text(found["name"], "name"),
        marketplace=_text(found["marketplace"], "marketplace"),
        version=_text(found["version"], "version"),
        source_sha256=_hex(found["sourceSha256"], 64, "sourceSha256"),
        agents={name: _agent(name, agent) for name, agent in agents.items()},
        skills=tuple(skills),
    )


def lock_from_bytes(data: bytes) -> LockFile:
    """Parse and validate; E_CONFIG_PARSE with `details.reason` names what is wrong."""
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise _refuse("invalid_json", "lock.json is not valid JSON") from exc
    if not isinstance(document, dict):
        raise _refuse("invalid_json", "lock.json must hold one JSON object")
    version = document.get("lockVersion")
    if type(version) is not int or version != LOCK_VERSION:
        raise _refuse("lock_version_unknown", f"lock.json has an unknown lockVersion {version!r}")
    top = _mapping(document, "lock.json", _TOP_KEYS)
    stamp = _text(top["generatedAt"], "generatedAt")
    try:
        parse_utc(stamp)
    except ValueError as exc:
        raise _invalid("generatedAt must be a UTC timestamp ending in Z") from exc
    markets = _mapping(top["marketplaces"], "marketplaces")
    entries = top["entries"]
    if not isinstance(entries, list):
        raise _invalid("entries must be a list")
    return LockFile(
        generated_at=stamp,
        marketplaces={
            name: LockMarketplace(
                _text(_mapping(m, name, frozenset({"url", "sha"}))["url"], "url"),
                _hex(_mapping(m, name, frozenset({"url", "sha"}))["sha"], 40, "marketplace sha"),
            )
            for name, m in markets.items()
        },
        entries=tuple(_entry(item) for item in entries),
    )


def read_lock(path: Path) -> LockFile | None:
    """The lock at `path`; None when there is none. A link, pipe or oversize file is refused."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    try:
        text = read_untrusted_text(path, max_bytes=LOCK_MAX_BYTES)
    except UnsafeFile as exc:
        if exc.reason in ("symlink", "not_regular"):
            raise install_error(
                "E_PATH_ESCAPE",
                "lock.json is a link or not a plain file and was not read",
                {"path": os.fspath(path), "reason": exc.reason},
            ) from exc
        raise _refuse(exc.reason, f"lock.json cannot be read ({exc.reason})") from exc
    return lock_from_bytes(text.encode("utf-8"))


def write_lock(path: Path, lock: LockFile) -> bool:
    """Write `lock` atomically (0600, in a 0700 directory); False when nothing but `generatedAt`
    would change. An existing lock that is unknown, future or unreadable stops the write."""
    ensure_private_directory(path.parent)
    existing = read_lock(path)
    wanted = lock_to_bytes(lock)
    if (
        existing is not None
        and lock_to_bytes(replace(existing, generated_at=lock.generated_at)) == wanted
    ):
        return False
    write_private(path, wanted)
    return True


def _newest(group: Sequence[InstalledRow]) -> InstalledRow:
    return max(group, key=lambda item: (item.updated_at, item.id))


def _agent_hash(rows: Sequence[InstalledRow]) -> str:
    if len(rows) == 1:
        return rows[0].installed_sha256
    return canonical_sha256(sorted([item.skill or "", item.installed_sha256] for item in rows))


def lock_from_installs(
    rows: Sequence[InstalledRow],
    *,
    marketplaces: Mapping[str, LockMarketplace],
    generated_at: str,
    native_skills: NativeSkills | None = None,
    plugin_sources: Mapping[tuple[str, str], str] | None = None,
) -> LockFile:
    """One entry per installed plugin or skill, built from live `ins_install` rows.

    A flattened plugin has one row per skill, so its `sourceSha256` is `plugin_sources[(marketplace,
    plugin)]` when the caller knows it and otherwise a hash of the sorted `[skill, source_sha256]`
    pairs; the same rule gives an agent's `installedSha256` when it holds several of those rows.
    """
    groups: dict[tuple[str, str, str], list[InstalledRow]] = {}
    for item in rows:
        name = item.plugin if item.kind == "plugin" else item.skill
        if item.status == "removed" or name is None:
            continue
        groups.setdefault((item.marketplace, item.kind, name), []).append(item)
    entries = []
    for (market, kind, name), group in sorted(groups.items()):
        natives = [item for item in group if item.mode == "native"]
        members = {
            item.skill: item.source_sha256 for item in group if item.mode != "native" and item.skill
        }
        skills = dict(members)
        for item in natives:
            skills.update(native_skills(item) if native_skills is not None else {})
        known = (plugin_sources or {}).get((market, name))
        derived = (
            natives[0].source_sha256
            if natives
            else canonical_sha256(sorted([s, h] for s, h in members.items()))
        )
        source = _newest(group).source_sha256 if kind == "skill" else known or derived
        per_agent: dict[str, list[InstalledRow]] = {}
        for item in group:
            per_agent.setdefault(item.agent, []).append(item)
        entries.append(
            LockEntry(
                kind=kind,
                name=name,
                marketplace=market,
                version=_newest(group).version,
                source_sha256=source,
                agents={
                    agent: LockAgent(
                        held[0].mode, None if held[0].mode == "native" else _agent_hash(held)
                    )
                    for agent, held in sorted(per_agent.items())
                },
                skills=tuple(sorted(skills)) if kind == "plugin" else (),
            )
        )
    return LockFile(
        generated_at=generated_at, marketplaces=dict(marketplaces), entries=tuple(entries)
    )
