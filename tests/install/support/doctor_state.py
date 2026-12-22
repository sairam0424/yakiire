"""Builders of the three state files and of recorded targets for the doctor tests.

The files are written the way `state_file.StateFiles` writes them (same names, schema 1, same
record keys), but as plain JSON so a test can also write a damaged one. Each builder returns a new
value; nothing here is shared between tests.
"""

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from yakiire.core.folderhash import FolderHasher

SCHEMA: Final = 1
STATE_DIR: Final = "state"
INSTALL_STATE: Final = "install-state.json"
SYNC_STATUS: Final = "sync-status.json"
INSTALLED_SKILLS: Final = "installed-skills.json"
SKILL_BODY: Final = "---\nname: demo\ndescription: a demo\n---\n# demo\n"


def state_path(home: Path, name: str) -> Path:
    return home / STATE_DIR / name


def write_json(path: Path, document: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def make_target(parent: Path, name: str, body: str = SKILL_BODY) -> tuple[Path, str]:
    """A skill folder under `parent` and the folder hash a recorded install would carry."""
    folder = parent / name
    folder.mkdir(parents=True)
    (folder / "SKILL.md").write_text(body, encoding="utf-8")
    return folder, FolderHasher().manifest(folder).folder_hash


def row(
    target: Path | str,
    sha: str | None,
    *,
    agent: str = "claude-code",
    mode: str = "copy",
    kind: str = "skill",
    skill_key: str | None = None,
    scope_root: Path | str = "/scope-a",
) -> dict[str, object]:
    return {
        "agent": agent,
        "installed_sha256": sha,
        "kind": kind,
        "mode": mode,
        "scope_key": "0" * 12,
        "scope_root": str(scope_root),
        "skill_key": skill_key,
        "source_sha256": sha,
        "target_path": str(target),
        "updated_at": "2026-12-22T00:00:00Z",
    }


def write_install_state(
    home: Path, rows: Sequence[Mapping[str, object]], notes: Sequence[str] = ()
) -> Path:
    document = {"notes": list(notes), "rows": [dict(item) for item in rows], "schema": SCHEMA}
    return write_json(state_path(home, INSTALL_STATE), document)


def marketplace(last_ok_at: str | None, interval: int | None) -> dict[str, object]:
    return {
        "current_sha": None,
        "interval": interval,
        "last_ok_at": last_ok_at,
        "last_status": "ok",
    }


def write_sync_status(home: Path, marketplaces: Mapping[str, Mapping[str, object]]) -> Path:
    document = {
        "marketplaces": {name: dict(entry) for name, entry in marketplaces.items()},
        "schema": SCHEMA,
    }
    return write_json(state_path(home, SYNC_STATUS), document)


def write_installed_skills(home: Path, keys: Sequence[str]) -> Path:
    entry = {"agents": ["claude-code"], "sha256": "a" * 64, "version": "1.0.0"}
    document = {"schema": SCHEMA, "skills": {key: dict(entry) for key in keys}}
    return write_json(state_path(home, INSTALLED_SKILLS), document)
