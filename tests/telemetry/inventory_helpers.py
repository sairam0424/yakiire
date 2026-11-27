"""Builders for a fake Claude Code config directory (skills, plugins, settings).

The settings file always carries a marker next to the two keys the inventory may read, so the tests
can prove that nothing else from it is kept or printed.
"""

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

CANARY = "PRIVATE-" + "SETTINGS-" + "MARKER"


def skill_folder(parent: Path, name: str, *, display_name: str | None = None) -> Path:
    folder = parent / name
    folder.mkdir(parents=True, exist_ok=True)
    head = f"---\nname: {display_name or name}\ndescription: example\n---\n"
    (folder / "SKILL.md").write_text(head + "body\n")
    return folder


def make_config(
    root: Path,
    *,
    user_skills: Sequence[str] = (),
    overrides: Mapping[str, Any] | Sequence[str] = (),
    plugins: Mapping[str, Mapping[str, Any]] | None = None,
    write_settings: bool = True,
) -> Path:
    """`plugins` maps "name@market" to {"skills": [...], "enabled": True | False | None}.

    `enabled` None leaves the plugin out of `enabledPlugins`. Returns the config directory.
    """
    root.mkdir(parents=True, exist_ok=True)
    for name in user_skills:
        skill_folder(root / "skills", name)
    registry: dict[str, list[dict[str, str]]] = {}
    enabled: dict[str, bool] = {}
    for key, spec in (plugins or {}).items():
        install = root / "plugins" / "cache" / key.replace("@", "__") / "1.0.0"
        install.mkdir(parents=True, exist_ok=True)
        for name in spec.get("skills", []):
            skill_folder(install / "skills", name)
        registry[key] = [{"installPath": str(install), "version": "1.0.0", "scope": "user"}]
        if spec.get("enabled") is not None:
            enabled[key] = bool(spec["enabled"])
    if plugins:
        (root / "plugins").mkdir(exist_ok=True)
        (root / "plugins" / "installed_plugins.json").write_text(
            json.dumps({"version": 2, "plugins": registry})
        )
    if write_settings:
        off = (
            dict(overrides)
            if isinstance(overrides, Mapping)
            else {name: "off" for name in overrides}
        )
        settings = {
            "skillOverrides": off,
            "enabledPlugins": enabled,
            "statusLine": CANARY,
            "env": {"SOME_VALUE": CANARY},
        }
        (root / "settings.json").write_text(json.dumps(settings))
    return root
