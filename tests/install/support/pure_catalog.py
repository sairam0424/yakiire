"""Builders for the catalog tests: the `acme` marketplace of spec section 6 together with its six
layers, and small hand-made releases (a catalog file, plugins holding skills) for hostile cases."""

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from tests.install.support import market, pure_layers
from tests.install.support.env import TempWorld
from tests.install.support.skills import write_tree

CATALOG_REL: Final = ".claude-plugin/marketplace.json"


def skill_md(name: str, body: str = "body") -> str:
    return f"---\nname: {name}\ndescription: d\n---\n{body}\n"


def build_acme_world(world: TempWorld) -> pure_layers.Acme:
    """The six layers of section 6 and, in the same marketplace copy, the catalog and plugins."""
    acme = pure_layers.build_acme(world)
    market.build_acme(acme.marketplace)
    return acme


def new_release(world: TempWorld, name: str = "release") -> Path:
    root = world.root / "releases" / name
    root.mkdir(parents=True, exist_ok=True)
    return root


def write_raw_catalog(root: Path, text: str) -> Path:
    target = root / CATALOG_REL
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def entry(name: str, **fields: object) -> dict[str, object]:
    return {"name": name, "source": f"./plugins/{name}", "version": "1.0.0", **fields}


def without(item: Mapping[str, object], key: str) -> dict[str, object]:
    return {name: value for name, value in item.items() if name != key}


def write_catalog(root: Path, plugins: Sequence[object], **top: object) -> Path:
    document: dict[str, object] = {
        "name": "acme",
        "owner": {"name": "Acme"},
        "plugins": list(plugins),
        **top,
    }
    return write_raw_catalog(root, json.dumps(document))


def add_plugin(
    root: Path,
    name: str,
    skills: Mapping[str, str] | None = None,
    manifest_version: str | None = "1.0.0",
) -> dict[str, object]:
    """`plugins/<name>` holding the skills (name -> SKILL.md body) and its catalog entry."""
    files = {
        f"plugins/{name}/skills/{skill}/SKILL.md": skill_md(skill, body)
        for skill, body in (skills or {}).items()
    }
    if manifest_version is not None:
        files[f"plugins/{name}/.claude-plugin/plugin.json"] = json.dumps(
            {"name": name, "version": manifest_version}
        )
    write_tree(root, files)
    (root / "plugins" / name).mkdir(parents=True, exist_ok=True)
    return entry(name)


def release_with(world: TempWorld, item: object, name: str = "p") -> Path:
    """A release whose only catalog entry is `item`; `plugins/<name>` exists with one skill."""
    root = new_release(world)
    add_plugin(root, name, {"s": "x"})
    write_catalog(root, [item])
    return root
