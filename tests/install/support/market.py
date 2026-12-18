"""The `acme` fixture marketplace and its layer files (spec section 6), built at test time.

The `always-on` plugins are core-pr and core-chat; the layers are those of the fixture's cwd
`/repo/services/api`.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.install.support.skills import write_tree

PLUGINS: Final = (
    ("core-pr", "always-on", ("pr-review",)),
    ("core-chat", "always-on", ("chat",)),
    ("data-analyst", "standard", ("analyze", "sql-explain")),
    ("tracing", "standard", ("trace",)),
    ("release-tools", "standard", ("release",)),
    ("misc-utils", "standard", ("slugify",)),
)
PLUGIN_VERSION: Final = "1.4.0"


@dataclass(frozen=True, slots=True)
class AcmeMarket:
    root: Path
    catalog: Path
    plugin_names: tuple[str, ...]


def _skill_md(name: str) -> str:
    return f"---\nname: {name}\ndescription: {name} fixture skill.\n---\nbody of {name}\n"


def build_acme(root: Path) -> AcmeMarket:
    """Write the catalog, one directory per plugin, the persona and the company/group layers."""
    entries = []
    for name, tier, skills in PLUGINS:
        entries.append(
            {
                "name": name,
                "source": f"./plugins/{name}",
                "version": PLUGIN_VERSION,
                "metadata": {"tier": tier, "area": "fixtures", "owners": ["acme"]},
            }
        )
        files = {f"plugins/{name}/skills/{skill}/SKILL.md": _skill_md(skill) for skill in skills}
        files[f"plugins/{name}/.claude-plugin/plugin.json"] = json.dumps(
            {"name": name, "version": PLUGIN_VERSION}
        )
        write_tree(root, files)
    catalog = root / ".claude-plugin" / "marketplace.json"
    write_tree(
        root,
        {
            ".claude-plugin/marketplace.json": json.dumps(
                {"name": "acme", "owner": {"name": "Acme"}, "plugins": entries}, indent=2
            ),
            "config/company.yaml": (
                "version: 1\nagents: [claude-code, codex]\nplugins: [core-pr]\n"
                "sync: {interval_minutes: 360}\n"
            ),
            "config/groups/platform.yaml": "version: 1\nagents: [opencode]\nplugins: [tracing]\n",
            "config/personas/data-scientist.yaml": (
                'version: 1\ndescription: "Data scientist"\nplugins: [data-analyst]\n'
            ),
        },
    )
    return AcmeMarket(root, catalog, tuple(name for name, _, _ in PLUGINS))


def write_acme_layers(repo: Path, yakiire_home: Path) -> tuple[Path, ...]:
    """The repo, dir, user and local layer files of the section 6 fixture."""
    pin = '{name: release-tools, version: "1.2.0"}'
    head = "version: 1\n"
    files = {
        "repo/.yakiire/yakiire.yaml": (
            f"{head}group: platform\npersonas: [data-scientist]\nplugins: [{pin}]\n"
        ),
        "repo/services/api/.yakiire/yakiire.yaml": f"{head}plugins: [tracing]\nskills: [slugify]\n",
        "repo/.yakiire.local.yaml": f"{head}plugins: [{pin}]\n",
    }
    write_tree(repo.parent, files)
    user = yakiire_home / "user.yaml"
    write_tree(
        yakiire_home, {"user.yaml": "version: 1\nagents: [cursor]\nplugins: [data-analyst]\n"}
    )
    return (*(repo.parent / name for name in files), user)
