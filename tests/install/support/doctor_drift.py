"""Builders of the shared skill folder and its Claude link for the doctor drift tests.

A `symlink` row records the LINK `<scope_root>/.claude/skills/<name>` as its target and the hash of
the shared folder `<scope_root>/.agents/skills/<name>` as its installed hash (see `dir_applier`).
Both paths and the link text come from the engine constants, so a drift in the layout shows here.
"""

import os
from dataclasses import dataclass
from pathlib import Path

from tests.install.support import doctor_state as ds
from yakiire.install.adapters.base import AGENTS_SKILLS, CLAUDE_SKILLS
from yakiire.install.skillstore.links import link_text


@dataclass(frozen=True, slots=True)
class LinkedSkill:
    """One shared skill folder, the link that points at it, and the hash a row would record."""

    scope_root: Path
    name: str
    canonical: Path
    link: Path
    sha: str

    def row(self, *, skill_key: str | None = None) -> dict[str, object]:
        key = self.name if skill_key is None else skill_key
        return ds.row(
            self.link,
            self.sha,
            mode="symlink",
            skill_key=key,
            scope_root=self.scope_root,
        )


def make_linked_skill(
    scope_root: Path, name: str = "demo", body: str = ds.SKILL_BODY
) -> LinkedSkill:
    canonical, sha = ds.make_target(scope_root / AGENTS_SKILLS, name, body)
    link = scope_root / CLAUDE_SKILLS / name
    link.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(link_text(CLAUDE_SKILLS, AGENTS_SKILLS, name), link)
    return LinkedSkill(scope_root, name, canonical, link, sha)


def retarget(link: Path, text: str) -> None:
    """Replace the link at `link` with one that holds `text` (a new link, never an edit)."""
    link.unlink()
    os.symlink(text, link)
