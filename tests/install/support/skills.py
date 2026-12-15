"""Skill tree builders, built from parts at test time, and the hash-role helper that plan steps 6
and 13 reuse: the SOURCE hash (what the gate scans and the lock binds) and the INSTALLED hash
(the stage after S03 5.5 step 2: no `yakiire-evals/`, plus the overlay when the skill opts out)."""

import shutil
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.folderhash import folder_hash

FILE_MODE: Final = 0o644
EXEC_MODE: Final = 0o755
EVALS_DIR: Final = "yakiire-evals"
OVERLAY_PATH: Final = "agents/openai.yaml"
OVERLAY_TEXT: Final = "policy:\n  allow_implicit_invocation: false\n"
OPT_OUT_LINE: Final = "disable-model-invocation: true"

BASIC_FILES: Final = {
    "SKILL.md": "---\nname: basic\n---\nbody\n",
    "scripts/run.sh": "#!/bin/sh\necho hi\n",
    "references/notes.md": "notes\n",
}
ONLY_SKILL_MD: Final = "---\nname: only\ndescription: d\n---\nhello\n"
HEALME_SKILL_MD: Final = (
    "---\nname: healme\ndescription: d\ndisable-model-invocation: true\n---\nhello\n"
)
HEALME_EDITED_SKILL_MD: Final = "---\nname: healme\ndescription: d\n---\nedited\n"
CASE_PATH: Final = f"{EVALS_DIR}/c1/case.yaml"


def write_tree(
    root: Path, files: Mapping[str, str], modes: Mapping[str, int] | None = None
) -> Path:
    """Write `files` (relative name -> text) under `root`; mode 0644 unless `modes` says else."""
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        target.chmod((modes or {}).get(name, FILE_MODE))
    root.mkdir(parents=True, exist_ok=True)
    return root


def build_basic(dest: Path) -> Path:
    """AT-S03-01: `scripts/run.sh` is executable, the other two files are not."""
    return write_tree(dest, BASIC_FILES, {"scripts/run.sh": EXEC_MODE})


def build_only(dest: Path) -> Path:
    """AT-S03-03: a skill that is one `SKILL.md`."""
    return write_tree(dest, {"SKILL.md": ONLY_SKILL_MD})


def build_healme(dest: Path, *, case: str = "x\n") -> Path:
    """The `healme` source tree of AT-S03-24 (`case` is what the race hook rewrites)."""
    return write_tree(dest, {"SKILL.md": HEALME_SKILL_MD, CASE_PATH: case})


def build_healme_installed(dest: Path, *, skill_md: str = HEALME_SKILL_MD) -> Path:
    """The `healme` stage after step 2b: no evals folder, the overlay present."""
    return write_tree(dest, {"SKILL.md": skill_md, OVERLAY_PATH: OVERLAY_TEXT})


def opts_out_of_model_invocation(skill_md: str) -> bool:
    """True when the frontmatter of `skill_md` carries `disable-model-invocation: true`."""
    lines = skill_md.split("\n")
    if not lines or lines[0] != "---":
        return False
    for line in lines[1:]:
        if line == "---":
            return False
        if line == OPT_OUT_LINE:
            return True
    return False


def installed_projection(source: Path, dest: Path) -> Path:
    """A model of S03 5.5 step 2: copy `source` without `yakiire-evals/`, add the overlay when
    SKILL.md opts out of model invocation (whichever agent installs: D-S03-9)."""
    dest.mkdir(parents=True, exist_ok=True)
    for path in sorted(source.rglob("*")):
        relative = path.relative_to(source)
        if relative.parts[0] == EVALS_DIR or not path.is_file():
            continue
        target = dest / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
    skill_md = (source / "SKILL.md").read_text()
    if opts_out_of_model_invocation(skill_md):
        write_tree(dest, {OVERLAY_PATH: OVERLAY_TEXT})
    return dest


@dataclass(frozen=True, slots=True)
class HashRoles:
    """The two hashes of one skill; `identity` when the install changes no byte."""

    source_sha256: str
    installed_sha256: str

    @property
    def identity(self) -> bool:
        return self.source_sha256 == self.installed_sha256


def hash_roles(source: Path, work: Path) -> HashRoles:
    """Hash `source` as published and its installed projection built under `work`."""
    installed = installed_projection(source, work / "installed")
    return HashRoles(folder_hash(source), folder_hash(installed))


def build_hostile(dest: Path, kind: str) -> Path:
    """Hostile skill variants of AT-S03-14 (symlink, bad name, name != folder)."""
    if kind == "symlink":
        write_tree(dest, {"SKILL.md": f"---\nname: {dest.name}\ndescription: d\n---\nb\n"})
        (dest / "link").symlink_to("SKILL.md")
    elif kind == "bad-name":
        write_tree(dest, {"SKILL.md": "---\nname: Bad_Name\ndescription: d\n---\nb\n"})
    elif kind == "name-mismatch":
        write_tree(dest, {"SKILL.md": "---\nname: other\ndescription: d\n---\nb\n"})
    else:
        raise ValueError(f"unknown hostile kind {kind!r}")
    return dest
