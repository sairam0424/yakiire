"""The three-stage report of a skill: what is always loaded, what loads on use, what loads on demand
(F01, S01 5.3 and 4.2).

Stage 1 is the listing every session carries: `name: description`, and `when_to_use` after a space
when the skill has one. It is estimated at one token per four bytes and counts as 0 effective tokens
when the skill turns model invocation off (`disable-model-invocation`, read as Claude Code reads
a boolean). `claude_code_truncated` says description, a space and `when_to_use` are longer
than the 1,536 characters Claude Code keeps in its listing (characters, not bytes). Stage 1 is None
when the listing cannot be formed: no usable frontmatter, or a `name` or `description` that is not
text. A `when_to_use` that is not text or is empty is left out.

Stage 2 is the body, measured in lines (an empty body has none), bytes and tokens, next to the line
count of the whole file; it is None when the closing delimiter was never found. Stage 3 is every
regular file of the folder except the skill file itself, sorted by the bytes of the path, by kind
(the first folder of the path: `scripts`, `references`, `assets`, else `other`), with its size and,
for strict UTF-8 text up to 1 MiB, its lines and tokens, and whether the body names it. A file that
is not text, is longer than 1 MiB, or falls past the read budget has no lines and no tokens; the
budget (`tree.ReadBudget`, 500 files and 16 MiB by default, a fresh one for each call that is not
given its own) says whether anything was left out.

A body names a file when the exact path appears among the matches of `PATH_REF_RE` (with a leading
`./` or `${CLAUDE_SKILL_DIR}/` removed). Lines longer than the regex limit are not searched, like
every regex rule. The frontmatter is not searched. The pieces are pure: one skill, one
report. Standard library plus the base modules.
"""

import dataclasses
from collections.abc import Mapping
from pathlib import Path
from typing import Final

from yakiire.core.skillfmt.constants import (
    CC_LISTING_DESC_CAP,
    MAX_REGEX_LINE_CHARS,
    MAX_SKILL_MD_BYTES,
    PATH_REF_RE,
)
from yakiire.core.skillfmt.frontmatter import as_boolean
from yakiire.core.skillfmt.models import (
    FileKind,
    ParsedSkill,
    ResourceFile,
    Stage1Report,
    Stage2Report,
    Stage3Report,
    StageReport,
)
from yakiire.core.skillfmt.tokens import count_lines, estimate_tokens
from yakiire.core.skillfmt.tree import ReadBudget, SkillTree, build_tree, read_text

_SKILL_FILE_FOLDED: Final = "skill.md"
_SKILL_FILE: Final = "SKILL.md"
_SKILL_DIR_PREFIX: Final = "${CLAUDE_SKILL_DIR}/"
_RELATIVE_PREFIX: Final = "./"
_KINDS: Final[Mapping[str, FileKind]] = {
    "scripts": "scripts",
    "references": "references",
    "assets": "assets",
}


def stage_report(
    parsed: ParsedSkill, tree: SkillTree | None = None, *, budget: ReadBudget | None = None
) -> StageReport:
    """The three stages of `parsed`.

    `tree` is the folder's listing if the caller has one; otherwise the folder (`parsed.root`) is
    walked, and a skill parsed from text alone (no root, no tree) has no stage 3. Files are read
    from `parsed.root` only, so a tree without a root lists its files with no lines or tokens.
    Raises SkillIOError when the folder cannot be listed or a file cannot be read.
    """
    root = parsed.root
    walked = tree
    if walked is None and root is not None:
        walked = build_tree(root)
    files = () if walked is None else _resources(walked, root, parsed.skill_md_name, budget)
    stage3 = Stage3Report(_with_references(files, parsed.body))
    return StageReport(stage1_from(parsed), _stage2_from(parsed), stage3)


def stage1_from(parsed: ParsedSkill) -> Stage1Report | None:
    """Stage 1 of the skill, or None when its listing cannot be formed."""
    values = parsed.frontmatter
    if values is None:
        return None
    name, description = values.get("name"), values.get("description")
    if not isinstance(name, str) or not isinstance(description, str):
        return None
    when = values.get("when_to_use")
    when_to_use = when if isinstance(when, str) else ""
    listing = f"{name}: {description}" + (f" {when_to_use}" if when_to_use else "")
    tokens = estimate_tokens(listing)
    disabled = as_boolean(values.get("disable-model-invocation")) is True
    return Stage1Report(
        name_chars=len(name),
        description_chars=len(description),
        when_to_use_chars=len(when_to_use),
        listing_text_bytes=_byte_length(listing),
        tokens=tokens,
        effective_tokens=0 if disabled else tokens,
        claude_code_truncated=_cut_length(description, when_to_use) > CC_LISTING_DESC_CAP,
    )


def list_stage3(
    skill_dir: Path, *, tree: SkillTree | None = None, budget: ReadBudget | None = None
) -> tuple[ResourceFile, ...]:
    """The stage 3 files of the folder, sorted by path bytes, none of them marked as referenced
    (`stage_report` does that, with the body at hand)."""
    walked = tree if tree is not None else build_tree(skill_dir)
    return _resources(walked, skill_dir, _skill_file_of(walked), budget)


def referenced_paths(body: str) -> frozenset[str]:
    """The relative paths the body names, as `PATH_REF_RE` finds them line by line."""
    found: set[str] = set()
    for line in body.split("\n"):
        if len(line) > MAX_REGEX_LINE_CHARS:
            continue
        found.update(_relative(match.group()) for match in PATH_REF_RE.finditer(line))
    return frozenset(found)


# --- stage 1 and 2 -----------------------------------------------------------------------------


def _byte_length(text: str) -> int:
    return len(text.encode("utf-8", "surrogatepass"))


def _cut_length(description: str, when_to_use: str) -> int:
    """How much of the listing Claude Code's cut counts: description, a space, `when_to_use`."""
    return len(description) + (1 + len(when_to_use) if when_to_use else 0)


def _content_lines(text: str) -> int:
    """The lines of `text`; the empty text has none (unlike `count_lines`, the editor's count)."""
    return count_lines(text) if text else 0


def _stage2_from(parsed: ParsedSkill) -> Stage2Report | None:
    body = parsed.body
    if body is None:
        return None
    return Stage2Report(
        file_lines=count_lines(parsed.text),
        body_lines=_content_lines(body),
        body_bytes=_byte_length(body),
        body_tokens=estimate_tokens(body),
    )


# --- stage 3 -----------------------------------------------------------------------------------


def _skill_file_of(tree: SkillTree) -> str | None:
    """The file of the folder that holds the skill: `SKILL.md`, else its first other spelling.

    A path below the folder never matches, because the name it is folded to has no slash."""
    names = sorted(file.rel for file in tree.files if file.rel.casefold() == _SKILL_FILE_FOLDED)
    if _SKILL_FILE in names:
        return _SKILL_FILE
    return names[0] if names else None


def _resources(
    tree: SkillTree, root: Path | None, skill_file: str | None, budget: ReadBudget | None
) -> tuple[ResourceFile, ...]:
    spend = ReadBudget() if budget is None else budget
    return tuple(
        _resource(file.rel, file.size, root, spend) for file in tree.files if file.rel != skill_file
    )


def _resource(rel: str, size: int, root: Path | None, budget: ReadBudget) -> ResourceFile:
    text = None
    if root is not None and size <= MAX_SKILL_MD_BYTES:
        text = read_text(root, rel, budget=budget)
    lines = None if text is None else _content_lines(text)
    tokens = None if text is None else estimate_tokens(text)
    return ResourceFile(rel, _kind(rel), size, lines, tokens, referenced=False)


def _kind(rel: str) -> FileKind:
    head, separator, _ = rel.partition("/")
    return _KINDS.get(head, "other") if separator else "other"


def _relative(reference: str) -> str:
    return reference.removeprefix(_SKILL_DIR_PREFIX).removeprefix(_RELATIVE_PREFIX)


def _with_references(files: tuple[ResourceFile, ...], body: str | None) -> tuple[ResourceFile, ...]:
    named = referenced_paths(body or "")
    return tuple(
        dataclasses.replace(file, referenced=True) if file.path in named else file for file in files
    )
