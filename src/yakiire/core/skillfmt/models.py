"""The values the skill parser, the stage readers and discovery hand to the lint engine.

Every model is a frozen, slotted dataclass. A model that holds a mapping (`Diagnostic.data`,
`ParsedSkill.frontmatter`, `ParsedSkill.key_pos`) compares by identity (`eq=False`: the generated
hash of a mapping field would fail) and freezes what it is given, so a caller that keeps its own
dict cannot change a model afterwards. Mappings become `MappingProxyType` views, lists become
tuples, sets become frozensets; the YAML aliases that could make a structure refer to itself are
refused before anything is loaded, so `deep_freeze` never meets a cycle.

The stage models know their own JSON shape, which is the report shape of S01 4.2 with its key
order; the fixed limits (`target_tokens`, `max_lines_exclusive`, `max_tokens`) are written from the
ruleset constants, not stored. Standard library only.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Literal

from yakiire.core.skillfmt.constants import (
    MAX_BODY_TOKENS,
    MAX_SKILL_LINES_EXCLUSIVE,
    STAGE1_TARGET_TOKENS,
)

type FileKind = Literal["scripts", "references", "assets", "other"]


def deep_freeze(value: object) -> object:
    """A read-only copy of `value`: mappings as `MappingProxyType`, lists and tuples as tuples,
    sets as frozensets, anything else (strings, numbers, dates, bytes) as it is.

    The input must not refer to itself.
    """
    if isinstance(value, Mapping):
        return _freeze_mapping(value)
    if isinstance(value, list | tuple):
        return tuple(deep_freeze(item) for item in value)
    if isinstance(value, set | frozenset):
        return frozenset(deep_freeze(item) for item in value)
    return value


def _freeze_mapping(value: Mapping[str, object]) -> Mapping[str, object]:
    return MappingProxyType({key: deep_freeze(item) for key, item in value.items()})


def _require_position(line: int, col: int) -> None:
    if line < 1 or col < 1:
        raise ValueError(f"line and col are 1-based, got {line}:{col}")


@dataclass(frozen=True, slots=True)
class KeyPos:
    """Where a top-level frontmatter key starts in the file, 1-based."""

    line: int
    col: int

    def __post_init__(self) -> None:
        _require_position(self.line, self.col)


@dataclass(frozen=True, slots=True, eq=False)
class Diagnostic:
    """A problem the parser found, before any rule has run.

    `rule_id` names the rule that reports it (`SK-FM-003`), `reason` is the machine reason that
    ends up in the finding's `data`, and `line` and `col` are 1-based (a file-level problem is
    1:1). `data` carries the extra facts of that reason.
    """

    rule_id: str
    reason: str
    message: str
    line: int
    col: int
    hint: str | None = None
    data: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require_position(self.line, self.col)
        object.__setattr__(self, "data", _freeze_mapping(self.data))


@dataclass(frozen=True, slots=True, eq=False, kw_only=True)
class ParsedSkill:
    """One `SKILL.md`, split and loaded; what every rule reads.

    `text` is the decoded file with CRLF turned into LF (empty if the file could not be decoded).
    `frontmatter` is None when the block could not be loaded and an empty mapping for an empty
    block; its keys are the text of each top-level key. `body` is None when the closing delimiter
    was not found. `skill_md_name` is the name found on disk (`SKILL.md`, `skill.md`) or None.
    """

    root: Path | None = None
    real_root: Path | None = None
    dir_name: str
    skill_md_name: str | None
    text: str
    fm_first_line: int
    fm_last_line: int | None
    frontmatter: Mapping[str, object] | None
    key_pos: Mapping[str, KeyPos] = field(default_factory=dict)
    body: str | None
    body_first_line: int | None
    diagnostics: tuple[Diagnostic, ...] = ()

    def __post_init__(self) -> None:
        if self.frontmatter is not None:
            object.__setattr__(self, "frontmatter", _freeze_mapping(self.frontmatter))
        object.__setattr__(self, "key_pos", MappingProxyType(dict(self.key_pos)))


@dataclass(frozen=True, slots=True)
class Stage1:
    """What `read_stage1` reads without opening the body: the always-loaded listing fields.

    A value is None when the key is missing or is not a string.
    """

    name: str | None
    description: str | None
    when_to_use: str | None
    disable_model_invocation: bool
    diagnostics: tuple[Diagnostic, ...] = ()


@dataclass(frozen=True, slots=True)
class ResourceFile:
    """A stage 3 file: anything in the folder but `SKILL.md`. `lines` and `tokens` are None for a
    file that is not strict UTF-8 text within the size cap."""

    path: str
    kind: FileKind
    bytes: int
    lines: int | None
    tokens: int | None
    referenced: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "kind": self.kind,
            "bytes": self.bytes,
            "lines": self.lines,
            "tokens": self.tokens,
            "referenced": self.referenced,
        }


@dataclass(frozen=True, slots=True)
class Stage1Report:
    """Stage 1 of the loading model: the name and description listing."""

    name_chars: int
    description_chars: int
    when_to_use_chars: int
    listing_text_bytes: int
    tokens: int
    effective_tokens: int  # 0 when the skill disables model invocation
    claude_code_truncated: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "name_chars": self.name_chars,
            "description_chars": self.description_chars,
            "when_to_use_chars": self.when_to_use_chars,
            "listing_text_bytes": self.listing_text_bytes,
            "tokens": self.tokens,
            "effective_tokens": self.effective_tokens,
            "target_tokens": STAGE1_TARGET_TOKENS,
            "claude_code_truncated": self.claude_code_truncated,
        }


@dataclass(frozen=True, slots=True)
class Stage2Report:
    """Stage 2 of the loading model: the body that loads when the skill runs."""

    file_lines: int
    body_lines: int
    body_bytes: int
    body_tokens: int

    def to_dict(self) -> dict[str, object]:
        return {
            "file_lines": self.file_lines,
            "body_lines": self.body_lines,
            "body_bytes": self.body_bytes,
            "body_tokens": self.body_tokens,
            "max_lines_exclusive": MAX_SKILL_LINES_EXCLUSIVE,
            "max_tokens": MAX_BODY_TOKENS,
        }


@dataclass(frozen=True, slots=True)
class Stage3Report:
    """Stage 3 of the loading model: the files read on demand."""

    files: tuple[ResourceFile, ...]

    @property
    def total_bytes(self) -> int:
        return sum(file.bytes for file in self.files)

    def to_dict(self) -> dict[str, object]:
        return {"files": [file.to_dict() for file in self.files], "total_bytes": self.total_bytes}


@dataclass(frozen=True, slots=True)
class StageReport:
    """The three stages of one skill. A stage the file does not allow measuring is None: stage 1
    when the frontmatter cannot be used, stage 2 when the body cannot be located."""

    stage1: Stage1Report | None
    stage2: Stage2Report | None
    stage3: Stage3Report

    def to_dict(self) -> dict[str, object]:
        return {
            "stage1": None if self.stage1 is None else self.stage1.to_dict(),
            "stage2": None if self.stage2 is None else self.stage2.to_dict(),
            "stage3": self.stage3.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class SkillRef:
    """A skill folder found by discovery.

    `path` is the folder as it was reached, `display` its spelling in a report, `real` its real
    path, and `aliases` the display spellings of every other path that leads to the same folder
    (a per-skill link, a whole-directory link), sorted.
    """

    path: Path
    display: str
    real: Path
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PluginRef:
    """A plugin root (a folder holding `.claude-plugin/plugin.json`) found by discovery."""

    path: Path
    display: str


@dataclass(frozen=True, slots=True)
class Discovery:
    """What discovery found under a path. `partial` is true when a cap or a refusal left
    something unread, and `notes` say what, one line each."""

    skills: tuple[SkillRef, ...]
    plugins: tuple[PluginRef, ...] = ()
    partial: bool = False
    notes: tuple[str, ...] = ()
