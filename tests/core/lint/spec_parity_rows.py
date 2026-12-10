"""The rows of the spec-parity test: one skill folder each, and what the two validators say of it.

The reference validator of the Agent Skills spec (`skills-ref validate`) answers with a list of
error strings, exit 0 for a valid skill and 1 for an invalid one. What it says of each row below is
written down here from its documented behaviour: the spec's limits (a name of 64 characters, a
description of 1,024, a compatibility of 500), its six-key allow-list, its name rules (lower case,
no hyphen at either end or twice in a row, only letters, digits and hyphens, the folder name),
the two required keys, and a SKILL.md that has a frontmatter block which parses to a mapping. It
reads that block with strictyaml, which refuses flow style (`[a, b]`, `{a: b}`), so a row that
needs a list or a mapping writes it in block style. Its
messages are kept as a kind (`name_too_long`), not as text, because the test needs the meaning of
a message and not its wording. `KIND_RULES` is the map from a kind to the rule or rules of ours
that report the same thing.

The live comparison with the real program, which needs a skills-ref install and so a network,
runs only when `SKILLS_REF_BIN` names one; it is what proves the table below right.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.support.trees import copy_fixture, write_tree

DELIMITER: Final = "---"
SKILL_FILE: Final = "SKILL.md"
GOOD_DESCRIPTION: Final = "Use when the user asks for a demo."

# What the reference validator reports -> the rule(s) of ours that report it.
KIND_RULES: Final[Mapping[str, tuple[str, ...]]] = {
    "missing_file": ("SK-LAY-001",),
    "no_frontmatter": ("SK-FM-001",),
    "unclosed_frontmatter": ("SK-FM-002",),
    "invalid_yaml": ("SK-FM-003",),
    "not_a_mapping": ("SK-FM-003",),
    "missing_field": ("SK-FM-004",),
    "name_not_lowercase": ("SK-NAME-001",),
    "name_hyphen_at_an_end": ("SK-NAME-001",),
    "name_double_hyphen": ("SK-NAME-001",),
    "name_bad_character": ("SK-NAME-001",),
    "name_too_long": ("SK-NAME-002",),
    "directory_mismatch": ("SK-NAME-003",),
    "description_empty": ("SK-DESC-001",),
    "description_too_long": ("SK-DESC-002",),
    "compatibility_too_long": ("SK-FM-007",),
    # a key outside the six of the spec: a warning of ours (SK-FM-005 for a key no client knows,
    # SK-PORT-001 for a key the target does not take), an error only for the target claude-ai
    "unexpected_field": ("SK-FM-005", "SK-PORT-001"),
}


@dataclass(frozen=True, slots=True, eq=False)
class Row:
    """One folder. `files` are the files written into it (none: an empty folder) or `fixture` is
    the committed folder copied into it; `reference` are the kinds of error the reference validator
    reports (none: valid); `ours` are the rule ids of the errors `spec_errors` returns, in order."""

    id: str
    dir_name: str
    reference: tuple[str, ...]
    ours: tuple[str, ...]
    files: Mapping[str, str]
    fixture: str | None = None

    @property
    def reference_is_valid(self) -> bool:
        return not self.reference


def skill_text(name: str, description: str = GOOD_DESCRIPTION, extra: str = "") -> str:
    """A SKILL.md of the two required keys, `extra` lines of frontmatter and a one-line body."""
    return f"{DELIMITER}\nname: {name}\ndescription: {description}\n{extra}{DELIMITER}\nbody\n"


def _quoted(text: str) -> str:
    return f'"{text}"'


def _one_skill(
    row_id: str,
    name: str,
    reference: tuple[str, ...] = (),
    ours: tuple[str, ...] = (),
    *,
    dir_name: str | None = None,
    description: str = GOOD_DESCRIPTION,
    extra: str = "",
) -> Row:
    text = skill_text(name, description, extra)
    return Row(row_id, dir_name or name, reference, ours, {SKILL_FILE: text})


def _raw(row_id: str, text: str, reference: tuple[str, ...], ours: tuple[str, ...]) -> Row:
    return Row(row_id, "x", reference, ours, {SKILL_FILE: text})


LONG_NAME: Final = "a" * 65
LONG_COMPATIBILITY: Final = "c" * 501

# The rows on which the two validators give the same verdict for the same reason.
AGREEING_ROWS: Final[tuple[Row, ...]] = (
    Row("clean-fixture", "checking-api-health", (), (), {}, "skills/checking-api-health"),
    Row("plug-skill-fixture", "plug-skill", (), (), {}, "skills/plug-skill"),
    _one_skill("name-uppercase", "PDF-Processing", ("name_not_lowercase",), ("SK-NAME-001",)),
    _one_skill("name-leading-hyphen", "-pdf", ("name_hyphen_at_an_end",), ("SK-NAME-001",)),
    _one_skill("name-trailing-hyphen", "pdf-", ("name_hyphen_at_an_end",), ("SK-NAME-001",)),
    _one_skill("name-double-hyphen", "pdf--processing", ("name_double_hyphen",), ("SK-NAME-001",)),
    _one_skill("name-underscore", "pdf_processing", ("name_bad_character",), ("SK-NAME-001",)),
    _one_skill("name-64-characters", "a" * 64),
    _one_skill("name-65-characters", LONG_NAME, ("name_too_long",), ("SK-NAME-002",)),
    _one_skill("name-not-the-folder", "x", ("directory_mismatch",), ("SK-NAME-003",), dir_name="y"),
    _raw(
        "description-missing",
        f"{DELIMITER}\nname: x\n{DELIMITER}\n",
        ("missing_field",),
        ("SK-FM-004",),
    ),
    _one_skill(
        "description-empty", "x", ("description_empty",), ("SK-DESC-001",), description='""'
    ),
    _one_skill(
        "description-one-blank", "x", ("description_empty",), ("SK-DESC-001",), description='" "'
    ),
    _one_skill(
        "description-one-tab", "x", ("description_empty",), ("SK-DESC-001",), description='"\\t"'
    ),
    _one_skill(
        "description-one-newline",
        "x",
        ("description_empty",),
        ("SK-DESC-001",),
        description='"\\n"',
    ),
    _one_skill("description-1024-characters", "x", description=_quoted("d" * 1024)),
    _one_skill(
        "description-1025-characters",
        "x",
        ("description_too_long",),
        ("SK-DESC-002",),
        description=_quoted("d" * 1025),
    ),
    _one_skill("compatibility-500-characters", "x", extra=f"compatibility: {'c' * 500}\n"),
    _one_skill(
        "compatibility-501-characters",
        "x",
        ("compatibility_too_long",),
        ("SK-FM-007",),
        extra=f"compatibility: {LONG_COMPATIBILITY}\n",
    ),
    _raw("frontmatter-missing", "name: x\ndescription: d\n", ("no_frontmatter",), ("SK-FM-001",)),
    _raw(
        "frontmatter-unclosed",
        f"{DELIMITER}\nname: x\ndescription: d\n",
        ("unclosed_frontmatter",),
        ("SK-FM-002",),
    ),
    _raw(
        "frontmatter-not-yaml",
        f"{DELIMITER}\nname: x\ndescription: Use when: asked\n{DELIMITER}\n",
        ("invalid_yaml",),
        ("SK-FM-003",),
    ),
    _raw(
        "frontmatter-not-a-mapping",
        f"{DELIMITER}\n- name\n- description\n{DELIMITER}\n",
        ("not_a_mapping",),
        ("SK-FM-003",),
    ),
    Row("skill-file-missing", "x", ("missing_file",), ("SK-LAY-001",), {}),
)

# The rows on which they differ, each for a reason the spec of the linter gives (S01 5.4, D-S01-5).
NON_ASCII: Final = _one_skill(
    "name-with-an-accent", "café", (), ("SK-NAME-001",)
)  # the reference accepts any letter, we take ASCII only
LOWERCASE_FILE: Final = Row(
    "skill-file-in-lower-case", "x", (), ("SK-LAY-001",), {"skill.md": skill_text("x")}
)  # the reference accepts skill.md, we want SKILL.md
UNKNOWN_KEY: Final = _one_skill(
    "key-no-client-knows", "x", ("unexpected_field",), (), extra="x-custom: 1\n"
)
CLAUDE_CODE_KEY: Final = _one_skill(
    "key-of-claude-code-only", "x", ("unexpected_field",), (), extra="argument-hint: a file\n"
)
METADATA_LIST: Final = _one_skill(
    "metadata-that-is-a-list", "x", (), ("SK-FM-006",), extra="metadata:\n  - a\n  - b\n"
)  # the reference does not look at the value of metadata; block style, as it refuses flow style
TOOLS_NUMBER: Final = _one_skill(
    "allowed-tools-that-is-a-number", "x", (), ("SK-FM-006",), extra="allowed-tools: 42\n"
)  # nor at the format of allowed-tools
DIFFERENT_ROWS: Final[tuple[Row, ...]] = (
    NON_ASCII,
    LOWERCASE_FILE,
    UNKNOWN_KEY,
    CLAUDE_CODE_KEY,
    METADATA_LIST,
    TOOLS_NUMBER,
)
ALL_ROWS: Final[tuple[Row, ...]] = (*AGREEING_ROWS, *DIFFERENT_ROWS)


def materialize(row: Row, parent: Path) -> Path:
    """The folder of `row`, written at `parent/<row id>/<folder name>`; returns the folder."""
    folder = parent / row.id / row.dir_name
    if row.fixture is not None:
        return copy_fixture(row.fixture, folder)
    return write_tree(folder, {name: text.encode() for name, text in row.files.items()})
