"""The frozen models the parser, the stages and discovery hand to the lint engine (S01 4.2, 4.4).

Models are frozen, slotted dataclasses. The ones that hold a mapping (`Diagnostic.data`,
`ParsedSkill.frontmatter`, `ParsedSkill.key_pos`) compare by identity, because a mapping inside a
frozen dataclass makes its generated hash fail, and they freeze what they are given: a caller that
keeps its own dict cannot change a model afterwards. The stage models know their own JSON shape,
which is the report shape of S01 4.2 (key order included).
"""

import json
from collections.abc import Mapping
from dataclasses import FrozenInstanceError
from datetime import date
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, cast

import pytest

from yakiire.core.skillfmt.models import (
    Diagnostic,
    Discovery,
    KeyPos,
    ParsedSkill,
    PluginRef,
    ResourceFile,
    SkillRef,
    Stage1,
    Stage1Report,
    Stage2Report,
    Stage3Report,
    StageReport,
    deep_freeze,
)

_DEFAULT_FRONTMATTER: Final[Mapping[str, object]] = MappingProxyType({"name": "pdf"})


def _parsed(
    *,
    frontmatter: Mapping[str, object] | None = _DEFAULT_FRONTMATTER,
    key_pos: Mapping[str, KeyPos] | None = None,
    diagnostics: tuple[Diagnostic, ...] = (),
    root: Path | None = None,
    real_root: Path | None = None,
) -> ParsedSkill:
    return ParsedSkill(
        root=root,
        real_root=real_root,
        dir_name="pdf",
        skill_md_name="SKILL.md",
        text="---\nname: pdf\n---\nbody\n",
        fm_first_line=2,
        fm_last_line=2,
        frontmatter=frontmatter,
        key_pos={} if key_pos is None else key_pos,
        body="body\n",
        body_first_line=4,
        diagnostics=diagnostics,
    )


def _store(target: Any, key: str, value: object) -> None:
    """`target[key] = value` for a target the type checker is not told is writable."""
    target[key] = value


def _fail_to_assign(target: object, names: tuple[str, ...]) -> None:
    for name in names:
        with pytest.raises(FrozenInstanceError):
            setattr(target, name, None)


# --- deep_freeze ----------------------------------------------------------------------------


def test_deep_freeze_makes_mappings_read_only_and_lists_tuples() -> None:
    source = {"a": [1, {"b": [2, 3]}], "c": {"d": None}}
    frozen = deep_freeze(source)
    assert isinstance(frozen, MappingProxyType)
    assert frozen == {"a": (1, {"b": (2, 3)}), "c": {"d": None}}
    items = frozen["a"]
    assert isinstance(items, tuple)
    assert isinstance(items[1], MappingProxyType)
    assert isinstance(frozen["c"], MappingProxyType)


def test_deep_freeze_copies_so_the_source_can_change_without_effect() -> None:
    source: dict[str, object] = {"a": [1], "b": {"c": 1}}
    frozen = deep_freeze(source)
    source["a"] = [9]
    source["z"] = 1
    inner = source["b"]
    assert isinstance(inner, dict)
    inner["c"] = 2
    assert frozen == {"a": (1,), "b": {"c": 1}}


def test_deep_freeze_cannot_be_written_through() -> None:
    frozen = deep_freeze({"a": 1})
    with pytest.raises(TypeError):
        _store(frozen, "a", 2)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ((1, [2, {"k": 3}]), (1, (2, {"k": 3}))),
        ({1, 2}, frozenset({1, 2})),
        (frozenset({"x"}), frozenset({"x"})),
        ([], ()),
        ({}, {}),
    ],
)
def test_deep_freeze_handles_the_other_containers(value: object, expected: object) -> None:
    frozen = deep_freeze(value)
    assert frozen == expected
    assert type(frozen) is not list
    assert type(frozen) is not dict
    assert type(frozen) is not set


@pytest.mark.parametrize("value", [None, True, 0, 1.5, "text", b"bytes", date(2026, 11, 26)])
def test_deep_freeze_returns_scalars_unchanged(value: object) -> None:
    assert deep_freeze(value) is value


# --- KeyPos and Diagnostic ------------------------------------------------------------------


def test_a_key_position_holds_a_line_and_a_column() -> None:
    position = KeyPos(3, 1)
    assert (position.line, position.col) == (3, 1)
    assert position == KeyPos(3, 1)
    assert hash(position) == hash(KeyPos(3, 1))


@pytest.mark.parametrize(("line", "col"), [(0, 1), (1, 0), (-1, 5), (5, -1)])
def test_a_position_is_one_based_so_zero_and_negatives_are_refused(line: int, col: int) -> None:
    with pytest.raises(ValueError, match="1"):
        KeyPos(line, col)
    with pytest.raises(ValueError, match="1"):
        Diagnostic("SK-FM-003", "yaml_syntax", "bad", line, col)


def test_a_diagnostic_has_a_hint_and_data_that_default_to_nothing() -> None:
    diagnostic = Diagnostic("SK-FM-002", "unclosed", "no closing delimiter", 1, 1)
    assert diagnostic.rule_id == "SK-FM-002"
    assert diagnostic.reason == "unclosed"
    assert diagnostic.message == "no closing delimiter"
    assert (diagnostic.line, diagnostic.col) == (1, 1)
    assert diagnostic.hint is None
    assert dict(diagnostic.data) == {}


def test_the_default_data_cannot_be_written_to() -> None:
    diagnostic = Diagnostic("SK-FM-002", "unclosed", "m", 1, 1)
    with pytest.raises(TypeError):
        _store(diagnostic.data, "x", 1)


def test_a_diagnostic_freezes_the_data_it_is_given() -> None:
    source: dict[str, object] = {"found": [1, 2, 4], "step": 3}
    diagnostic = Diagnostic("SK-WF-001", "numbering", "m", 8, 1, "renumber", source)
    source["found"] = []
    source["extra"] = True
    assert diagnostic.hint == "renumber"
    assert diagnostic.data == {"found": (1, 2, 4), "step": 3}
    with pytest.raises(TypeError):
        _store(diagnostic.data, "step", 4)


def test_a_diagnostic_is_frozen_and_slotted() -> None:
    diagnostic = Diagnostic("SK-FM-002", "unclosed", "m", 1, 1)
    _fail_to_assign(diagnostic, ("rule_id", "reason", "message", "line", "col", "hint", "data"))
    assert not hasattr(diagnostic, "__dict__")


def test_a_model_that_holds_a_mapping_compares_by_identity_and_can_still_be_hashed() -> None:
    first = Diagnostic("SK-FM-002", "unclosed", "m", 1, 1)
    second = Diagnostic("SK-FM-002", "unclosed", "m", 1, 1)
    assert first != second
    assert first == first
    assert len({first, second}) == 2


# --- ParsedSkill ----------------------------------------------------------------------------


def test_a_parsed_skill_defaults_the_empty_parts() -> None:
    parsed = _parsed()
    assert parsed.root is None
    assert parsed.real_root is None
    assert dict(parsed.key_pos) == {}
    assert parsed.diagnostics == ()
    assert (parsed.dir_name, parsed.skill_md_name) == ("pdf", "SKILL.md")
    assert (parsed.fm_first_line, parsed.fm_last_line) == (2, 2)
    assert (parsed.body, parsed.body_first_line) == ("body\n", 4)


def test_a_parsed_skill_is_built_by_keyword_only() -> None:
    with pytest.raises(TypeError):
        cast(Any, ParsedSkill)(None, None, "pdf")


def test_the_frontmatter_is_deep_frozen() -> None:
    source: dict[str, object] = {
        "name": "pdf",
        "allowed-tools": ["Read", "Bash(ls)"],
        "metadata": {"owner": "x"},
    }
    parsed = _parsed(frontmatter=source)
    source["name"] = "changed"
    frontmatter = parsed.frontmatter
    assert frontmatter is not None
    assert isinstance(frontmatter, MappingProxyType)
    assert frontmatter["name"] == "pdf"
    assert frontmatter["allowed-tools"] == ("Read", "Bash(ls)")
    assert isinstance(frontmatter["metadata"], MappingProxyType)
    with pytest.raises(TypeError):
        _store(frontmatter, "name", "other")


def test_a_skill_whose_frontmatter_could_not_be_read_has_none() -> None:
    assert _parsed(frontmatter=None).frontmatter is None


def test_an_empty_frontmatter_stays_an_empty_mapping_not_none() -> None:
    frontmatter = _parsed(frontmatter={}).frontmatter
    assert frontmatter is not None
    assert len(frontmatter) == 0


def test_the_key_positions_are_a_read_only_copy() -> None:
    positions = {"name": KeyPos(2, 1), "description": KeyPos(3, 1)}
    parsed = _parsed(key_pos=positions)
    positions["extra"] = KeyPos(9, 9)
    assert dict(parsed.key_pos) == {"name": KeyPos(2, 1), "description": KeyPos(3, 1)}
    with pytest.raises(TypeError):
        _store(parsed.key_pos, "name", KeyPos(1, 1))


def test_a_parsed_skill_keeps_its_diagnostics_in_order() -> None:
    first = Diagnostic("SK-FM-001", "bom", "m", 1, 1)
    second = Diagnostic("SK-FM-003", "yaml_syntax", "m", 3, 33)
    assert _parsed(diagnostics=(first, second)).diagnostics == (first, second)


def test_a_parsed_skill_is_frozen_and_slotted() -> None:
    parsed = _parsed()
    _fail_to_assign(parsed, ("dir_name", "text", "frontmatter", "body", "diagnostics"))
    assert not hasattr(parsed, "__dict__")


def test_a_parsed_skill_can_carry_the_folder_it_was_read_from() -> None:
    parsed = _parsed(root=Path("skills/pdf"), real_root=Path("/work/skills/pdf"))
    assert parsed.root == Path("skills/pdf")
    assert parsed.real_root == Path("/work/skills/pdf")


# --- Stage1 (the reader's result) -----------------------------------------------------------


def test_stage1_holds_the_listing_fields_and_the_diagnostics() -> None:
    note = Diagnostic("SK-FM-003", "yaml_syntax", "m", 3, 33)
    stage = Stage1("pdf", "Use when asked.", None, False, (note,))
    assert (stage.name, stage.description, stage.when_to_use) == ("pdf", "Use when asked.", None)
    assert stage.disable_model_invocation is False
    assert stage.diagnostics == (note,)
    _fail_to_assign(stage, ("name", "description", "diagnostics"))


# --- the stage report and its JSON shape ----------------------------------------------------

PLUG_SKILL_STAGE1 = Stage1Report(
    name_chars=10,
    description_chars=119,
    when_to_use_chars=0,
    listing_text_bytes=131,
    tokens=33,
    effective_tokens=33,
    claude_code_truncated=False,
)
PLUG_SKILL_STAGE2 = Stage2Report(file_lines=8, body_lines=4, body_bytes=106, body_tokens=27)


def test_the_stage1_dict_follows_the_spec_example_key_for_key() -> None:
    assert list(PLUG_SKILL_STAGE1.to_dict().items()) == [
        ("name_chars", 10),
        ("description_chars", 119),
        ("when_to_use_chars", 0),
        ("listing_text_bytes", 131),
        ("tokens", 33),
        ("effective_tokens", 33),
        ("target_tokens", 100),
        ("claude_code_truncated", False),
    ]


def test_the_stage2_dict_follows_the_spec_example_key_for_key() -> None:
    assert list(PLUG_SKILL_STAGE2.to_dict().items()) == [
        ("file_lines", 8),
        ("body_lines", 4),
        ("body_bytes", 106),
        ("body_tokens", 27),
        ("max_lines_exclusive", 500),
        ("max_tokens", 5000),
    ]


def test_an_empty_stage3_has_no_files_and_zero_bytes() -> None:
    stage3 = Stage3Report(files=())
    assert stage3.total_bytes == 0
    assert stage3.to_dict() == {"files": [], "total_bytes": 0}


def test_a_resource_file_dict_has_the_documented_keys_in_order() -> None:
    file = ResourceFile("references/endpoints.md", "references", 32, 4, 8, True)
    assert list(file.to_dict().items()) == [
        ("path", "references/endpoints.md"),
        ("kind", "references"),
        ("bytes", 32),
        ("lines", 4),
        ("tokens", 8),
        ("referenced", True),
    ]


def test_a_binary_resource_file_has_null_lines_and_tokens() -> None:
    file = ResourceFile("assets/logo.png", "assets", 4096, None, None, False)
    assert file.to_dict()["lines"] is None
    assert file.to_dict()["tokens"] is None


def test_stage3_totals_the_bytes_of_its_files() -> None:
    files = (
        ResourceFile("scripts/check_url.py", "scripts", 12, 1, 3, True),
        ResourceFile("scripts/smoke.py", "scripts", 12, 1, 3, True),
        ResourceFile("scripts/report.py", "scripts", 12, 1, 3, True),
        ResourceFile("references/endpoints.md", "references", 32, 4, 8, False),
    )
    stage3 = Stage3Report(files=files)
    assert stage3.total_bytes == 68
    files_json = stage3.to_dict()["files"]
    assert isinstance(files_json, list)
    assert [item["path"] for item in files_json] == [
        "scripts/check_url.py",
        "scripts/smoke.py",
        "scripts/report.py",
        "references/endpoints.md",
    ]


def test_the_whole_report_serialises_to_the_spec_example() -> None:
    report = StageReport(PLUG_SKILL_STAGE1, PLUG_SKILL_STAGE2, Stage3Report(files=()))
    expected = {
        "stage1": {
            "name_chars": 10,
            "description_chars": 119,
            "when_to_use_chars": 0,
            "listing_text_bytes": 131,
            "tokens": 33,
            "effective_tokens": 33,
            "target_tokens": 100,
            "claude_code_truncated": False,
        },
        "stage2": {
            "file_lines": 8,
            "body_lines": 4,
            "body_bytes": 106,
            "body_tokens": 27,
            "max_lines_exclusive": 500,
            "max_tokens": 5000,
        },
        "stage3": {"files": [], "total_bytes": 0},
    }
    assert json.dumps(report.to_dict()) == json.dumps(expected)


def test_a_report_without_usable_frontmatter_has_null_stages_where_it_could_not_measure() -> None:
    report = StageReport(None, None, Stage3Report(files=()))
    assert report.to_dict() == {
        "stage1": None,
        "stage2": None,
        "stage3": {"files": [], "total_bytes": 0},
    }


def test_the_stage_reports_are_frozen_hashable_and_compare_by_value() -> None:
    assert Stage1Report(10, 119, 0, 131, 33, 33, False) == PLUG_SKILL_STAGE1
    assert len({PLUG_SKILL_STAGE1, PLUG_SKILL_STAGE2}) == 2
    _fail_to_assign(PLUG_SKILL_STAGE1, ("tokens", "effective_tokens"))


def test_the_stage_dicts_are_new_objects_each_time() -> None:
    first = PLUG_SKILL_STAGE1.to_dict()
    first["tokens"] = 0
    assert PLUG_SKILL_STAGE1.to_dict()["tokens"] == 33


# --- discovery results ----------------------------------------------------------------------


def test_a_skill_ref_names_the_path_its_display_spelling_the_real_path_and_the_aliases() -> None:
    ref = SkillRef(Path("skills/pdf"), "skills/pdf", Path("/work/skills/pdf"))
    assert ref.aliases == ()
    linked = SkillRef(
        Path("skills/pdf"), "skills/pdf", Path("/work/skills/pdf"), (".claude/skills/pdf",)
    )
    assert linked.aliases == (".claude/skills/pdf",)
    assert ref != linked


def test_a_plugin_ref_names_the_path_and_the_display_spelling() -> None:
    ref = PluginRef(Path("plugins/minimal"), "plugins/minimal")
    assert (ref.path, ref.display) == (Path("plugins/minimal"), "plugins/minimal")


def test_a_discovery_defaults_to_complete_and_without_notes() -> None:
    skill = SkillRef(Path("skills/pdf"), "skills/pdf", Path("/work/skills/pdf"))
    found = Discovery(skills=(skill,))
    assert found.skills == (skill,)
    assert found.plugins == ()
    assert found.partial is False
    assert found.notes == ()


def test_a_partial_discovery_carries_its_notes() -> None:
    note = "skills/: more than 500 entries, first 500 used"
    found = Discovery(skills=(), plugins=(), partial=True, notes=(note,))
    assert found.partial is True
    assert found.notes == (note,)


def test_the_discovery_models_are_frozen_and_hashable() -> None:
    skill = SkillRef(Path("a"), "a", Path("/a"))
    assert hash(skill) == hash(SkillRef(Path("a"), "a", Path("/a")))
    _fail_to_assign(skill, ("display", "aliases"))
    found = Discovery(skills=(skill,))
    _fail_to_assign(found, ("partial", "notes"))
    assert found in {found}
