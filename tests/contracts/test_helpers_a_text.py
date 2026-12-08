"""The shared hostile text of the output contract: its check for raw characters, its YAML quoting
and the trees it builds.

Not a contract. The contracts IC-11 and IC-16 trust these helpers to say "a raw control character
reached the stream" and to put hostile names into the places a program prints them, so each helper
is checked here against a table written from the contract text (IC-11: no character of
`[\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f]` and none of U+200B-U+200F, U+202A-U+202E, U+2066-U+2069).
"""

import json
from pathlib import Path

import pytest
from ruamel.yaml import YAML

from tests.contracts.helpers_a_text import (
    HOSTILE,
    POSITIONS,
    Hostile,
    forbidden_characters,
    starts_a_line,
    write_hostile_plugin,
    write_hostile_skills,
    yaml_quoted,
)

FORBIDDEN_CODES = (
    *range(0x00, 0x09),
    *range(0x0B, 0x20),
    *range(0x7F, 0xA0),
    *range(0x200B, 0x2010),
    *range(0x202A, 0x202F),
    *range(0x2066, 0x206A),
)
ALLOWED_NEIGHBOURS = (
    0x09,  # tab
    0x0A,  # line feed
    0x20,
    0x7E,
    0xA0,  # no-break space
    0xAD,  # soft hyphen
    0xE9,
    0x200A,  # hair space
    0x2010,  # hyphen
    0x2028,  # line separator (not in the list of the contract)
    0x202F,  # narrow no-break space
    0x2065,
    0x206A,
    0x1F600,
)
SKILL_FILE = "SKILL.md"


@pytest.mark.parametrize("code", FORBIDDEN_CODES, ids=lambda code: f"U+{code:04X}")
def test_every_character_of_the_contract_list_is_found(code: int) -> None:
    assert forbidden_characters(f"a{chr(code)}b") == (f"U+{code:04X}",)


@pytest.mark.parametrize("code", ALLOWED_NEIGHBOURS, ids=lambda code: f"U+{code:04X}")
def test_a_character_next_to_the_contract_list_is_not_found(code: int) -> None:
    assert forbidden_characters(f"a{chr(code)}b") == ()


def test_the_characters_are_reported_once_each_and_in_code_order() -> None:
    assert forbidden_characters("\x1b\x07\x1b\u202e\x07") == ("U+0007", "U+001B", "U+202E")


def test_plain_text_with_a_tab_and_line_feeds_is_clean() -> None:
    assert forbidden_characters("line one\n\tline two\n") == ()


@pytest.mark.parametrize(
    ("text", "marker", "found"),
    [
        ("one\nHOSTILE-x forged\nthree", "HOSTILE-x", True),
        ("one\rHOSTILE-x forged", "HOSTILE-x", True),
        ("HOSTILE-x at the start", "HOSTILE-x", True),
        ("one a\\nHOSTILE-x escaped on one line", "HOSTILE-x", False),
        ("a name HOSTILE-x in the middle of a line", "HOSTILE-x", False),
    ],
)
def test_a_forged_line_is_one_that_starts_with_the_marker(
    text: str, marker: str, found: bool
) -> None:
    assert starts_a_line(text, marker) is found


@pytest.mark.parametrize("piece", HOSTILE, ids=lambda piece: piece.id)
def test_each_hostile_piece_holds_a_forbidden_character_and_its_visible_marker(
    piece: Hostile,
) -> None:
    # a line feed is the one hostile character the list allows (every report has them): a name
    # that holds one is policed by the forged-line check, not by the list
    assert forbidden_characters(piece.text) != () or piece.id == "newline"
    assert piece.marker in piece.text
    assert piece.marker.isascii() and piece.marker.isprintable()


def test_the_newline_piece_puts_its_marker_at_the_start_of_a_line() -> None:
    (piece,) = (item for item in HOSTILE if item.id == "newline")
    assert starts_a_line(piece.text, piece.marker)


def test_the_hostile_pieces_cover_the_six_kinds_the_contract_names() -> None:
    ids = {piece.id for piece in HOSTILE}
    assert {"esc", "csi", "osc", "rlo", "newline", "cr"} <= ids
    assert len(ids) == len(HOSTILE)


@pytest.mark.parametrize("piece", HOSTILE, ids=lambda piece: piece.id)
def test_a_quoted_scalar_loads_back_as_the_text_it_was_made_from(piece: Hostile) -> None:
    loaded = YAML(typ="safe", pure=True).load(f"key: {yaml_quoted(piece.text)}\n")
    assert loaded == {"key": piece.text}


def test_the_quoting_keeps_a_quote_and_a_backslash() -> None:
    text = 'say "hi" \\ done'
    loaded = YAML(typ="safe", pure=True).load(f"key: {yaml_quoted(text)}\n")
    assert loaded == {"key": text}


def test_a_quoted_scalar_is_printable_ascii_only() -> None:
    quoted = yaml_quoted("".join(piece.text for piece in HOSTILE))
    assert quoted.isascii() and quoted.isprintable()


@pytest.mark.parametrize("position", POSITIONS)
def test_each_position_gets_one_skill_folder_for_each_hostile_piece(
    tmp_path: Path, position: str
) -> None:
    tree = write_hostile_skills(tmp_path, position)
    assert len(tree.skill_dirs) == len(HOSTILE)
    assert all((folder / SKILL_FILE).is_file() for folder in tree.skill_dirs)
    assert sorted(path.name for path in tree.skills_dir.iterdir()) == sorted(
        path.name for path in tree.skill_dirs
    )


def test_the_folder_position_puts_the_piece_in_the_name_of_the_folder(tmp_path: Path) -> None:
    tree = write_hostile_skills(tmp_path, "folder")
    names = [path.name for path in tree.skill_dirs]
    assert all(any(piece.text in name for name in names) for piece in HOSTILE)


@pytest.mark.parametrize("position", [name for name in POSITIONS if name != "folder"])
def test_every_other_position_keeps_the_folder_name_plain(tmp_path: Path, position: str) -> None:
    tree = write_hostile_skills(tmp_path, position)
    assert all(path.name.isascii() and path.name.isprintable() for path in tree.skill_dirs)


@pytest.mark.parametrize(
    ("position", "needle"),
    [
        ("name", "name:"),
        ("key", "metadata:"),
        ("value", "effort:"),
    ],
)
def test_the_frontmatter_positions_hold_only_escaped_text_in_the_yaml(
    tmp_path: Path, position: str, needle: str
) -> None:
    tree = write_hostile_skills(tmp_path, position)
    for folder in tree.skill_dirs:
        raw = (folder / SKILL_FILE).read_bytes().decode("utf-8")
        frontmatter = raw.split("---\n")[1]
        assert needle in frontmatter
        assert forbidden_characters(frontmatter) == ()


@pytest.mark.parametrize("position", ["step", "link", "raw-yaml"])
def test_the_raw_positions_hold_the_piece_unescaped_in_the_file(
    tmp_path: Path, position: str
) -> None:
    tree = write_hostile_skills(tmp_path, position)
    for piece, folder in zip(HOSTILE, tree.skill_dirs, strict=True):
        assert piece.text in (folder / SKILL_FILE).read_bytes().decode("utf-8")


def test_a_plugin_has_a_hostile_root_a_hostile_manifest_and_hostile_skills(
    tmp_path: Path,
) -> None:
    plugin = write_hostile_plugin(tmp_path)
    manifest = json.loads((plugin / ".claude-plugin" / "plugin.json").read_text("utf-8"))
    assert forbidden_characters(plugin.name) != ()
    assert forbidden_characters(manifest["name"]) != ()
    skills = sorted((plugin / "skills").iterdir())
    assert len(skills) == len(HOSTILE) + 1
    assert any(forbidden_characters(path.name) for path in skills)


@pytest.mark.parametrize(
    ("text", "quoted"),
    [
        ("plain", '"plain"'),
        (" ~", '" ~"'),
        ("\x1f", '"\\x1f"'),
        ("\x7f", '"\\x7f"'),
        ("\xff", '"\\xff"'),
        ("\u0100", '"\\u0100"'),
        ("\uffff", '"\\uffff"'),
        ("\U00010000", '"\\U00010000"'),
        ('"', '"\\""'),
        ("\\", '"\\\\"'),
    ],
)
def test_a_character_is_quoted_in_the_form_its_size_calls_for(text: str, quoted: str) -> None:
    assert yaml_quoted(text) == quoted


def test_the_positions_are_the_seven_places_a_name_can_be_printed_from() -> None:
    assert POSITIONS == ("folder", "name", "key", "value", "step", "raw-yaml", "link")
