"""The shared hostile text of the output contract: its check for raw characters, its YAML quoting
and the trees it builds.

Not a contract. The contracts IC-11 and IC-16 trust these helpers to say "a raw control character
reached the stream" and to put hostile names into the places a program prints them, so each helper
is checked here against a table written from the contract text (IC-11: no character of
`[\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f]` and none of U+200B-U+200F, U+202A-U+202E, U+2066-U+2069).
"""

import json
import stat
import tomllib
from pathlib import Path

import pytest
from ruamel.yaml import YAML

from tests.contracts.helpers_a_text import (
    HOSTILE,
    POSITIONS,
    Hostile,
    forbidden_characters,
    starts_a_line,
    stream_problems,
    toml_quoted,
    write_hostile_entries,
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


@pytest.mark.parametrize("piece", HOSTILE, ids=lambda piece: piece.id)
def test_a_toml_key_and_value_load_back_as_the_text_they_were_made_from(piece: Hostile) -> None:
    quoted = toml_quoted(piece.text)
    assert tomllib.loads(f"{quoted} = {quoted}\n") == {piece.text: piece.text}


def test_a_toml_string_keeps_a_quote_and_a_backslash() -> None:
    text = 'say "hi" \\ done'
    assert tomllib.loads(f"key = {toml_quoted(text)}\n") == {"key": text}


@pytest.mark.parametrize(
    ("text", "quoted"),
    [
        ("plain", '"plain"'),
        (" ~", '" ~"'),
        ("\x1f", '"\\u001f"'),
        ("\x1b", '"\\u001b"'),
        ("\x7f", '"\\u007f"'),
        ("\xff", '"\\u00ff"'),
        ("\u0100", '"\\u0100"'),
        ("\u202e", '"\\u202e"'),
        ("\uffff", '"\\uffff"'),
        ("\U00010000", '"\\U00010000"'),
        ('"', '"\\""'),
        ("\\", '"\\\\"'),
    ],
)
def test_a_character_is_quoted_for_toml_in_the_form_its_size_calls_for(
    text: str, quoted: str
) -> None:
    assert toml_quoted(text) == quoted


def test_a_toml_string_is_printable_ascii_only() -> None:
    quoted = toml_quoted("".join(piece.text for piece in HOSTILE))
    assert quoted.isascii() and quoted.isprintable()


def test_a_clean_stream_has_no_problem() -> None:
    assert stream_problems("error: no skill found\n\tindented\n") == []


def test_a_raw_escape_in_a_stream_is_a_problem() -> None:
    assert stream_problems("a \x1b[31mred\x1b[0m word") == ["forbidden character U+001B"]


def test_a_name_that_starts_a_line_is_a_forged_line() -> None:
    assert stream_problems("one\nHOSTILE-newline:1:1: error forged\n") == [
        "a line starts with the name of newline"
    ]


def test_a_name_escaped_on_one_line_is_no_problem() -> None:
    assert stream_problems("error: a\\nHOSTILE-newline:1:1: error forged\n") == []


def test_both_kinds_of_problem_are_reported_together() -> None:
    assert stream_problems("\u202e\rHOSTILE-cr") == [
        "forbidden character U+000D",
        "forbidden character U+202E",
        "a line starts with the name of cr",
    ]


def _kind(path: Path) -> str:
    mode = path.lstat().st_mode
    if stat.S_ISLNK(mode):
        return "link"
    if stat.S_ISFIFO(mode):
        return "pipe"
    return "file" if stat.S_ISREG(mode) else "folder" if stat.S_ISDIR(mode) else "other"


def test_the_entries_tree_has_a_clean_skill_and_a_skill_whose_entries_are_hostile(
    tmp_path: Path,
) -> None:
    tree = write_hostile_entries(tmp_path)
    assert (tree.skills_dir / "one" / SKILL_FILE).is_file()
    (demo,) = tree.skill_dirs
    assert demo == tree.skills_dir / "demo"
    assert (demo / SKILL_FILE).is_file()


@pytest.mark.parametrize(
    ("folder", "prefix", "suffix", "kind"),
    [
        ("demo/references", "", ".md", "file"),
        ("demo/scripts", "", ".sh", "file"),
        ("demo", "ln-", "", "link"),
        ("demo", "ff-", "", "pipe"),
        ("", "dl-", "", "link"),
        ("", "pp-", "", "pipe"),
    ],
)
def test_the_entries_tree_holds_one_entry_of_each_kind_for_each_piece(
    tmp_path: Path, folder: str, prefix: str, suffix: str, kind: str
) -> None:
    tree = write_hostile_entries(tmp_path)
    for piece in HOSTILE:
        assert _kind(tree.skills_dir / folder / f"{prefix}{piece.text}{suffix}") == kind


@pytest.mark.parametrize(("prefix", "kind"), [("sk-", "link"), ("fi-", "pipe")])
def test_the_entries_tree_has_skill_folders_whose_skill_file_is_not_a_file(
    tmp_path: Path, prefix: str, kind: str
) -> None:
    tree = write_hostile_entries(tmp_path)
    for piece in HOSTILE:
        assert _kind(tree.skills_dir / f"{prefix}{piece.text}" / SKILL_FILE) == kind


def test_every_link_of_the_entries_tree_points_at_nothing(tmp_path: Path) -> None:
    tree = write_hostile_entries(tmp_path)
    links = [path for path in tree.skills_dir.rglob("*") if path.is_symlink()]
    assert len(links) == 3 * len(HOSTILE)
    skill_links = [path for path in links if path.name == SKILL_FILE]
    others = [path for path in links if path.name != SKILL_FILE]
    assert all(not path.exists() for path in others)
    assert all(path.resolve().is_relative_to(tmp_path.resolve()) for path in skill_links)
