"""The names in the hostile trees of IC-11 fit what a Linux file system takes.

Not a contract. Linux file systems (ext4, the GitHub runners) allow at most 255 BYTES in one name
component (NAME_MAX) and 4096 in a whole path (PATH_MAX). This Mac's APFS counts characters, so it
took the root folder of `write_hostile_plugin` (`plug-` and the text of all 11 pieces: 279 bytes,
244 characters) and the defect never showed here. On the first GitHub run of this branch (run
48475703873, pull request 22) six tests failed while they built that tree, all with
`OSError: [Errno 36] File name too long`.

So the limit is checked as a byte count of every component the helpers create, which is the same
on every platform: it is red on this Mac for the old root name and green for the new one. The root
name holds `plug-` and the leading pieces that fit whole in 240 bytes; the manifest name, the
manifest description and the skill folders keep all pieces. The pieces the root name leaves out
are the name of the folder `more-...` that holds the root: the note that `lint check
--claude-validate` prints for a plugin names only the path of the root, and the test of IC-11 for
that note wants the word of every piece in it, so the path of the root holds every piece whole.
"""

import json
import os
import stat
from collections.abc import Iterable
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a_text import (
    HOSTILE,
    MANIFEST_PATH,
    POSITIONS,
    write_hostile_entries,
    write_hostile_plugin,
    write_hostile_skills,
)

NAME_MAX_BYTES: Final = 255
PATH_MAX_BYTES: Final = 4096
# "Far below" the limit of a whole path: half of it, with the folder of the test run included.
PATH_FAR_BELOW_BYTES: Final = PATH_MAX_BYTES // 2
ROOT_NAME_LIMIT_BYTES: Final = 240
ROOT_NAME_PREFIX: Final = "plug-"
HOLDER_NAME_PREFIX: Final = "more-"
MANIFEST_NAME_PREFIX: Final = "p-"
SKILL_FOLDER_PREFIX: Final = "sk-"
CLEAN_SKILL: Final = "one"

# Measured on 2026-12-10: the pieces take 20, 16, 16, 14, 47, 42, 28, 27, 28, 18 and 18 bytes, so
# `plug-` (5 bytes) and the first 8 pieces make 215 bytes; the 9th (`embeddings`) would make 243,
# over the 240 of the root name. The root name of the old helper held all 11 pieces: 279 bytes.
ROOT_PIECES_THAT_FIT: Final = 8
BYTES_OF_FIRST_PIECES: Final = 215
BYTES_WITH_NEXT_PIECE: Final = 243
BYTES_OF_ALL_PIECES: Final = 279


def components_over_limit(paths: Iterable[Path]) -> list[str]:
    """Each component of the paths that takes more than NAME_MAX bytes in the form the file system
    sees (the encoded name, not the number of characters), once, in order of appearance. A name is
    given by its length and its first characters, as `repr`, so the report holds no raw character.
    """
    sizes: dict[str, int] = {}
    for path in paths:
        for part in path.parts:
            size = len(os.fsencode(part))
            if size > NAME_MAX_BYTES:
                sizes.setdefault(part, size)
    return [f"{size} bytes: {part[:16]!r}..." for part, size in sizes.items()]


def created_paths(parent: Path) -> list[Path]:
    """Every folder, file, link and pipe below `parent`, relative to `parent`. A link is listed and
    never followed, a pipe is never opened."""
    found: list[Path] = []
    for folder, folders, files in os.walk(parent):
        found.extend(Path(folder, name).relative_to(parent) for name in (*folders, *files))
    return found


def longest_path_bytes(parent: Path, paths: Iterable[Path]) -> int:
    """The size in bytes of the longest of the paths below `parent`, `parent` itself included."""
    return max(len(os.fsencode(parent / path)) for path in paths)


def assert_paths_fit(parent: Path, paths: list[Path]) -> None:
    """The paths below `parent` are not none, no component takes more than NAME_MAX bytes, and no
    whole path comes near PATH_MAX."""
    assert paths != []
    assert components_over_limit(paths) == []
    assert longest_path_bytes(parent, paths) <= PATH_FAR_BELOW_BYTES


def assert_names_fit(parent: Path) -> list[Path]:
    """Walk the tree a helper wrote below `parent` and check its paths; returns the paths."""
    paths = created_paths(parent)
    assert_paths_fit(parent, paths)
    return paths


# --- the check itself: a byte count, no file system involved --------------------------------------


def test_a_tree_of_short_names_passes_the_check() -> None:
    assert_paths_fit(Path("/p"), [Path("a"), Path("a", "b")])


def test_a_tree_with_no_path_fails_the_check() -> None:
    with pytest.raises(AssertionError):
        assert_paths_fit(Path("/p"), [])


def test_a_tree_with_a_name_over_the_limit_fails_the_check() -> None:
    with pytest.raises(AssertionError):
        assert_paths_fit(Path("/p"), [Path("a", "b" * (NAME_MAX_BYTES + 1))])


def test_a_tree_with_a_path_far_over_the_limit_fails_the_check() -> None:
    deep = Path(*["d" * (NAME_MAX_BYTES - 55)] * 11)
    assert components_over_limit([deep]) == []
    with pytest.raises(AssertionError):
        assert_paths_fit(Path("/p"), [deep])


def test_the_limits_are_those_of_linux_and_of_the_root_name() -> None:
    assert NAME_MAX_BYTES == 255
    assert PATH_MAX_BYTES == 4096
    assert PATH_FAR_BELOW_BYTES == 2048
    assert ROOT_NAME_LIMIT_BYTES == 240


def test_the_longest_path_is_counted_in_bytes_with_the_parent() -> None:
    paths = [Path("a"), Path("é"), Path("b")]
    assert longest_path_bytes(Path("/p"), paths) == len(b"/p/\xc3\xa9")


def test_a_name_of_exactly_the_limit_in_bytes_passes() -> None:
    assert components_over_limit([Path("a" * NAME_MAX_BYTES)]) == []


def test_a_name_one_byte_over_the_limit_is_found() -> None:
    assert components_over_limit([Path("a" * (NAME_MAX_BYTES + 1))]) == [
        f"{NAME_MAX_BYTES + 1} bytes: {'a' * 16!r}..."
    ]


def test_the_limit_counts_bytes_and_not_characters() -> None:
    fits = "é" * ((NAME_MAX_BYTES - 1) // 2) + "a"
    too_long = "é" * (NAME_MAX_BYTES // 2 + 1)
    assert len(fits) < NAME_MAX_BYTES
    assert len(too_long) < NAME_MAX_BYTES
    assert components_over_limit([Path(fits)]) == []
    assert components_over_limit([Path(too_long)]) == [
        f"{len(too_long.encode('utf-8'))} bytes: {too_long[:16]!r}..."
    ]


def test_a_long_component_in_the_middle_of_a_path_is_found_once_for_many_paths() -> None:
    long_name = "b" * (NAME_MAX_BYTES + 1)
    paths = [Path("ok", long_name, "SKILL.md"), Path("ok", long_name), Path("ok", "short")]
    assert components_over_limit(paths) == [f"{NAME_MAX_BYTES + 1} bytes: {'b' * 16!r}..."]


def test_the_report_of_a_name_holds_no_raw_control_character() -> None:
    hostile = "\x1b[31m" + "c" * NAME_MAX_BYTES
    (report,) = components_over_limit([Path(hostile)])
    assert "\x1b" not in report
    assert "\\x1b" in report


def test_the_walk_lists_the_folders_files_links_and_pipes_of_a_tree(tmp_path: Path) -> None:
    write_hostile_entries(tmp_path)
    kinds = {stat.S_IFMT((tmp_path / path).lstat().st_mode) for path in created_paths(tmp_path)}
    assert {stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK, stat.S_IFIFO} <= kinds


# --- the measured numbers behind the root name of the plugin --------------------------------------


def test_the_pieces_are_as_long_as_they_were_measured() -> None:
    sizes = [len(os.fsencode(piece.text)) for piece in HOSTILE]
    prefix = len(os.fsencode(ROOT_NAME_PREFIX))
    assert prefix + sum(sizes[:ROOT_PIECES_THAT_FIT]) == BYTES_OF_FIRST_PIECES
    assert prefix + sum(sizes[: ROOT_PIECES_THAT_FIT + 1]) == BYTES_WITH_NEXT_PIECE
    assert prefix + sum(sizes) == BYTES_OF_ALL_PIECES
    assert BYTES_OF_FIRST_PIECES <= ROOT_NAME_LIMIT_BYTES < BYTES_WITH_NEXT_PIECE
    assert NAME_MAX_BYTES < BYTES_OF_ALL_PIECES


def test_a_root_name_with_all_pieces_is_over_the_limit_of_a_name() -> None:
    old_name = ROOT_NAME_PREFIX + "".join(piece.text for piece in HOSTILE)
    assert components_over_limit([Path(old_name)]) != []


# --- every helper: no component over the limit ----------------------------------------------------


@pytest.mark.parametrize("position", POSITIONS)
def test_the_skills_of_each_position_have_names_a_linux_file_system_takes(
    tmp_path: Path, position: str
) -> None:
    tree = write_hostile_skills(tmp_path, position)
    paths = assert_names_fit(tmp_path)
    assert len(tree.skill_dirs) == len(HOSTILE)
    assert Path(position, "skills") in paths


def test_the_entries_have_names_a_linux_file_system_takes(tmp_path: Path) -> None:
    write_hostile_entries(tmp_path)
    paths = assert_names_fit(tmp_path)
    assert Path("entries", "skills", "demo", "references") in paths
    assert len(paths) > len(HOSTILE) * 4


def test_the_plugin_has_names_a_linux_file_system_takes(tmp_path: Path) -> None:
    plugin = write_hostile_plugin(tmp_path)
    paths = assert_names_fit(tmp_path)
    assert plugin.relative_to(tmp_path) in paths
    assert plugin.relative_to(tmp_path) / MANIFEST_PATH in paths


# --- the plugin: what the root name holds and what the other places keep --------------------------


def test_the_root_name_is_the_prefix_and_the_leading_pieces_that_fit_whole(tmp_path: Path) -> None:
    plugin = write_hostile_plugin(tmp_path)
    assert len(os.fsencode(plugin.name)) <= ROOT_NAME_LIMIT_BYTES
    leading = "".join(piece.text for piece in HOSTILE[:ROOT_PIECES_THAT_FIT])
    assert plugin.name == ROOT_NAME_PREFIX + leading


def test_the_root_name_takes_every_piece_that_fits_and_cuts_none(tmp_path: Path) -> None:
    plugin = write_hostile_plugin(tmp_path)
    next_piece = HOSTILE[ROOT_PIECES_THAT_FIT]
    assert len(os.fsencode(plugin.name + next_piece.text)) > ROOT_NAME_LIMIT_BYTES
    assert next_piece.text not in plugin.name


def test_the_pieces_the_root_name_leaves_out_are_the_name_of_the_folder_that_holds_the_root(
    tmp_path: Path,
) -> None:
    plugin = write_hostile_plugin(tmp_path)
    left_out = "".join(piece.text for piece in HOSTILE[ROOT_PIECES_THAT_FIT:])
    assert plugin.parent.parent == tmp_path
    assert plugin.parent.name == HOLDER_NAME_PREFIX + left_out


def test_the_path_of_the_root_shows_every_piece_whole(tmp_path: Path) -> None:
    plugin = write_hostile_plugin(tmp_path)
    missing = [piece.id for piece in HOSTILE if piece.text not in str(plugin)]
    assert missing == []


def test_the_pieces_the_root_name_leaves_out_are_whole_in_the_manifest_and_a_skill_folder(
    tmp_path: Path,
) -> None:
    plugin = write_hostile_plugin(tmp_path)
    manifest = json.loads((plugin / MANIFEST_PATH).read_text("utf-8"))
    folders = {entry.name for entry in (plugin / "skills").iterdir()}
    left_out = HOSTILE[ROOT_PIECES_THAT_FIT:]
    assert left_out != ()
    for piece in left_out:
        assert piece.text not in plugin.name
        assert piece.text in manifest["name"]
        assert piece.text in manifest["description"]
        assert SKILL_FOLDER_PREFIX + piece.text in folders


def test_the_manifest_and_the_skill_folders_keep_all_pieces(tmp_path: Path) -> None:
    plugin = write_hostile_plugin(tmp_path)
    manifest = json.loads((plugin / MANIFEST_PATH).read_text("utf-8"))
    every_piece = "".join(piece.text for piece in HOSTILE)
    assert manifest["name"] == MANIFEST_NAME_PREFIX + every_piece
    assert manifest["description"] == every_piece
    folders = {entry.name for entry in (plugin / "skills").iterdir()}
    assert folders == {CLEAN_SKILL, *(SKILL_FOLDER_PREFIX + piece.text for piece in HOSTILE)}
