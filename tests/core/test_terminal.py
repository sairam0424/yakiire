"""Text from a file name or a stored value must not be able to drive the reader's terminal."""

from yakiire.core import terminal


def test_ordinary_text_is_unchanged() -> None:
    assert terminal.printable("scripts/run.sh") == "scripts/run.sh"
    assert terminal.printable("café 名前") == "café 名前"
    assert terminal.printable("") == ""


def test_control_characters_become_visible_escapes() -> None:
    assert terminal.printable("a\x1b[2Jb") == "a\\x1b[2Jb"
    assert terminal.printable("a\nb\rc\td") == "a\\nb\\rc\\td"
    assert terminal.printable("bell\x07") == "bell\\x07"
    assert terminal.printable("nul\x00") == "nul\\x00"
    assert terminal.printable("del\x7f") == "del\\x7f"


def test_c1_controls_are_escaped_too() -> None:
    assert terminal.printable("a\x9b31mb") == "a\\x9b31mb"  # the single-byte form of ESC [


def test_bidirectional_overrides_and_line_separators_are_escaped() -> None:
    assert terminal.printable("a\u202eb") == "a\\u202eb"  # right-to-left override
    assert terminal.printable("a\u2028b") == "a\\u2028b"  # line separator
    assert terminal.printable("a\u2029b") == "a\\u2029b"  # paragraph separator


def test_a_lone_surrogate_from_an_undecodable_file_name_is_escaped() -> None:
    assert terminal.printable("a\udcffb") == "a\\udcffb"


def test_the_result_never_contains_a_raw_control_character() -> None:
    hostile = "".join(chr(code) for code in range(0x20)) + "\x7f"
    hostile += "".join(chr(code) for code in range(0x80, 0xA0))
    result = terminal.printable(hostile)
    assert all(
        ord(char) >= 0x20 and char != "\x7f" and not 0x80 <= ord(char) < 0xA0 for char in result
    )


def test_a_literal_backslash_is_escaped_so_a_name_cannot_pose_as_an_escape() -> None:
    assert terminal.printable("a\\nb") != terminal.printable("a\nb")
    assert terminal.printable("\\x1b[2J") != terminal.printable("\x1b[2J")
    assert terminal.printable("a\\b") == "a\\\\b"


def test_characters_beyond_the_basic_plane_get_an_unambiguous_escape() -> None:
    tag = chr(0xE0041)  # a Unicode tag character: invisible, category Cf
    assert terminal.printable("a" + tag + "b") == "a\\U000e0041b"
    assert terminal.printable(tag + "0") == "\\U000e00410"  # a following hex digit is not absorbed
