"""W5-U12 (R-5 residual): the path scrubber of the security events knows every boundary character.

`clean_text` replaces a value that holds a path with `<path>`. After R-5 a path could start at the
start of the text or after a space or one of `= ( [ { < " ' : , ;` (and after `file://`), so a path
behind any other character came back unchanged: "a|/home/alice/x", "x>/Users/a", "k)/home/a",
"v]/home/a", "x}/root", "@/home/a", "`/home/a`", "&/home/a" and the like. A path may now start
after ANY character that is not an ASCII letter, a digit, `_`, `-`, `.`, `~`, `/` or a backslash:
those are the characters a file name, an origin (`git:github.com/o/r`) or ordinary text
(`and/or`, `1/2`, `a/b`) puts right before a slash, so they keep a slash plain. The scrubber must
still read the text in linear time.
"""

import string
import time
from collections.abc import Callable
from typing import Final

import pytest

from tests.supplychain.store_support import TOKEN
from yakiire.supplychain import events

PLACEHOLDER: Final = "<path>"

# What a name puts right before a slash: it never starts a path (the same set as in `events`).
NAME_CHARACTERS: Final = string.ascii_letters + string.digits + "_-.~/\\"

# Every other ASCII punctuation character, plus the first non-ASCII and control characters that a
# text can hold, is a boundary now.
BOUNDARY_CHARACTERS: Final[list[str]] = [
    each for each in string.punctuation if each not in NAME_CHARACTERS
] + [" ", "\t", "\n", "\u00e9", "\u20ac", "\x00", "\x01", "\x7f"]

# The characters that were no boundary before this fix (the old set: space, `= ( [ { < " ' : , ;`).
NEWLY_BOUNDARY: Final = "|>)]}@!`&*?#%^$+"

PATH_AFTER_A_BOUNDARY: Final[list[str]] = [
    # the texts of the finding
    "a|/home/alice/x",
    "x>/Users/a",
    "k)/home/a",
    "v]/home/a",
    "x}/root",
    "@/home/a",
    "!/home/a",
    "`/home/a`",
    "&/home/a",
    "*/home/a",
    "?/home/a",
    "#/home/a",
    "%/home/a",
    "^/home/a",
    "$/home/a",
    # in a sentence, and the whole value becomes the placeholder
    "ok then a|/home/alice/x and more",
    "cannot open `/Users/alice/.ssh/id`.",
    "ls | cat >/tmp/x",
    # the closed set that worked before keeps working
    "cannot read (/Users/alice/x)",
    "path=/home/alice/.ssh/id",
    "'/Users/a/b'",
    "a,/home/b/c",
    "failed:/home/a/b",
    "x;/home/a/b",
    "x</home/a/b>",
    "line one\n/home/a/b",
    # a drive letter after a boundary, the ':' boundary included
    "path:C:\\Users\\alice\\x",
    "x|D:/work/x",
    # the alternatives that never needed a boundary
    "/Users/alice/.claude/skills/demo",
    "~/skills/demo",
    "./x/y",
    "../x",
    "C:\\Users\\a\\skills",
    "\\\\server\\share",
    "x=\\\\server\\share\\y",
    "file:///home/a/x",
    "see file:///home/a/x",
    "FILE:///Users/a/x",
    "file://localhost/Users/a/x",
    "git+file:///home/a/r",
    "(git+file:///Users/alice/repo)",
]

STAYS_UNCHANGED: Final[list[str]] = [
    "and/or",
    "1/2",
    "a/b",
    "TCP/IP",
    "w/o",
    "git:github.com/o/r",
    "git:github.com/acme/skills",
    "https://github.com/o/r",
    "https://github.com/acme/skills-marketplace/.github/workflows/yakiire-release.yml@refs/heads/main",
    "profile://host/x",
    "9file://h/x",
    "sha256:ab12cd34",
    # a new boundary character with no slash after it
    "a|b",
    "x>y",
    "(a)",
    "a|b/c",
    "k)v/w",
    "(and/or)",
    "[a/b]",
    "{1/2}",
    "x|and/or|y",
    "a / b",
    "a // b",
    "",
]


@pytest.mark.parametrize("value", PATH_AFTER_A_BOUNDARY, ids=repr)
def test_a_path_after_any_boundary_makes_the_whole_value_the_placeholder(value: str) -> None:
    assert events.clean_text(value) == PLACEHOLDER


@pytest.mark.parametrize("character", BOUNDARY_CHARACTERS, ids=repr)
def test_a_slash_path_after_any_non_name_character_is_scrubbed(character: str) -> None:
    assert events.clean_text(f"a{character}/home/alice/x") == PLACEHOLDER


@pytest.mark.parametrize("character", BOUNDARY_CHARACTERS, ids=repr)
@pytest.mark.parametrize("start", ["~/x", "./x", "../x", "C:\\x", "C:/x"])
def test_a_home_a_relative_path_or_a_drive_letter_after_any_non_name_character_is_scrubbed(
    character: str, start: str
) -> None:
    assert events.clean_text(f"a{character}{start}") == PLACEHOLDER


@pytest.mark.parametrize("character", list(NEWLY_BOUNDARY), ids=repr)
def test_each_character_that_was_no_boundary_before_the_fix_is_one_now(character: str) -> None:
    assert events.clean_text(f"a{character}/home/alice/x") == PLACEHOLDER
    assert events.clean_text(f"{character}/home/alice/x") == PLACEHOLDER


@pytest.mark.parametrize("character", list(NAME_CHARACTERS), ids=repr)
def test_a_slash_right_after_a_name_character_stays_plain_text(character: str) -> None:
    value = f"x{character}/y"

    assert events.clean_text(value) == value


@pytest.mark.parametrize("character", list(string.ascii_letters + string.digits), ids=repr)
def test_a_drive_letter_shape_inside_a_name_stays_plain_text(character: str) -> None:
    value = f"x{character}:\\y"

    assert events.clean_text(value) == value


@pytest.mark.parametrize("value", STAYS_UNCHANGED, ids=repr)
def test_plain_slash_text_an_origin_and_an_identity_url_stay_what_they_are(value: str) -> None:
    assert events.clean_text(value) == value


def test_a_long_ordinary_text_with_slashes_is_cut_and_not_replaced() -> None:
    value = "and/or|" * 100

    assert events.clean_text(value) == value[: events.MAX_VALUE_CHARS]


def test_a_secret_next_to_a_new_boundary_is_redacted_and_not_taken_for_a_path() -> None:
    cleaned = events.clean_text(f"token|{TOKEN} and (a/b)")

    assert TOKEN not in cleaned
    assert "<redacted>" in cleaned
    assert cleaned != PLACEHOLDER


def test_a_text_field_of_a_payload_hides_a_path_after_a_new_boundary() -> None:
    payload = events.provenance_verified(
        subject_name="data-analyst",
        subject_sha256="0" * 64,
        level=1,
        backend="cosign",
        verified=False,
        reason="cannot read `/Users/alice/x`",
    )

    assert payload["reason"] == PLACEHOLDER
    assert payload["subject_name"] == "data-analyst"
    assert "alice" not in repr(payload)


def test_a_key_of_the_drift_payload_hides_a_path_after_a_pipe() -> None:
    payload = events.integrity_drift(key="a|/home/alice/x", expected_hash="e", observed_hash="o")

    assert payload["key"] == PLACEHOLDER
    assert "alice" not in repr(payload)


# A hostile text of hundreds of KB in shapes that start no path, so the scrubber must read all of
# it: new boundary characters next to slashes, dots, tildes and drive letters.
SMALL_SIZE: Final = 100_000
LARGE_SIZE: Final = 4 * SMALL_SIZE
FLOOR_S: Final = 0.05
RATIO_LIMIT: Final = 8.0
CLEAN_LIMIT_S: Final = 2.0

HOSTILE_SHAPES: Final[dict[str, Callable[[int], str]]] = {
    "pipe-and-slashes": lambda n: "|//" * (n // 3),
    "angle-and-slashes": lambda n: ">//" * (n // 3),
    "pipe-and-dots": lambda n: "|.." * (n // 3),
    "pipe-and-tildes": lambda n: "|~" * (n // 2),
    "pipe-and-drive-letters": lambda n: "|a:" * (n // 3),
    "pipe-and-file-scheme": lambda n: "|file://" * (n // 8),
    "every-new-boundary": lambda n: "|>)]}@!`&*?#%^$+" * (n // 16),
    "letters-and-slashes": lambda n: "a/" * (n // 2),
    "backslashes-and-slashes": lambda n: "\\/" * (n // 2),
    "pipes": lambda n: "|" * n,
}


def _best_of(runs: int, work: Callable[[], object]) -> float:
    best = float("inf")
    for _ in range(runs):
        start = time.perf_counter()
        work()
        best = min(best, time.perf_counter() - start)
    return best


@pytest.mark.parametrize("shape", list(HOSTILE_SHAPES))
def test_a_hostile_text_of_hundreds_of_kb_is_cleaned_quickly_and_kept_plain(shape: str) -> None:
    text = HOSTILE_SHAPES[shape](LARGE_SIZE)
    assert len(text) >= LARGE_SIZE - 10

    start = time.perf_counter()
    cleaned = events.clean_text(text)
    elapsed = time.perf_counter() - start

    assert elapsed < CLEAN_LIMIT_S
    assert len(cleaned) <= events.MAX_VALUE_CHARS
    assert cleaned != PLACEHOLDER


@pytest.mark.parametrize("shape", list(HOSTILE_SHAPES))
def test_the_path_pattern_takes_under_eight_times_as_long_for_four_times_the_text(
    shape: str,
) -> None:
    small = HOSTILE_SHAPES[shape](SMALL_SIZE)
    large = HOSTILE_SHAPES[shape](LARGE_SIZE)
    pattern = events._PATH

    small_s = _best_of(5, lambda: pattern.search(small))
    large_s = _best_of(3, lambda: pattern.search(large))

    assert large_s < RATIO_LIMIT * max(small_s, FLOOR_S)


def test_a_path_at_the_end_of_a_long_hostile_text_is_still_found() -> None:
    text = "|//" * 60_000 + "|/home/alice/x"

    assert events.clean_text(text) == PLACEHOLDER
