"""The sources of lane A keep the promises a review of step 1 asked for.

Not a contract. Three things a reviewer found and a reader would trip over again:

- No source of the lane holds an invisible character (a no-break space, a byte order mark, a zero
  width space, a line or paragraph separator, any other control character but the line feed): a
  literal one cannot be seen in a diff, so a test that needs one writes it as an escape.
- The driver script that raises an exception at a seam of a command, and the `Seam` record that
  names the seam, exist once, in `helpers_a.py`; the IC-09 files import them.
- The module docstring of a contract file holds no pointer to a scratch folder outside the
  repository and no notice that part of the contract is held back: a contract file says what it
  tests, and the findings of a step live in the report of the step.
"""

import ast
import re
import unicodedata
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest

CONTRACTS: Final = Path(__file__).resolve().parent
THIS_FILE: Final = Path(__file__).resolve()
HELPERS: Final = "helpers_a.py"
LANE_A_FILES: Final = frozenset({HELPERS, "test_helpers_a.py", THIS_FILE.name})
CONTRACT_FILE_RE: Final = re.compile(r"test_ic_(\d{2})_")
LANE_A_LAST_CONTRACT: Final = 10
LAST_CONTRACT_FILE: Final = "test_ic_10_json_is_boolean.py"
SEAM_DRIVER_MARK: Final = "sys.argv[1:4]"
SEAM_CLASS: Final = "Seam"
SCRATCH_FOLDER: Final = "/tmp/"
HELD_BACK_NOTICE: Final = "HELD BACK"
ALLOWED_CONTROL: Final = "\n"
INVISIBLE_CATEGORIES: Final = frozenset({"Cf", "Zl", "Zp", "Co", "Cn"})


def lane_a_files() -> tuple[Path, ...]:
    """The Python files of lane A: its helpers, their tests, IC-01 to IC-10 and this file."""
    found: list[Path] = []
    for path in sorted(CONTRACTS.glob("*.py")):
        match = CONTRACT_FILE_RE.match(path.name)
        if match is None:
            if path.name in LANE_A_FILES:
                found.append(path.resolve())
        elif int(match.group(1)) <= LANE_A_LAST_CONTRACT:
            found.append(path.resolve())
    return tuple(found)


def contract_files() -> tuple[Path, ...]:
    return tuple(path for path in lane_a_files() if CONTRACT_FILE_RE.match(path.name))


def is_invisible(char: str) -> bool:
    """True for a character a reader of a diff cannot see: a blank that is not the plain space, a
    format or separator character, or a control character other than the line feed."""
    category = unicodedata.category(char)
    if category == "Zs":
        return char != " "
    if category == "Cc":
        return char not in ALLOWED_CONTROL
    return category in INVISIBLE_CATEGORIES


def invisible_characters(path: Path) -> list[str]:
    found: list[str] = []
    text = path.read_bytes().decode("utf-8")
    for line_number, line in enumerate(text.split("\n"), start=1):
        for column, char in enumerate(line, start=1):
            if is_invisible(char):
                found.append(f"{path.name}:{line_number}:{column} U+{ord(char):04X}")
    return found


def docstring_problems(docstring: str) -> list[str]:
    """What a contract file must not say about itself: a scratch folder, a part held back."""
    problems: list[str] = []
    if SCRATCH_FOLDER in docstring:
        problems.append(f"points into {SCRATCH_FOLDER}")
    if HELD_BACK_NOTICE in docstring:
        problems.append(f"says {HELD_BACK_NOTICE}")
    return problems


def parsed(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def string_constants(tree: ast.AST) -> Iterator[str]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.value


def test_the_lane_has_the_files_the_checks_below_look_at() -> None:
    names = {path.name for path in lane_a_files()}
    assert {HELPERS, "test_helpers_a.py", THIS_FILE.name} <= names
    assert len(contract_files()) >= LANE_A_LAST_CONTRACT
    assert LAST_CONTRACT_FILE in names
    assert not any(name.startswith("helpers_b") for name in names)


@pytest.mark.parametrize(
    ("char", "invisible"),
    [
        ("\u00a0", True),  # no-break space
        ("\ufeff", True),  # byte order mark
        ("\u200b", True),  # zero width space
        ("\u00ad", True),  # soft hyphen
        ("\u2028", True),  # line separator
        ("\u2029", True),  # paragraph separator
        ("\u3000", True),  # ideographic space
        ("\ue000", True),  # a private use character
        ("\u0378", True),  # a code point no character is assigned to
        ("\t", True),
        ("\r", True),
        ("\x1b", True),
        (" ", False),
        ("\n", False),
        ("e", False),
        ("\u00e9", False),  # a letter with an accent
        ("\u2502", False),  # a box drawing line
    ],
    ids=lambda value: repr(value),
)
def test_the_check_tells_an_invisible_character_from_a_visible_one(
    char: str, invisible: bool
) -> None:
    assert is_invisible(char) is invisible


def test_no_source_of_the_lane_holds_an_invisible_character() -> None:
    found = [entry for path in lane_a_files() for entry in invisible_characters(path)]
    assert found == []


def test_the_seam_driver_script_exists_once_and_in_the_helpers() -> None:
    holders = [
        path.name
        for path in lane_a_files()
        if path != THIS_FILE
        and any(SEAM_DRIVER_MARK in text for text in string_constants(parsed(path)))
    ]
    assert holders == [HELPERS]


def test_the_seam_record_is_defined_once_and_in_the_helpers() -> None:
    holders = [
        path.name
        for path in lane_a_files()
        if any(
            isinstance(node, ast.ClassDef) and node.name == SEAM_CLASS
            for node in ast.walk(parsed(path))
        )
    ]
    assert holders == [HELPERS]


@pytest.mark.parametrize(
    ("docstring", "problems"),
    [
        ("The contract text is quoted here.", []),
        ("kept in /tmp/yk-int-red/IC-05.py", ["points into /tmp/"]),
        ("HELD BACK, NOT GREEN: four strings", ["says HELD BACK"]),
        ("HELD BACK, see /tmp/x", ["points into /tmp/", "says HELD BACK"]),
        ("a held back string and a temporary folder", []),
    ],
)
def test_the_check_of_a_docstring_sees_a_scratch_folder_and_a_held_back_notice(
    docstring: str, problems: list[str]
) -> None:
    assert docstring_problems(docstring) == problems


@pytest.mark.parametrize("path", contract_files(), ids=lambda path: path.name)
def test_a_contract_file_points_at_no_scratch_folder_and_holds_nothing_back(path: Path) -> None:
    docstring = ast.get_docstring(parsed(path))
    assert docstring is not None, f"{path.name} has no module docstring"
    assert docstring_problems(docstring) == []
