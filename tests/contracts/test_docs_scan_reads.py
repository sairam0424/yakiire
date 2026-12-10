"""Two sentences about what `scan` and `lint` read, put to the commands.

- `scan text` reads at most 4 x `--max-chars` + 4 bytes. At the cap the input is over the limit
  whatever its bytes are, and a text of `--max-chars` four-byte characters is still read whole, so
  the formula is the smallest read that cannot cut a text that is within the cap. It is seen from
  outside as the point where the reason of an incomplete scan changes from `not_utf8` (all the
  bytes were read and are not UTF-8) to `over_max_chars` (the read stopped at the limit).
- Both tools find a skill whose file is spelled in another letter case (`skill.md`, `Skill.MD`):
  `lint` reports the spelling (`SK-LAY-001`) and `scan` scans the skill.
"""

import re
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import Sandbox, lint_skill_paths, plugin_files, skill_text
from tests.contracts.test_docs_scoped import (
    CAPS,
    LINT,
    README,
    SCAN,
    SECURITY,
    Scoped,
    check,
    in_section,
)
from tests.contracts.test_docs_support import read_doc, section, squash
from yakiire.security.cli import DEFAULT_MAX_CHARS
from yakiire.security.textinput import BYTES_PER_CHAR, LIMIT_SLACK_BYTES, read_limit

FORMULA: Final = re.compile(r"reads at most (\d+) x `--max-chars` \+ (\d+) bytes")
MAX_CHARS: Final = 5
FOUR_BYTE_CHARACTER: Final = "\U0001f600"
NOT_UTF8_BYTE: Final = b"\xff"
OVER_THE_LIMIT_FACTOR: Final = 10
CLEAN: Final = 0
PARTIAL: Final = 3


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    return Sandbox.create(tmp_path, monkeypatch)


# --- scan text: how many bytes it reads ---------------------------------------------------------


def _scan_text(box: Sandbox, content: bytes) -> tuple[int, str]:
    box.write({"t.txt": content})
    ran = box.run("scan", "text", "t.txt", "--max-chars", str(MAX_CHARS))
    return ran.exit_code, ran.stdout


def _documented_limit(document: str, title: str) -> int:
    """The bytes that the formula of `document` gives for `MAX_CHARS` characters."""
    found = FORMULA.search(squash(section(read_doc(document), title)))
    assert found is not None, f"{document} has no formula for the bytes that scan text reads"
    return int(found.group(1)) * MAX_CHARS + int(found.group(2))


@pytest.mark.parametrize(
    ("document", "title"), [(README, SCAN), (SECURITY, CAPS)], ids=["README.md", "SECURITY.md"]
)
def test_scan_text_stops_reading_at_the_limit_the_formula_of_the_document_gives(
    box: Sandbox, document: str, title: str
) -> None:
    limit = _documented_limit(document, title)
    assert read_limit(MAX_CHARS) == limit
    assert len(FOUR_BYTE_CHARACTER.encode("utf-8")) == BYTES_PER_CHAR
    whole = FOUR_BYTE_CHARACTER * MAX_CHARS
    assert _scan_text(box, whole.encode("utf-8")) == (CLEAN, "text  findings 0  complete yes\n")
    below = _scan_text(box, NOT_UTF8_BYTE * (limit - 1))
    assert below == (PARTIAL, "text  findings 0  complete no: not_utf8\n")
    for size in (limit, OVER_THE_LIMIT_FACTOR * limit):
        at = _scan_text(box, NOT_UTF8_BYTE * size)
        assert at == (PARTIAL, "text  findings 0  complete no: over_max_chars\n"), size


READ_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        README,
        SCAN,
        f"It reads at most {BYTES_PER_CHAR} x `--max-chars` + {LIMIT_SLACK_BYTES} bytes "
        f"(`--max-chars` is {DEFAULT_MAX_CHARS:,} by default)",
        "how many bytes scan text reads",
    ),
    in_section(
        SECURITY,
        CAPS,
        f"`scan text` reads at most {BYTES_PER_CHAR} x `--max-chars` + {LIMIT_SLACK_BYTES} bytes "
        f"({DEFAULT_MAX_CHARS:,} characters by default)",
        "how many bytes scan text reads",
    ),
)


@pytest.mark.parametrize("claim", READ_CLAIMS, ids=lambda claim: claim.document)
def test_each_document_says_how_many_bytes_scan_text_reads(claim: Scoped) -> None:
    assert check((claim,)) == []


# --- the skill file in another letter case ------------------------------------------------------

SPELLINGS: Final = {"lower": "skill.md", "mixed": "Skill.MD"}
SPELLING_ERROR: Final = "error SK-LAY-001 the skill file must be named SKILL.md, in capitals"


def _plugin_with_spellings(box: Sandbox) -> None:
    box.write(plugin_files(prefix="plug"))
    for name, spelling in SPELLINGS.items():
        box.write({f"plug/skills/{name}/{spelling}": skill_text(name)})


def test_lint_finds_a_skill_whose_file_is_spelled_in_another_letter_case(box: Sandbox) -> None:
    _plugin_with_spellings(box)
    ran = box.run("lint", "check", "plug", "--json")
    assert lint_skill_paths(ran) == tuple(f"plug/skills/{name}" for name in sorted(SPELLINGS))
    text = box.run("lint", "check", "plug")
    assert text.stdout.count(SPELLING_ERROR) == len(SPELLINGS)
    for name, spelling in SPELLINGS.items():
        assert f"plug/skills/{name}/{spelling}:1:1: {SPELLING_ERROR}" in text.stdout


def test_scan_finds_a_skill_whose_file_is_spelled_in_another_letter_case(box: Sandbox) -> None:
    _plugin_with_spellings(box)
    ran = box.run("scan", "plugin", "plug")
    assert ran.exit_code == CLEAN, ran.stderr
    for name in SPELLINGS:
        assert f"skill {name}  folder_hash " in ran.stdout


LETTER_CASE_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        SECURITY,
        "Scanning and linting a folder you do not trust",
        "Both match the skill file `SKILL.md` in any letter case",
        "lint and scan both find a skill file in any letter case",
    ),
    in_section(
        README,
        LINT,
        "finds the skill file by its name in any letter case (`skill.md` is found",
        "lint finds a skill file in any letter case",
    ),
    in_section(
        README,
        SCAN,
        "that hold a `SKILL.md` (in any letter case)",
        "scan finds a skill file in any letter case",
    ),
)


@pytest.mark.parametrize("claim", LETTER_CASE_CLAIMS, ids=lambda claim: claim.why)
def test_each_document_says_both_tools_find_the_skill_file_in_any_letter_case(
    claim: Scoped,
) -> None:
    assert check((claim,)) == []
