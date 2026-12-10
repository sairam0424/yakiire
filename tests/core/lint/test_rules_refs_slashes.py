"""SK-REF-004: paths use forward slashes (S01 5.4, oracle 21).

A path written with backslashes is a warning, and an error when the file is there under the slash
spelling (the author wrote the file's name, only with the wrong slash).
"""

from pathlib import Path

import pytest

from tests.core.lint.folders import (
    BODY_START,
    FM,
    lint_body,
)
from tests.core.lint.helpers import (
    lint_folder,
    lint_text,
    shape,
    skill_text,
    verdicts,
    write_files,
)
from yakiire.core.skillfmt.constants import TIERS

SLASH_HINT = "write the path with forward slashes"


# --- SK-REF-004: paths use forward slashes (oracle 21) ----------------------------------------


def test_oracle_21_a_backslash_path_to_a_file_that_is_there_is_an_error(tmp_path: Path) -> None:
    result = lint_body(
        tmp_path, "run scripts\\helper.py\n", "SK-REF-004", files={"scripts/helper.py": "x"}
    )
    (item,) = result.findings
    assert shape(item) == (
        "SK-REF-004",
        "error",
        "scripts\\helper.py uses backslashes; write scripts/helper.py",
        BODY_START,
        5,
        SLASH_HINT,
        {"reason": "backslash_path", "path": "scripts\\helper.py"},
    )
    assert (item.blocking, result.summary.gate) == (True, "fail")


def test_a_backslash_path_to_a_file_that_is_not_there_is_a_warning(tmp_path: Path) -> None:
    for tier in TIERS:
        result = lint_body(tmp_path / tier, "run scripts\\none.py\n", "SK-REF-004", tier=tier)
        (item,) = result.findings
        assert (item.severity, item.blocking) == ("warn", False)


def test_a_backslash_path_is_checked_as_its_slash_spelling(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {"references/deep/a.md": "x", "assets/c.png": b"x"}
    body = "references\\deep\\a.md and assets\\c.png and references\\deep/a.md\n"
    result = lint_body(tmp_path, body, "SK-REF-004", files=files)
    assert [(item.severity, item.col, item.data["path"]) for item in result.findings] == [
        ("error", 1, "references\\deep\\a.md"),
        ("error", 26, "assets\\c.png"),
        ("error", 43, "references\\deep/a.md"),
    ]


def test_a_backslash_path_that_leaves_the_folder_by_its_text_is_a_warning(tmp_path: Path) -> None:
    write_files(tmp_path / "x", {"secret": "s"})
    (item,) = lint_body(tmp_path / "s", "see scripts\\..\\..\\x\\secret\n", "SK-REF-004").findings
    assert item.severity == "warn"


def test_a_backslash_path_in_a_fenced_block_is_found(tmp_path: Path) -> None:
    result = lint_body(tmp_path, "```\nrun scripts\\a.bat\n```\n", "SK-REF-004")
    assert [(item.line, item.col) for item in result.findings] == [(BODY_START + 1, 5)]


@pytest.mark.parametrize(
    "text",
    [
        "myscripts\\a.py",
        "scripts/a.py",
        "C:\\scripts\\a.py",
        "\\scripts\\a.py",
        "scripts\\",
        "scripts\\ a",
    ],
)
def test_text_that_is_not_a_backslash_path_is_not_found(tmp_path: Path, text: str) -> None:
    assert lint_body(tmp_path, f"{text}\n", "SK-REF-004").findings == ()


def test_a_backslash_path_in_the_frontmatter_is_not_the_body(tmp_path: Path) -> None:
    front = f"{FM}\nmetadata:\n  note: scripts\\a.py"
    assert lint_body(tmp_path, "nothing\n", "SK-REF-004", front=front).findings == ()


def test_a_backslash_path_of_a_skill_with_no_folder_is_a_warning() -> None:
    result = lint_text(skill_text(FM, "see scripts\\a.py\n"), "SK-REF-004")
    assert [(item.severity, item.line) for item in result.findings] == [("warn", BODY_START)]


def test_an_error_backslash_path_cannot_be_suppressed_and_a_warning_one_can(
    tmp_path: Path,
) -> None:
    comment = '<!-- yakiire:ignore SK-REF-004 reason="a windows example" -->'
    body = f"scripts\\a.py {comment}\nscripts\\b.py {comment}\n"
    result = lint_body(tmp_path, body, "SK-REF-004", files={"scripts/a.py": "x"})
    assert [(item.severity, item.suppressed) for item in result.findings] == [
        ("error", False),
        ("warn", True),
    ]


def test_the_verdicts_of_the_four_rules_on_one_body(tmp_path: Path) -> None:
    body = "scripts/gone.py and scripts\\gone.py and [x](../up.md)\n"
    result = lint_body(tmp_path, body, "SK-REF")
    assert verdicts(result) == [
        ("SK-REF-001", "error", "missing_target"),
        ("SK-REF-004", "warn", "backslash_path"),
        ("SK-REF-001", "warn", "outside_root"),
    ]


def test_the_two_committed_fixtures_pass_the_four_rules_at_every_tier() -> None:
    from tests.support.paths import FIXTURES

    for fixture in ("checking-api-health", "plug-skill"):
        for tier in TIERS:
            result = lint_folder(FIXTURES / "skills" / fixture, "SK-REF", tier=tier)
            assert result.findings == ()
