"""SK-REF-001: every file the body names exists (S01 5.4, oracle 20).

The body names a file by a `PATH_REF_RE` match or by the target of a link, an image or a link
definition (see `rules.links`). A missing file is an error. One that leads outside the skill folder
is a warning that never blocks, and a path that leaves the folder by its text is never looked up
(see `rules.paths`). The new tests of this step that were planned inside `test_rules_body_refs` are
in the four `test_rules_refs*` files, because that file belongs to the step before.
"""

import os
from pathlib import Path
from typing import Any

import pytest

from tests.core.lint.folders import (
    BODY_START,
    FM,
    lint_body,
    skill_folder,
)
from tests.core.lint.helpers import (
    check_of,
    lint_folder,
    lint_text,
    shape,
    skill_text,
    write_files,
)
from yakiire.core.lint.rules.refs import RULES, ref_001, ref_002, ref_003, ref_004
from yakiire.core.skillfmt.constants import TIERS

MISSING_HINT = "create the file, or correct the path"
OUTSIDE_HINT = "keep the files the skill uses inside its folder"


# --- the assembly ----------------------------------------------------------------------------


def test_the_reference_rules_are_the_four_of_the_catalog_with_the_input_each_needs() -> None:
    assert [(item.spec.id, item.needs) for item in RULES] == [
        ("SK-REF-001", "body"),
        ("SK-REF-002", "body"),
        ("SK-REF-003", "none"),
        ("SK-REF-004", "body"),
    ]
    assert [item.check for item in RULES] == [ref_001, ref_002, ref_003, ref_004]
    assert all(item.plugin_check is None for item in RULES)


# --- SK-REF-001: the files the body names (oracle 20) ----------------------------------------


def test_oracle_20_a_path_to_a_missing_file_is_an_error(tmp_path: Path) -> None:
    result = lint_body(tmp_path, "see scripts/missing.py\n", "SK-REF-001")
    (item,) = result.findings
    assert shape(item) == (
        "SK-REF-001",
        "error",
        "scripts/missing.py does not exist in the skill folder",
        BODY_START,
        5,
        MISSING_HINT,
        {"reason": "missing_target", "ref": "scripts/missing.py"},
    )
    assert item.blocking is True
    assert result.summary.gate == "fail"


def test_a_path_to_a_file_that_is_there_passes(tmp_path: Path) -> None:
    result = lint_body(
        tmp_path, "see scripts/run.py\n", "SK-REF-001", files={"scripts/run.py": "print()"}
    )
    assert result.findings == ()
    assert check_of(result, "SK-REF-001").status == "pass"


@pytest.mark.parametrize(
    "written",
    [
        "scripts/run.py",
        "./scripts/run.py",
        "${CLAUDE_SKILL_DIR}/scripts/run.py",
        "scripts/./run.py",
    ],
)
def test_every_spelling_of_a_path_that_is_there_passes(tmp_path: Path, written: str) -> None:
    result = lint_body(
        tmp_path, f"run {written} now\n", "SK-REF-001", files={"scripts/run.py": "x"}
    )
    assert result.findings == ()


@pytest.mark.parametrize(
    "written",
    ["scripts/none.py", "./scripts/none.py", "${CLAUDE_SKILL_DIR}/scripts/none.py"],
)
def test_every_spelling_of_a_missing_path_is_an_error_naming_it_as_written(
    tmp_path: Path, written: str
) -> None:
    (item,) = lint_body(tmp_path, f"run {written} now\n", "SK-REF-001").findings
    assert item.severity == "error"
    assert item.message == f"{written} does not exist in the skill folder"
    assert dict(item.data) == {"reason": "missing_target", "ref": written}
    assert (item.line, item.col) == (BODY_START, 5)


def test_a_folder_is_a_file_that_is_there(tmp_path: Path) -> None:
    result = lint_body(
        tmp_path, "see references/deep\n", "SK-REF-001", files={"references/deep/a": "x"}
    )
    assert result.findings == ()


def test_a_link_that_leads_nowhere_is_there_for_lstat_and_so_passes(tmp_path: Path) -> None:
    root = skill_folder(tmp_path, "see scripts/dangling.sh\n", {"scripts/other.sh": "x"})
    os.symlink("nowhere", root / "scripts" / "dangling.sh")
    assert lint_folder(root, "SK-REF-001").findings == ()


def test_a_link_target_to_a_missing_file_is_an_error_at_the_target(tmp_path: Path) -> None:
    (item,) = lint_body(tmp_path, "read [the guide](docs/guide.md) now\n", "SK-REF-001").findings
    assert shape(item) == (
        "SK-REF-001",
        "error",
        "docs/guide.md does not exist in the skill folder",
        BODY_START,
        18,
        MISSING_HINT,
        {"reason": "missing_target", "ref": "docs/guide.md"},
    )


def test_a_link_target_to_a_file_that_is_there_passes(tmp_path: Path) -> None:
    result = lint_body(
        tmp_path,
        "read [the guide](docs/guide.md) and ![chart](assets/c.png)\n",
        "SK-REF-001",
        files={"docs/guide.md": "g", "assets/c.png": b"\x89PNG"},
    )
    assert result.findings == ()


def test_the_target_of_an_image_and_of_a_definition_is_checked(tmp_path: Path) -> None:
    body = '![chart](img/c.png)\n\n[ref]: docs/ref.md "title"\n'
    result = lint_body(tmp_path, body, "SK-REF-001")
    assert [(item.line, item.col, item.data["ref"]) for item in result.findings] == [
        (BODY_START, 10, "img/c.png"),
        (BODY_START + 2, 8, "docs/ref.md"),
    ]


def test_a_link_with_a_fragment_a_query_or_a_percent_escape_is_looked_up_decoded(
    tmp_path: Path,
) -> None:
    files: dict[str, str | bytes] = {"docs/a b.md": "x"}
    present = "[a](docs/a%20b.md#top) [b](docs/a%20b.md?raw=1) [c](<docs/a b.md>)\n"
    assert lint_body(tmp_path, present, "SK-REF-001", files=files).findings == ()
    (item,) = lint_body(tmp_path / "other", "[a](docs/z%20z.md#top)\n", "SK-REF-001").findings
    assert dict(item.data) == {"reason": "missing_target", "ref": "docs/z z.md"}


@pytest.mark.parametrize(
    "target",
    [
        "https://example.com/missing.md",
        "mailto:a@example.com",
        "#section",
        "?x=1",
        "/abs/missing.md",
        "//host/missing.md",
        "<>",
        "< >",
    ],
)
def test_a_url_an_anchor_or_an_absolute_path_is_not_a_file_of_the_skill(
    tmp_path: Path, target: str
) -> None:
    assert lint_body(tmp_path, f"[x]({target})\n", "SK-REF-001").findings == ()


def test_a_link_to_the_skill_folder_or_the_skill_file_passes(tmp_path: Path) -> None:
    assert (
        lint_body(tmp_path, "[a](.) [b](./) [c](SKILL.md) [d](docs/..)\n", "SK-REF-001").findings
        == ()
    )


def test_a_path_that_climbs_out_of_the_folder_is_a_warning_that_never_blocks(
    tmp_path: Path,
) -> None:
    for tier in TIERS:
        result = lint_body(tmp_path / tier, "see [x](../other/SKILL.md)\n", "SK-REF-001", tier=tier)
        (item,) = result.findings
        assert shape(item) == (
            "SK-REF-001",
            "warn",
            "../other/SKILL.md leads outside the skill folder",
            BODY_START,
            9,
            OUTSIDE_HINT,
            {"reason": "outside_root", "ref": "../other/SKILL.md"},
        )
        assert item.blocking is False
        assert result.summary.gate == "pass"


def test_a_path_that_climbs_out_is_never_looked_up_even_when_a_file_is_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_files(tmp_path / "other", {"secret.md": "outside"})
    root = skill_folder(
        tmp_path / "skills",
        "[a](../../other/secret.md) and scripts/../../../other/also.md and %2e%2e/x.md\n"
        "[b](%2e%2e/%2e%2e/other/third.md)\n",
    )
    asked: list[str] = []
    real_lstat, real_stat = os.lstat, os.stat

    def lstat_spy(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        asked.append(os.fspath(path))
        return real_lstat(path, *args, **kwargs)

    def stat_spy(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        asked.append(os.fspath(path))
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat_spy)
    monkeypatch.setattr(os, "stat", stat_spy)
    result = lint_folder(root, "SK-REF-001")
    assert [item.data["reason"] for item in result.findings] == ["outside_root"] * 3
    assert not [path for path in asked if "secret.md" in path or "other" in path]


def test_a_path_through_a_link_that_leaves_the_folder_is_outside(tmp_path: Path) -> None:
    write_files(tmp_path / "elsewhere", {"secret.md": "outside"})
    root = skill_folder(tmp_path / "skills", "see references/escape/secret.md\n")
    (root / "references").mkdir()
    os.symlink(tmp_path / "elsewhere", root / "references" / "escape")
    (item,) = lint_folder(root, "SK-REF-001").findings
    assert (item.severity, dict(item.data)["reason"]) == ("warn", "outside_root")


def test_a_path_with_a_nul_byte_after_decoding_is_a_missing_file_and_not_a_crash(
    tmp_path: Path,
) -> None:
    (item,) = lint_body(tmp_path, "[a](docs/a%00b.md)\n", "SK-REF-001").findings
    assert dict(item.data) == {"reason": "missing_target", "ref": "docs/a\x00b.md"}


def test_a_path_through_a_file_and_a_name_too_long_are_missing(tmp_path: Path) -> None:
    body = f"[a](SKILL.md/inside) [b](docs/{'n' * 300})\n"
    result = lint_body(tmp_path, body, "SK-REF-001")
    assert [item.data["reason"] for item in result.findings] == ["missing_target"] * 2


def test_the_same_file_twice_on_a_line_is_one_finding_and_on_two_lines_is_two(
    tmp_path: Path,
) -> None:
    result = lint_body(
        tmp_path,
        "scripts/a.py and scripts/a.py and ./scripts/a.py\nscripts/a.py\n",
        "SK-REF-001",
    )
    assert [(item.line, item.col) for item in result.findings] == [
        (BODY_START, 1),
        (BODY_START + 1, 1),
    ]


def test_a_link_and_the_path_inside_it_are_one_finding(tmp_path: Path) -> None:
    result = lint_body(tmp_path, "[a](references/a.md)\n", "SK-REF-001")
    assert [(item.line, item.col) for item in result.findings] == [(BODY_START, 5)]


def test_two_files_on_a_line_are_two_findings_in_column_order(tmp_path: Path) -> None:
    result = lint_body(
        tmp_path, "scripts/b.py then [x](docs/a.md) then assets/c.png\n", "SK-REF-001"
    )
    assert [(item.col, item.data["ref"]) for item in result.findings] == [
        (1, "scripts/b.py"),
        (23, "docs/a.md"),
        (39, "assets/c.png"),
    ]


def test_a_path_in_a_fenced_block_is_checked_and_a_link_in_it_is_not(tmp_path: Path) -> None:
    body = "```bash\npython3 scripts/run.py [a](docs/a.md)\n```\n"
    result = lint_body(tmp_path, body, "SK-REF-001")
    assert [(item.line, item.data["ref"]) for item in result.findings] == [
        (BODY_START + 1, "scripts/run.py")
    ]


def test_a_link_in_a_code_span_is_not_checked(tmp_path: Path) -> None:
    assert lint_body(tmp_path, "write `[a](docs/a.md)` like that\n", "SK-REF-001").findings == ()


def test_a_path_in_the_frontmatter_is_not_the_body(tmp_path: Path) -> None:
    front = f"{FM}\nmetadata:\n  note: scripts/missing.py"
    assert lint_body(tmp_path, "nothing\n", "SK-REF-001", front=front).findings == ()


def test_a_line_of_the_body_is_numbered_from_the_file(tmp_path: Path) -> None:
    result = lint_body(tmp_path, "one\n\ntwo\nscripts/z.py\n", "SK-REF-001")
    assert [item.line for item in result.findings] == [BODY_START + 3]


def test_a_missing_file_is_an_error_and_cannot_be_suppressed(tmp_path: Path) -> None:
    body = 'scripts/z.py <!-- yakiire:ignore SK-REF-001 reason="an example path" -->\n'
    (item,) = lint_body(tmp_path, body, "SK-REF-001").findings
    assert (item.severity, item.suppressed, item.blocking) == ("error", False, True)


def test_a_path_outside_the_folder_can_be_suppressed_on_its_own_line(tmp_path: Path) -> None:
    body = (
        '[a](../x.md) <!-- yakiire:ignore SK-REF-001 reason="a sibling skill" -->\n[b](../y.md)\n'
    )
    result = lint_body(tmp_path, body, "SK-REF-001")
    assert [(item.line, item.suppressed) for item in result.findings] == [
        (BODY_START, True),
        (BODY_START + 1, False),
    ]
    assert check_of(result, "SK-REF-001").status == "fail"


def test_a_suppression_comment_is_ignored_at_always_on(tmp_path: Path) -> None:
    body = '[a](../x.md) <!-- yakiire:ignore SK-REF-001 reason="a sibling skill" -->\n'
    (item,) = lint_body(tmp_path, body, "SK-REF-001", tier="always-on").findings
    assert item.suppressed is False


def test_a_skill_with_no_folder_has_nothing_to_look_in(tmp_path: Path) -> None:
    result = lint_text(skill_text(FM, "scripts/z.py\n"), "SK-REF-001")
    assert check_of(result, "SK-REF-001").status == "skipped"
    assert result.internal_errors == ()


def test_a_file_whose_frontmatter_is_never_closed_has_no_body_to_check(tmp_path: Path) -> None:
    root = write_files(tmp_path / "demo", {"SKILL.md": "---\nname: demo\nscripts/z.py\n"})
    result = lint_folder(root, "SK-REF-001")
    assert check_of(result, "SK-REF-001").status == "skipped"


def test_the_committed_fixtures_name_only_files_that_are_there() -> None:
    from tests.support.paths import FIXTURES

    for fixture in ("checking-api-health", "plug-skill"):
        assert lint_folder(FIXTURES / "skills" / fixture, "SK-REF").findings == ()
