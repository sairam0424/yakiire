"""The three-stage report of a skill (F01, S01 5.3).

Stage 1 is what is always loaded (name and description, and `when_to_use` after them), estimated at
one token per four bytes; it counts as 0 effective tokens when the skill turns model invocation off.
Stage 2 is the body, measured in lines, bytes and tokens. Stage 3 is every other regular file of the
folder, by kind, with its size and (for text up to 1 MiB) its lines and tokens, and whether the body
refers to it. The two committed fixtures carry the spec's own numbers.
"""

import json
import math
from pathlib import Path

import pytest

from tests.core.skillfmt.parser_helpers import count_opens
from tests.core.skillfmt.walk_helpers import fifo, link
from tests.support.paths import FIXTURES
from tests.support.trees import write_tree
from yakiire.core.skillfmt.constants import (
    CC_LISTING_DESC_CAP,
    MAX_REGEX_LINE_CHARS,
    STAGE1_TARGET_TOKENS,
)
from yakiire.core.skillfmt.models import ParsedSkill, ResourceFile, StageReport
from yakiire.core.skillfmt.parser import parse_skill, parse_text
from yakiire.core.skillfmt.stages import (
    list_stage3,
    referenced_paths,
    stage1_from,
    stage_report,
)
from yakiire.core.skillfmt.tree import (
    READ_BUDGET_BYTES,
    READ_BUDGET_FILES,
    ReadBudget,
    SkillTree,
    TreeFile,
    build_tree,
)

MIB = 1024 * 1024
PLUG = FIXTURES / "skills" / "plug-skill"
CLEAN = FIXTURES / "skills" / "checking-api-health"


def _text(*, name: str = "demo", description: str = "Reads things.", extra: str = "") -> str:
    return f"---\nname: {name}\ndescription: {description}\n{extra}---\n\n# Demo\n\nBody.\n"


def _parsed(text: str) -> ParsedSkill:
    return parse_text(text, dir_name="demo")


def _stage1(text: str) -> dict[str, object]:
    report = stage_report(_parsed(text)).stage1
    assert report is not None
    return report.to_dict()


def _skill(tmp_path: Path, files: dict[str, bytes], skill_md: str | None = None) -> Path:
    body = _text() if skill_md is None else skill_md
    return write_tree(tmp_path / "demo", {"SKILL.md": body.encode(), **files})


def _by_path(files: tuple[ResourceFile, ...]) -> dict[str, ResourceFile]:
    return {file.path: file for file in files}


# --- the plug-skill golden ---------------------------------------------------------------------

PLUG_STAGES = {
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


def test_the_plug_skill_has_the_numbers_and_the_key_order_of_the_spec() -> None:
    report = stage_report(parse_skill(PLUG))
    assert report.to_dict() == PLUG_STAGES
    assert json.dumps(report.to_dict()) == json.dumps(PLUG_STAGES)


def test_the_estimates_of_the_plug_skill_are_within_a_quarter_of_what_claude_code_prints() -> None:
    """`claude plugin details` printed ~40 always-on and ~30 on invoke for this skill."""
    report = stage_report(parse_skill(PLUG))
    assert report.stage1 is not None and report.stage2 is not None
    assert abs(report.stage1.tokens - 40) / 40 <= 0.25
    assert abs(report.stage2.body_tokens - 30) / 30 <= 0.25


def test_the_listing_of_the_plug_skill_is_131_bytes_and_inside_the_target_of_100_tokens() -> None:
    report = stage_report(parse_skill(PLUG))
    assert report.stage1 is not None
    assert report.stage1.listing_text_bytes == 131
    assert report.stage1.tokens == math.ceil(131 / 4) <= STAGE1_TARGET_TOKENS


# --- the checking-api-health golden ------------------------------------------------------------


def test_the_clean_fixture_has_the_spec_numbers() -> None:
    report = stage_report(parse_skill(CLEAN))
    assert report.stage1 is not None and report.stage2 is not None
    assert report.stage1.to_dict() == {
        "name_chars": 19,
        "description_chars": 184,
        "when_to_use_chars": 0,
        "listing_text_bytes": 205,
        "tokens": 52,
        "effective_tokens": 52,
        "target_tokens": 100,
        "claude_code_truncated": False,
    }
    assert report.stage2.to_dict() == {
        "file_lines": 42,
        "body_lines": 38,
        "body_bytes": 1019,
        "body_tokens": 255,
        "max_lines_exclusive": 500,
        "max_tokens": 5000,
    }
    assert report.stage3.total_bytes == 68
    assert len(report.stage3.files) == 4


def test_the_clean_fixture_file_is_1251_bytes_and_313_tokens() -> None:
    size = (CLEAN / "SKILL.md").stat().st_size
    assert (size, math.ceil(size / 4)) == (1251, 313)


def test_the_clean_fixture_stage_3_lists_each_resource_with_its_kind_and_reference() -> None:
    files = stage_report(parse_skill(CLEAN)).stage3.files
    assert [file.to_dict() for file in files] == [
        {
            "path": "references/endpoints.md",
            "kind": "references",
            "bytes": 32,
            "lines": 4,
            "tokens": 8,
            "referenced": True,
        },
        *(
            {
                "path": f"scripts/{name}.py",
                "kind": "scripts",
                "bytes": 12,
                "lines": 1,
                "tokens": 3,
                "referenced": True,
            }
            for name in ("check_url", "report", "smoke")
        ),
    ]


def test_the_report_of_a_skill_is_the_same_on_every_run() -> None:
    assert stage_report(parse_skill(CLEAN)) == stage_report(parse_skill(CLEAN))


# --- stage 1 -----------------------------------------------------------------------------------


def test_the_listing_is_the_name_a_colon_and_the_description() -> None:
    stage1 = _stage1(_text(name="pdf", description="Reads PDFs."))
    assert stage1["listing_text_bytes"] == len("pdf: Reads PDFs.")
    assert (stage1["name_chars"], stage1["description_chars"]) == (3, 11)


def test_when_to_use_follows_the_description_after_a_space() -> None:
    stage1 = _stage1(_text(name="pdf", description="Reads PDFs.", extra="when_to_use: Often.\n"))
    assert stage1["when_to_use_chars"] == 6
    assert stage1["listing_text_bytes"] == len("pdf: Reads PDFs. Often.")


def test_an_empty_when_to_use_is_left_out_of_the_listing() -> None:
    stage1 = _stage1(_text(name="pdf", description="Reads PDFs.", extra='when_to_use: ""\n'))
    assert stage1["when_to_use_chars"] == 0
    assert stage1["listing_text_bytes"] == len("pdf: Reads PDFs.")


def test_a_when_to_use_that_is_not_text_is_left_out_of_the_listing() -> None:
    stage1 = _stage1(_text(name="pdf", description="Reads PDFs.", extra="when_to_use: 5\n"))
    assert stage1["when_to_use_chars"] == 0
    assert stage1["listing_text_bytes"] == len("pdf: Reads PDFs.")


def test_characters_and_bytes_are_counted_apart() -> None:
    stage1 = _stage1(_text(name="café-skill", description="Lé résumé."))
    assert (stage1["name_chars"], stage1["description_chars"]) == (10, 10)
    assert stage1["listing_text_bytes"] == len("café-skill: Lé résumé.".encode())
    assert stage1["tokens"] == math.ceil(len("café-skill: Lé résumé.".encode()) / 4)


@pytest.mark.parametrize("value", ["yes", "true", "on", "1", '"YES"', "True"])
def test_a_skill_that_turns_model_invocation_off_has_no_effective_tokens(value: str) -> None:
    stage1 = _stage1(_text(extra=f"disable-model-invocation: {value}\n"))
    assert stage1["effective_tokens"] == 0
    assert stage1["tokens"] == math.ceil(len("demo: Reads things.") / 4)


@pytest.mark.parametrize("value", ["false", "no", "off", "0", "maybe", '""'])
def test_any_other_value_leaves_the_effective_tokens_as_the_tokens(value: str) -> None:
    stage1 = _stage1(_text(extra=f"disable-model-invocation: {value}\n"))
    assert stage1["effective_tokens"] == stage1["tokens"] != 0


def test_without_the_switch_the_effective_tokens_are_the_tokens() -> None:
    stage1 = _stage1(_text())
    assert stage1["effective_tokens"] == stage1["tokens"]


# --- the listing cut of Claude Code: 1,536 characters of description and when_to_use ------------

CUT = CC_LISTING_DESC_CAP


def test_the_cut_is_1536() -> None:
    assert CUT == 1536


@pytest.mark.parametrize(("when_chars", "truncated"), [(535, False), (536, True)])
def test_description_a_space_and_when_to_use_are_cut_after_1536_characters(
    when_chars: int, truncated: bool
) -> None:
    description = "d" * 1000
    stage1 = _stage1(_text(description=description, extra=f"when_to_use: {'w' * when_chars}\n"))
    assert 1000 + 1 + when_chars == (CUT if not truncated else CUT + 1)
    assert stage1["claude_code_truncated"] is truncated


@pytest.mark.parametrize(("length", "truncated"), [(1536, False), (1537, True)])
def test_a_description_alone_is_cut_after_1536_characters(length: int, truncated: bool) -> None:
    assert _stage1(_text(description="d" * length))["claude_code_truncated"] is truncated


@pytest.mark.parametrize(("length", "truncated"), [(1536, False), (1537, True)])
def test_an_empty_when_to_use_adds_nothing_to_the_cut(length: int, truncated: bool) -> None:
    stage1 = _stage1(_text(description="d" * length, extra='when_to_use: ""\n'))
    assert stage1["claude_code_truncated"] is truncated


def test_the_cut_counts_characters_and_not_bytes() -> None:
    stage1 = _stage1(_text(description="é" * CUT))
    assert stage1["claude_code_truncated"] is False
    assert stage1["listing_text_bytes"] == len(("demo: " + "é" * CUT).encode())


def test_a_listing_over_a_hundred_tokens_is_still_reported_not_refused() -> None:
    stage1 = _stage1(_text(description="d" * 600))
    assert isinstance(stage1["tokens"], int) and stage1["tokens"] > STAGE1_TARGET_TOKENS


# --- when a stage cannot be measured -----------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "no frontmatter\n",
        "---\nname: a\ndescription: Use when: x\n---\nbody\n",
        "---\n---\nbody\n",
        "---\nname: a\n---\nbody\n",
        "---\ndescription: d\n---\nbody\n",
        "---\nname: 5\ndescription: d\n---\nbody\n",
        "---\nname: a\ndescription: [x]\n---\nbody\n",
        "---\nname: a\ndescription: d\n",
        "",
    ],
    ids=[
        "none",
        "bad-yaml",
        "empty",
        "no-description",
        "no-name",
        "name-int",
        "description-list",
        "unclosed",
        "empty-file",
    ],
)
def test_stage_1_is_none_when_the_listing_cannot_be_formed(text: str) -> None:
    parsed = _parsed(text)
    assert stage1_from(parsed) is None
    assert stage_report(parsed).stage1 is None


def test_stage_2_is_still_measured_when_the_frontmatter_is_unusable() -> None:
    report = stage_report(_parsed("---\nname: a\ndescription: Use when: x\n---\nbody\n"))
    assert report.stage1 is None
    assert report.stage2 is not None
    assert (report.stage2.body_lines, report.stage2.body_bytes) == (1, 5)


def test_stage_2_is_none_when_the_frontmatter_never_closes() -> None:
    report = stage_report(_parsed("---\nname: a\ndescription: d\n"))
    assert (report.stage1, report.stage2) == (None, None)


def test_stage_1_equals_the_stage_1_of_the_report() -> None:
    parsed = parse_skill(CLEAN)
    assert stage1_from(parsed) == stage_report(parsed).stage1


# --- stage 2 -----------------------------------------------------------------------------------


def test_the_body_is_everything_after_the_closing_line() -> None:
    report = stage_report(_parsed("---\nname: a\ndescription: d\n---\nline one\nline two\n"))
    assert report.stage2 is not None
    assert report.stage2.to_dict() == {
        "file_lines": 6,
        "body_lines": 2,
        "body_bytes": len("line one\nline two\n"),
        "body_tokens": math.ceil(len("line one\nline two\n") / 4),
        "max_lines_exclusive": 500,
        "max_tokens": 5000,
    }


def test_a_file_that_does_not_end_in_a_line_feed_counts_its_last_line() -> None:
    report = stage_report(_parsed("---\nname: a\ndescription: d\n---\nlast"))
    assert report.stage2 is not None
    assert (report.stage2.file_lines, report.stage2.body_lines) == (5, 1)


def test_crlf_gives_the_numbers_of_lf() -> None:
    lf = stage_report(_parsed("---\nname: a\ndescription: d\n---\nx\ny\n"))
    crlf = stage_report(_parsed("---\r\nname: a\r\ndescription: d\r\n---\r\nx\r\ny\r\n"))
    assert crlf == lf


@pytest.mark.parametrize(
    "text", ["---\nname: a\ndescription: d\n---\n", "---\nname: a\ndescription: d\n---"]
)
def test_an_empty_body_has_no_lines_no_bytes_and_no_tokens(text: str) -> None:
    report = stage_report(_parsed(text))
    assert report.stage2 is not None
    assert (report.stage2.body_lines, report.stage2.body_bytes, report.stage2.body_tokens) == (
        0,
        0,
        0,
    )
    assert report.stage2.file_lines == 4


def test_a_body_of_one_blank_line_is_one_line() -> None:
    report = stage_report(_parsed("---\nname: a\ndescription: d\n---\n\n"))
    assert report.stage2 is not None
    assert (report.stage2.body_lines, report.stage2.body_bytes) == (1, 1)


# --- stage 3: listing --------------------------------------------------------------------------


def test_stage_3_of_a_skill_with_only_its_file_is_empty(tmp_path: Path) -> None:
    assert list_stage3(_skill(tmp_path, {})) == ()


def test_the_resources_are_sorted_by_the_bytes_of_their_path(tmp_path: Path) -> None:
    folder = _skill(tmp_path, {"b.txt": b"b", "a/x.txt": b"x", "Z.txt": b"z", "a.txt": b"a"})
    assert [file.path for file in list_stage3(folder)] == ["Z.txt", "a.txt", "a/x.txt", "b.txt"]


def test_the_kind_is_the_first_folder_of_the_path(tmp_path: Path) -> None:
    folder = _skill(
        tmp_path,
        {
            "scripts/run.sh": b"x",
            "scripts/deep/er.sh": b"x",
            "references/a.md": b"x",
            "assets/logo.svg": b"x",
            "README.md": b"x",
            "docs/guide.md": b"x",
            "scripts.txt": b"x",
        },
    )
    kinds = {file.path: file.kind for file in list_stage3(folder)}
    assert kinds == {
        "scripts/run.sh": "scripts",
        "scripts/deep/er.sh": "scripts",
        "references/a.md": "references",
        "assets/logo.svg": "assets",
        "README.md": "other",
        "docs/guide.md": "other",
        "scripts.txt": "other",
    }


def test_a_file_named_like_a_kind_folder_is_not_in_that_kind(tmp_path: Path) -> None:
    folder = _skill(tmp_path, {"scripts": b"#!/bin/sh\n", "assets": b"x"})
    assert {file.path: file.kind for file in list_stage3(folder)} == {
        "assets": "other",
        "scripts": "other",
    }


def test_stage_3_is_the_files_only_never_folders_links_or_pipes(tmp_path: Path) -> None:
    folder = _skill(tmp_path, {"scripts/run.sh": b"x", ".git/config": b"x"})
    (folder / "empty").mkdir()
    link(folder / "alias.md", "SKILL.md")
    fifo(folder / "pipe")
    assert [file.path for file in list_stage3(folder)] == ["scripts/run.sh"]


def test_only_the_skill_file_of_the_folder_itself_is_left_out(tmp_path: Path) -> None:
    folder = _skill(tmp_path, {"docs/SKILL.md": b"nested\n"})
    assert [file.path for file in list_stage3(folder)] == ["docs/SKILL.md"]


def test_a_skill_file_in_lower_case_is_the_skill_and_not_a_resource(tmp_path: Path) -> None:
    folder = write_tree(tmp_path / "demo", {"skill.md": _text().encode(), "scripts/a.sh": b"x"})
    assert [file.path for file in list_stage3(folder)] == ["scripts/a.sh"]
    report = stage_report(parse_skill(folder))
    assert [file.path for file in report.stage3.files] == ["scripts/a.sh"]
    assert report.stage1 is not None


def test_the_sizes_are_the_sizes_on_disk(tmp_path: Path) -> None:
    folder = _skill(tmp_path, {"scripts/a.py": b"print(1)\n", "assets/b.bin": b"\x00" * 100})
    sizes = {file.path: file.bytes for file in list_stage3(folder)}
    assert sizes == {"assets/b.bin": 100, "scripts/a.py": 9}


def test_total_bytes_adds_up_every_resource() -> None:
    assert stage_report(parse_skill(CLEAN)).stage3.total_bytes == 12 * 3 + 32


# --- stage 3: lines and tokens -----------------------------------------------------------------


def test_text_files_have_lines_and_tokens(tmp_path: Path) -> None:
    folder = _skill(tmp_path, {"references/a.md": b"one\ntwo\nthree\n", "scripts/b.sh": b"echo"})
    files = _by_path(list_stage3(folder))
    assert (files["references/a.md"].lines, files["references/a.md"].tokens) == (3, 4)
    assert (files["scripts/b.sh"].lines, files["scripts/b.sh"].tokens) == (1, 1)


def test_an_empty_file_has_no_lines_and_no_tokens(tmp_path: Path) -> None:
    (file,) = list_stage3(_skill(tmp_path, {"assets/empty.txt": b""}))
    assert (file.bytes, file.lines, file.tokens) == (0, 0, 0)


@pytest.mark.parametrize(
    "content",
    [b"\xff\xfe\x00\x01", b"caf\xe9", b"a\x00b", b"\x89PNG\r\n\x1a\n\x00"],
    ids=["binary", "latin1", "nul", "png"],
)
def test_a_file_that_is_not_text_has_neither_lines_nor_tokens(
    tmp_path: Path, content: bytes
) -> None:
    folder = _skill(tmp_path, {"assets/x.bin": content})
    (file,) = list_stage3(folder)
    assert (file.bytes, file.lines, file.tokens) == (len(content), None, None)


def test_a_text_file_of_exactly_one_mebibyte_is_measured(tmp_path: Path) -> None:
    folder = _skill(tmp_path, {"references/big.md": b"a" * MIB})
    (file,) = list_stage3(folder)
    assert (file.bytes, file.lines, file.tokens) == (MIB, 1, MIB // 4)


def test_a_text_file_over_a_mebibyte_is_listed_but_never_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = _skill(tmp_path, {"references/huge.md": b"a" * (MIB + 1)})
    opened = count_opens(monkeypatch)
    (file,) = list_stage3(folder)
    assert (file.bytes, file.lines, file.tokens) == (MIB + 1, None, None)
    assert not [path for path in opened if path.endswith("huge.md")]


def test_a_link_to_a_folder_that_leaves_the_skill_adds_nothing_and_reads_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = _skill(tmp_path, {})
    write_tree(tmp_path / "outside", {"secret.txt": b"top secret"})
    link(folder / "scripts", "../outside")
    opened = count_opens(monkeypatch)
    assert list_stage3(folder) == ()
    assert not [path for path in opened if "secret" in path]


# --- stage 3: the read budget ------------------------------------------------------------------


def test_files_past_the_budget_are_listed_without_lines_and_the_budget_says_so(
    tmp_path: Path,
) -> None:
    folder = _skill(tmp_path, {f"references/f{n}.md": b"text\n" for n in range(4)})
    budget = ReadBudget(max_bytes=1000, max_files=2)
    files = list_stage3(folder, budget=budget)
    assert [file.lines for file in files] == [1, 1, None, None]
    assert [file.bytes for file in files] == [5, 5, 5, 5]
    assert budget.exhausted is True


def test_a_budget_that_covers_every_file_is_not_exhausted(tmp_path: Path) -> None:
    folder = _skill(tmp_path, {f"references/f{n}.md": b"text\n" for n in range(2)})
    budget = ReadBudget(max_bytes=10, max_files=2)
    assert [file.lines for file in list_stage3(folder, budget=budget)] == [1, 1]
    assert budget.exhausted is False


def test_without_a_budget_of_its_own_the_default_one_still_applies(tmp_path: Path) -> None:
    count = READ_BUDGET_FILES + 1
    folder = _skill(tmp_path, {f"references/f{n:04d}.md": b"x" for n in range(count)})
    files = list_stage3(folder)
    assert len(files) == count
    assert sum(file.lines is not None for file in files) == READ_BUDGET_FILES
    assert files[-1].lines is None


def test_the_default_budget_is_sixteen_mebibytes(tmp_path: Path) -> None:
    folder = _skill(tmp_path, {f"references/f{n:02d}.md": b"a" * MIB for n in range(17)})
    files = list_stage3(folder)
    assert READ_BUDGET_BYTES == 16 * MIB
    assert sum(file.lines is not None for file in files) == 16
    assert files[-1].lines is None


def test_one_budget_can_be_shared_by_two_listings(tmp_path: Path) -> None:
    folder = _skill(tmp_path, {f"references/f{n}.md": b"x" for n in range(3)})
    budget = ReadBudget(max_bytes=100, max_files=4)
    list_stage3(folder, budget=budget)
    assert budget.files_left == 1
    assert [file.lines for file in list_stage3(folder, budget=budget)] == [1, None, None]


# --- stage 3: a tree that is handed in ---------------------------------------------------------


def test_a_tree_that_is_given_is_the_list_of_files_and_the_folder_is_not_walked_again(
    tmp_path: Path,
) -> None:
    folder = _skill(tmp_path, {"scripts/a.sh": b"a", "scripts/b.sh": b"bb"})
    tree = SkillTree((TreeFile("SKILL.md", 1), TreeFile("scripts/b.sh", 2)), (), (), (), False)
    assert [file.path for file in list_stage3(folder, tree=tree)] == ["scripts/b.sh"]
    assert [file.path for file in list_stage3(folder)] == ["scripts/a.sh", "scripts/b.sh"]


def test_stage_report_uses_the_tree_it_is_given(tmp_path: Path) -> None:
    folder = _skill(tmp_path, {"scripts/a.sh": b"a", "scripts/b.sh": b"bb"})
    given = SkillTree((TreeFile("SKILL.md", 1), TreeFile("scripts/b.sh", 2)), (), (), (), False)
    parsed = parse_skill(folder)
    assert [file.path for file in stage_report(parsed, given).stage3.files] == ["scripts/b.sh"]
    walked = stage_report(parsed, build_tree(folder))
    assert walked == stage_report(parsed)
    assert [file.path for file in walked.stage3.files] == ["scripts/a.sh", "scripts/b.sh"]


def test_a_report_built_from_text_alone_has_no_stage_3() -> None:
    assert stage_report(_parsed(_text())).stage3.files == ()


# --- referenced --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("run scripts/a.py now", {"scripts/a.py"}),
        ("run ./scripts/a.py now", {"scripts/a.py"}),
        ("run ${CLAUDE_SKILL_DIR}/scripts/a.py now", {"scripts/a.py"}),
        ("see `references/api.md`.", {"references/api.md"}),
        ("[the api](references/api.md)", {"references/api.md"}),
        ("assets/logo.png, assets/b.svg;", {"assets/logo.png", "assets/b.svg"}),
        ("scripts/sub/deep.py", {"scripts/sub/deep.py"}),
        ("scripts/a.py and scripts/a.py", {"scripts/a.py"}),
        ("myscripts/a.py", set()),
        ("../scripts/a.py", set()),
        ("/scripts/a.py", set()),
        ("scripts\\a.py", set()),
        ("scripts/", set()),
        ("the scripts folder", set()),
        ("", set()),
    ],
)
def test_the_paths_a_body_refers_to(body: str, expected: set[str]) -> None:
    assert referenced_paths(body) == frozenset(expected)


def test_a_line_over_the_regex_limit_is_not_searched() -> None:
    reference = "scripts/x.py"
    at_limit = " " * (MAX_REGEX_LINE_CHARS - len(reference)) + reference
    over = " " * (MAX_REGEX_LINE_CHARS + 1 - len(reference)) + reference
    assert len(at_limit) == MAX_REGEX_LINE_CHARS
    assert referenced_paths(at_limit) == frozenset({reference})
    assert referenced_paths(over) == frozenset()
    assert referenced_paths(over + "\n" + reference) == frozenset({reference})


def test_a_resource_is_referenced_when_the_body_names_its_exact_path(tmp_path: Path) -> None:
    body = _text().replace("Body.", "Run `scripts/used.sh`, then read ./references/read.md.")
    folder = _skill(
        tmp_path,
        {
            "scripts/used.sh": b"x",
            "scripts/idle.sh": b"x",
            "references/read.md": b"x",
            "references/idle.md": b"x",
            "README.md": b"x",
        },
        skill_md=body,
    )
    files = stage_report(parse_skill(folder)).stage3.files
    assert {file.path: file.referenced for file in files} == {
        "README.md": False,
        "references/idle.md": False,
        "references/read.md": True,
        "scripts/idle.sh": False,
        "scripts/used.sh": True,
    }


def test_a_mention_in_the_frontmatter_is_not_a_reference(tmp_path: Path) -> None:
    text = _text(description="Runs scripts/hidden.sh when asked.")
    folder = _skill(tmp_path, {"scripts/hidden.sh": b"x"}, skill_md=text)
    (file,) = stage_report(parse_skill(folder)).stage3.files
    assert file.referenced is False


def test_a_skill_with_a_file_that_does_not_close_its_frontmatter_has_no_references(
    tmp_path: Path,
) -> None:
    folder = _skill(tmp_path, {"scripts/a.sh": b"x"}, skill_md="---\nname: a\nscripts/a.sh\n")
    report = stage_report(parse_skill(folder))
    assert report.stage2 is None
    assert [file.referenced for file in report.stage3.files] == [False]


def test_listing_alone_never_marks_a_reference(tmp_path: Path) -> None:
    body = _text().replace("Body.", "Run scripts/a.sh.")
    folder = _skill(tmp_path, {"scripts/a.sh": b"x"}, skill_md=body)
    assert [file.referenced for file in list_stage3(folder)] == [False]


def test_the_report_is_a_pure_value_of_the_skill(tmp_path: Path) -> None:
    folder = _skill(tmp_path, {"scripts/a.sh": b"x"})
    first: StageReport = stage_report(parse_skill(folder))
    assert first == stage_report(parse_skill(folder))
    assert first.to_dict() == stage_report(parse_skill(folder)).to_dict()
