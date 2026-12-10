"""read_stage1 and read_stage2: the listing fields from a prefix, and the body from a parse.

`read_stage1` reads at most 65,600 bytes of the file (the frontmatter limit plus room for the
two delimiter lines) and never looks past them; a full prefix with no closing line is reported as
a frontmatter too large to read.
"""

from pathlib import Path

import pytest

from tests.core.skillfmt.parser_helpers import (
    IS_ROOT,
    MAX_FRONTMATTER_BYTES,
    PLUG_DESCRIPTION,
    ROOT_REASON,
    SIMPLE,
    SPARSE_BYTES,
    STAGE1_READ_BYTES,
    count_reads,
    file_with_block,
    ids,
    make_skill,
    sparse_file,
)
from tests.support.paths import FIXTURES
from tests.support.trees import write_tree
from yakiire.core.skillfmt.errors import SkillIOError
from yakiire.core.skillfmt.parser import parse_skill, parse_text, read_stage1, read_stage2

# --- read_stage1 -----------------------------------------------------------------------------


def test_stage_1_of_the_plug_skill_is_its_name_and_description() -> None:
    stage1 = read_stage1(FIXTURES / "skills" / "plug-skill")
    assert (stage1.name, stage1.description) == ("plug-skill", PLUG_DESCRIPTION)
    assert (stage1.when_to_use, stage1.disable_model_invocation) == (None, False)
    assert stage1.diagnostics == ()


def test_stage_1_reads_when_to_use_and_the_invocation_switch(tmp_path: Path) -> None:
    content = (
        "---\nname: a\ndescription: d\nwhen_to_use: later\ndisable-model-invocation: yes\n---\n"
    )
    stage1 = read_stage1(make_skill(tmp_path, content))
    assert stage1.when_to_use == "later"
    assert stage1.disable_model_invocation is True


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("true", True),
        ("on", True),
        ("1", True),
        ('"YES"', True),
        ("false", False),
        ("maybe", False),
    ],
)
def test_stage_1_reads_the_switch_the_way_claude_code_does(
    tmp_path: Path, value: str, expected: bool
) -> None:
    content = f"---\nname: a\ndescription: d\ndisable-model-invocation: {value}\n---\n"
    assert read_stage1(make_skill(tmp_path, content)).disable_model_invocation is expected


def test_a_value_that_is_not_text_is_not_a_stage_1_value(tmp_path: Path) -> None:
    stage1 = read_stage1(make_skill(tmp_path, "---\nname: 5\ndescription: [a]\n---\n"))
    assert (stage1.name, stage1.description) == (None, None)
    assert stage1.diagnostics == ()


def test_a_missing_key_is_none(tmp_path: Path) -> None:
    stage1 = read_stage1(make_skill(tmp_path, "---\nname: a\n---\n"))
    assert (stage1.name, stage1.description) == ("a", None)


def test_stage_1_of_a_broken_block_has_the_diagnostic_and_no_values(tmp_path: Path) -> None:
    stage1 = read_stage1(make_skill(tmp_path, "---\nname: a\ndescription: Use when: x\n---\n"))
    assert (stage1.name, stage1.description) == (None, None)
    assert ids(stage1) == [("SK-FM-003", "yaml_syntax")]


def test_stage_1_of_a_file_without_frontmatter_has_the_diagnostic(tmp_path: Path) -> None:
    stage1 = read_stage1(make_skill(tmp_path, "# no frontmatter\n"))
    assert ids(stage1) == [("SK-FM-001", "no_opening_delimiter")]
    assert (stage1.name, stage1.description) == (None, None)


def test_stage_1_of_a_folder_without_skill_md_has_the_layout_diagnostic(tmp_path: Path) -> None:
    folder = write_tree(tmp_path / "pdf", {"notes.md": b"x"})
    assert ids(read_stage1(folder)) == [("SK-LAY-001", "missing")]


@pytest.mark.skipif(IS_ROOT, reason=ROOT_REASON)
def test_stage_1_of_an_unreadable_file_is_an_error(tmp_path: Path) -> None:
    folder = make_skill(tmp_path, SIMPLE)
    target = folder / "SKILL.md"
    target.chmod(0)
    try:
        with pytest.raises(SkillIOError):
            read_stage1(folder)
    finally:
        target.chmod(0o644)


def test_stage_1_reads_at_most_65600_bytes_of_a_50_mib_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "pdf"
    folder.mkdir()
    head = b"---\nname: pdf\ndescription: Reads PDFs.\n---\n" + b"x" * 70_000
    sparse_file(folder / "SKILL.md", head, SPARSE_BYTES)
    reads = count_reads(monkeypatch)
    stage1 = read_stage1(folder)
    assert (stage1.name, stage1.description) == ("pdf", "Reads PDFs.")
    assert stage1.diagnostics == ()
    assert 0 < sum(reads) <= STAGE1_READ_BYTES


def test_stage_1_never_looks_at_the_body(tmp_path: Path) -> None:
    head = b"---\nname: pdf\ndescription: d\n---\n" + b"x" * STAGE1_READ_BYTES
    folder = make_skill(tmp_path, head + b"\xff\xfe invalid after the prefix \x00")
    assert read_stage1(folder).diagnostics == ()
    assert ids(parse_skill(folder)) == [("SK-LAY-002", "nul_byte")]


def test_a_character_cut_in_half_by_the_prefix_is_not_a_decoding_error(tmp_path: Path) -> None:
    head = b"---\nname: pdf\ndescription: d\n---\n"
    filler = b"x" * (STAGE1_READ_BYTES - len(head) - 1)
    stage1 = read_stage1(make_skill(tmp_path, head + filler + "é tail".encode()))
    assert stage1.diagnostics == ()
    assert stage1.name == "pdf"


def test_an_unclosed_block_in_a_short_file_is_unclosed(tmp_path: Path) -> None:
    content = b"---\nname: a\n" + b"#" + b"x" * 100 + b"\n"
    assert ids(read_stage1(make_skill(tmp_path, content))) == [("SK-FM-002", "unclosed")]


def test_a_full_prefix_without_a_closing_line_is_a_frontmatter_too_large(tmp_path: Path) -> None:
    content = b"---\nname: a\n" + b"#" + b"x" * (STAGE1_READ_BYTES - 13) + b"\n"
    assert len(content) == STAGE1_READ_BYTES + 1
    assert ids(read_stage1(make_skill(tmp_path, content))) == [
        ("SK-LAY-002", "frontmatter_too_large")
    ]


def test_the_boundary_between_unclosed_and_too_large_is_the_prefix_size(tmp_path: Path) -> None:
    base = b"---\nname: a\n#"
    exact = base + b"x" * (STAGE1_READ_BYTES - len(base))
    assert len(exact) == STAGE1_READ_BYTES
    assert ids(read_stage1(make_skill(tmp_path, exact, folder="exact"))) == [
        ("SK-LAY-002", "frontmatter_too_large")
    ]
    short = exact[:-1]
    assert ids(read_stage1(make_skill(tmp_path, short, folder="short"))) == [
        ("SK-FM-002", "unclosed")
    ]


def test_a_block_over_64_kib_that_closes_inside_the_prefix_is_too_large(tmp_path: Path) -> None:
    content = file_with_block(MAX_FRONTMATTER_BYTES + 4)
    assert len(content.encode()) < STAGE1_READ_BYTES
    assert ids(read_stage1(make_skill(tmp_path, content))) == [
        ("SK-LAY-002", "frontmatter_too_large")
    ]


def test_a_block_of_exactly_64_kib_is_read(tmp_path: Path) -> None:
    stage1 = read_stage1(make_skill(tmp_path, file_with_block(MAX_FRONTMATTER_BYTES)))
    assert stage1.diagnostics == ()
    assert stage1.name == "a"


def test_nul_and_bad_utf8_in_the_prefix_are_reported(tmp_path: Path) -> None:
    nul = read_stage1(make_skill(tmp_path, b"---\nname: a\x00\n---\n", folder="nul"))
    assert ids(nul) == [("SK-LAY-002", "nul_byte")]
    bad = read_stage1(make_skill(tmp_path, b"---\nname: \xff\n---\n", folder="bad"))
    assert ids(bad) == [("SK-LAY-002", "not_utf8")]


def test_stage_1_follows_a_link_inside_the_folder_and_refuses_one_that_leaves_it(
    tmp_path: Path,
) -> None:
    inside = write_tree(tmp_path / "inside", {"real.md": SIMPLE.encode()})
    (inside / "SKILL.md").symlink_to("real.md")
    assert read_stage1(inside).name == "pdf"
    (tmp_path / "outside.md").write_text(SIMPLE, encoding="utf-8")
    leaving = tmp_path / "leaving"
    leaving.mkdir()
    (leaving / "SKILL.md").symlink_to(tmp_path / "outside.md")
    assert ids(read_stage1(leaving)) == [("SK-LAY-001", "escapes_root")]


# --- read_stage2 -----------------------------------------------------------------------------


def test_stage_2_is_the_body() -> None:
    assert read_stage2(parse_text(SIMPLE, dir_name="pdf")) == "\n# PDF\n"


@pytest.mark.parametrize("text", ["# no frontmatter\n", "---\nname: x\n", ""])
def test_stage_2_of_a_file_whose_body_cannot_be_located_is_empty(text: str) -> None:
    assert read_stage2(parse_text(text, dir_name="pdf")) == ""


def test_stage_2_of_an_empty_body_is_empty() -> None:
    assert read_stage2(parse_text("---\nname: x\n---\n", dir_name="pdf")) == ""
