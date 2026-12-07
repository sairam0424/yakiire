"""parse_text and the content half of parse_skill: one SKILL.md, split and loaded.

`parse_text` is the pure core. `parse_skill` reads the file through `core.safeio` and hands the
text to it. Nothing a file holds makes either of them raise: a bad file is a diagnostic. Only the
operating system refusing to read SKILL.md is an error (`SkillIOError`, exit 2).
"""

import os
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.core.skillfmt.parser_helpers import (
    IS_ROOT,
    MAX_FRONTMATTER_BYTES,
    MAX_SKILL_MD_BYTES,
    PLUG_BODY,
    PLUG_DESCRIPTION,
    ROOT_REASON,
    SIMPLE,
    count_reads,
    file_with_block,
    ids,
    make_skill,
    only,
    sparse_file,
)
from tests.core.skillfmt.yaml_spy import spy_on_yaml
from tests.support.adversarial import deep_flow_yaml, fake_os
from tests.support.paths import FIXTURES
from yakiire.core import safeio
from yakiire.core.skillfmt.errors import SkillIOError
from yakiire.core.skillfmt.parser import parse_skill, parse_text, read_stage1

# --- parse_text: the plug-skill fixture ------------------------------------------------------


def test_the_plug_skill_fixture_parses_clean() -> None:
    text = (FIXTURES / "skills" / "plug-skill" / "SKILL.md").read_text(encoding="utf-8")
    parsed = parse_text(text, dir_name="plug-skill")
    assert parsed.diagnostics == ()
    assert dict(parsed.frontmatter or {}) == {"name": "plug-skill", "description": PLUG_DESCRIPTION}
    assert (parsed.fm_first_line, parsed.fm_last_line) == (2, 3)
    assert (parsed.body, parsed.body_first_line) == (PLUG_BODY, 5)
    assert dict(parsed.key_pos).keys() == {"name", "description"}
    assert (parsed.key_pos["description"].line, parsed.key_pos["description"].col) == (3, 1)
    assert parsed.text == text
    assert (parsed.dir_name, parsed.skill_md_name) == ("plug-skill", "SKILL.md")
    assert (parsed.root, parsed.real_root) == (None, None)


def test_the_root_is_kept_when_the_caller_gives_one(tmp_path: Path) -> None:
    assert parse_text(SIMPLE, dir_name="pdf", root=tmp_path).root == tmp_path


# --- parse_text: a file without usable frontmatter -------------------------------------------


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("\ufeff---\nname: x\n---\n", "bom"),
        ("\n---\nname: x\n---\n", "leading_blank_line"),
        ("", "leading_blank_line"),
        (" ---\nname: x\n---\n", "leading_whitespace"),
        ("name: x\n---\n", "no_opening_delimiter"),
        ("# Title only\n", "no_opening_delimiter"),
    ],
)
def test_a_file_that_does_not_open_with_the_delimiter_has_no_frontmatter(
    text: str, reason: str
) -> None:
    parsed = parse_text(text, dir_name="pdf")
    diagnostic = only(parsed)
    assert (diagnostic.rule_id, diagnostic.reason) == ("SK-FM-001", reason)
    assert (diagnostic.line, diagnostic.col) == (1, 1)
    assert (parsed.frontmatter, parsed.body, parsed.body_first_line) == (None, None, None)
    assert parsed.fm_last_line is None
    assert parsed.text == text


def test_a_block_that_never_closes_is_unclosed() -> None:
    parsed = parse_text("---\nname: x\ndescription: y\n", dir_name="pdf")
    diagnostic = only(parsed)
    assert (diagnostic.rule_id, diagnostic.reason) == ("SK-FM-002", "unclosed")
    assert (diagnostic.line, diagnostic.col) == (1, 1)
    assert (parsed.frontmatter, parsed.body) == (None, None)


def test_an_empty_block_is_an_empty_mapping_not_a_failure() -> None:
    parsed = parse_text("---\n---\nbody\n", dir_name="pdf")
    assert parsed.diagnostics == ()
    assert parsed.frontmatter is not None and len(parsed.frontmatter) == 0
    assert (parsed.fm_first_line, parsed.fm_last_line) == (2, 1)
    assert (parsed.body, parsed.body_first_line) == ("body\n", 3)


def test_a_comment_only_block_is_an_empty_mapping_too() -> None:
    parsed = parse_text("---\n# nothing here\n---\nbody\n", dir_name="pdf")
    assert parsed.diagnostics == ()
    assert parsed.frontmatter is not None and len(parsed.frontmatter) == 0


@pytest.mark.parametrize("block", ["- a\n- b\n", "just a sentence\n", "42\n"])
def test_a_root_that_is_not_a_mapping_is_refused_and_the_body_is_kept(block: str) -> None:
    parsed = parse_text(f"---\n{block}---\nbody\n", dir_name="pdf")
    diagnostic = only(parsed)
    assert (diagnostic.rule_id, diagnostic.reason) == ("SK-FM-003", "not_mapping")
    assert (diagnostic.line, diagnostic.col) == (2, 1)
    assert parsed.frontmatter is None
    assert parsed.body == "body\n"


def test_the_unquoted_colon_is_reported_at_file_line_3_column_33() -> None:
    text = (
        "---\nname: pdf\ndescription: Use this skill when: the user asks about PDFs\n---\n\n# Bad\n"
    )
    parsed = parse_text(text, dir_name="pdf")
    diagnostic = only(parsed)
    assert (diagnostic.rule_id, diagnostic.reason) == ("SK-FM-003", "yaml_syntax")
    assert (diagnostic.line, diagnostic.col) == (3, 33)
    assert diagnostic.hint is not None and diagnostic.hint.startswith("quote the value")
    assert parsed.frontmatter is None
    assert parsed.body == "\n# Bad\n"
    assert (parsed.fm_last_line, parsed.body_first_line) == (3, 5)


def test_a_duplicate_key_is_reported_on_the_file_line() -> None:
    parsed = parse_text("---\nname: a\nname: b\n---\n", dir_name="pdf")
    diagnostic = only(parsed)
    assert (diagnostic.reason, diagnostic.line, diagnostic.col) == ("duplicate_key", 3, 1)


# --- parse_text: line ends, caps and hostile text --------------------------------------------


def test_crlf_gives_the_same_result_as_lf() -> None:
    crlf = parse_text(SIMPLE.replace("\n", "\r\n"), dir_name="pdf")
    lf = parse_text(SIMPLE, dir_name="pdf")
    assert crlf.text == lf.text == SIMPLE
    assert dict(crlf.frontmatter or {}) == dict(lf.frontmatter or {})
    assert (crlf.body, crlf.body_first_line) == (lf.body, lf.body_first_line)
    assert dict(crlf.key_pos) == dict(lf.key_pos)


def test_crlf_does_not_move_a_syntax_error() -> None:
    text = "---\r\nname: pdf\r\ndescription: Use when: a b\r\n---\r\n"
    diagnostic = only(parse_text(text, dir_name="pdf"))
    assert (diagnostic.line, diagnostic.col) == (3, 22)


def test_a_block_of_exactly_64_kib_is_accepted() -> None:
    parsed = parse_text(file_with_block(MAX_FRONTMATTER_BYTES), dir_name="pdf")
    assert parsed.diagnostics == ()
    assert dict(parsed.frontmatter or {}) == {"name": "a"}


def test_a_block_one_byte_over_64_kib_is_refused_but_the_body_is_located() -> None:
    parsed = parse_text(file_with_block(MAX_FRONTMATTER_BYTES + 1), dir_name="pdf")
    diagnostic = only(parsed)
    assert (diagnostic.rule_id, diagnostic.reason) == ("SK-LAY-002", "frontmatter_too_large")
    assert (diagnostic.line, diagnostic.col) == (1, 1)
    assert parsed.frontmatter is None
    assert parsed.body == "body\n"
    assert parsed.fm_last_line is not None


def test_the_64_kib_nesting_payload_inside_a_whole_file_is_refused_unparsed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The guards of test_guards, reached through the file parser: the YAML class is never built,
    and the closing line was found, so the body is still handed on."""
    calls = spy_on_yaml(monkeypatch)
    parsed = parse_text("---\n" + deep_flow_yaml() + "---\nbody\n", dir_name="pdf")
    assert ids(parsed) == [("SK-FM-003", "nesting_too_deep")]
    assert parsed.frontmatter is None
    assert parsed.body == "body\n"
    assert dict(calls) == {}


def test_a_nul_character_is_refused_and_nothing_else_is_reported() -> None:
    parsed = parse_text("---\nname: a\x00b\n---\nbody\n", dir_name="pdf")
    diagnostic = only(parsed)
    assert (diagnostic.rule_id, diagnostic.reason) == ("SK-LAY-002", "nul_byte")
    assert (parsed.text, parsed.frontmatter, parsed.body) == ("", None, None)


def test_a_lone_surrogate_is_a_syntax_error_not_a_crash() -> None:
    parsed = parse_text("---\nname: \ud800\n---\nbody\n", dir_name="pdf")
    assert ids(parsed) == [("SK-FM-003", "yaml_syntax")]


def test_parsing_twice_gives_the_same_result() -> None:
    first = parse_text(SIMPLE, dir_name="pdf")
    second = parse_text(SIMPLE, dir_name="pdf")
    assert dict(first.frontmatter or {}) == dict(second.frontmatter or {})
    assert dict(first.key_pos) == dict(second.key_pos)
    assert (first.body, first.fm_last_line) == (second.body, second.fm_last_line)


@settings(max_examples=100, deadline=None)
@given(
    text=st.one_of(
        st.text(max_size=300),
        st.text(alphabet="-\n \r:[]{}&*!#'\"ab1~\ufeff\x00", max_size=200),
    )
)
def test_no_text_makes_the_parser_raise_and_the_result_is_consistent(text: str) -> None:
    parsed = parse_text(text, dir_name="pdf")
    if parsed.frontmatter is not None:
        assert parsed.body is not None and parsed.fm_last_line is not None
    if parsed.body is None:
        assert parsed.frontmatter is None
    assert all(d.line >= 1 and d.col >= 1 for d in parsed.diagnostics)


# --- parse_skill: what the bytes hold --------------------------------------------------------


def test_a_file_of_exactly_one_mib_is_accepted(tmp_path: Path) -> None:
    head = "---\nname: pdf\ndescription: d\n---\n"
    content = head + "x" * (MAX_SKILL_MD_BYTES - len(head))
    parsed = parse_skill(make_skill(tmp_path, content))
    assert parsed.diagnostics == ()
    assert parsed.body is not None and len(parsed.body) == MAX_SKILL_MD_BYTES - len(head)


def test_a_file_one_byte_over_a_mib_is_refused_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = make_skill(tmp_path, b"x" * (MAX_SKILL_MD_BYTES + 1))
    reads = count_reads(monkeypatch)
    parsed = parse_skill(folder)
    diagnostic = only(parsed)
    assert (diagnostic.rule_id, diagnostic.reason) == ("SK-LAY-002", "file_too_large")
    assert (parsed.text, parsed.frontmatter, parsed.body) == ("", None, None)
    assert reads == []


def test_a_huge_sparse_file_is_refused_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "pdf"
    folder.mkdir()
    sparse_file(folder / "SKILL.md", b"---\nname: pdf\n---\n", 20 * 1024 * 1024 * 1024)
    reads = count_reads(monkeypatch)
    assert ids(parse_skill(folder)) == [("SK-LAY-002", "file_too_large")]
    assert reads == []


def test_bytes_that_are_not_utf8_are_refused(tmp_path: Path) -> None:
    parsed = parse_skill(make_skill(tmp_path, b"---\nname: \xff\xfe\n---\nbody\n"))
    assert ids(parsed) == [("SK-LAY-002", "not_utf8")]
    assert (parsed.text, parsed.frontmatter, parsed.body) == ("", None, None)


def test_a_nul_byte_is_reported_before_bad_utf8(tmp_path: Path) -> None:
    assert ids(parse_skill(make_skill(tmp_path, b"---\nname: a\x00\xff\n---\n"))) == [
        ("SK-LAY-002", "nul_byte")
    ]


def test_a_byte_order_mark_is_not_skipped(tmp_path: Path) -> None:
    parsed = parse_skill(make_skill(tmp_path, b"\xef\xbb\xbf" + SIMPLE.encode()))
    assert ids(parsed) == [("SK-FM-001", "bom")]


def test_crlf_in_a_file_gives_the_same_result_as_lf(tmp_path: Path) -> None:
    crlf = parse_skill(make_skill(tmp_path, SIMPLE.replace("\n", "\r\n"), folder="a"))
    lf = parse_skill(make_skill(tmp_path, SIMPLE, folder="b"))
    assert crlf.text == lf.text == SIMPLE
    assert dict(crlf.frontmatter or {}) == dict(lf.frontmatter or {})
    assert (crlf.body, crlf.fm_last_line) == (lf.body, lf.fm_last_line)


# --- parse_skill: the operating system says no -----------------------------------------------


@pytest.mark.skipif(IS_ROOT, reason=ROOT_REASON)
def test_an_unreadable_skill_md_is_an_error_naming_the_path(tmp_path: Path) -> None:
    folder = make_skill(tmp_path, SIMPLE)
    target = folder / "SKILL.md"
    target.chmod(0)
    try:
        with pytest.raises(SkillIOError) as caught:
            parse_skill(folder)
    finally:
        target.chmod(0o644)
    assert caught.value.exit_code == 2
    assert str(target) in str(caught.value)


@pytest.mark.skipif(IS_ROOT, reason=ROOT_REASON)
@pytest.mark.parametrize("reader", [parse_skill, read_stage1])
def test_the_error_names_the_file_as_the_folder_lists_it(
    tmp_path: Path, reader: Callable[[Path], object]
) -> None:
    folder = make_skill(tmp_path, SIMPLE, name="skill.md")
    target = folder / "skill.md"
    target.chmod(0)
    try:
        with pytest.raises(SkillIOError) as caught:
            reader(folder)
    finally:
        target.chmod(0o644)
    assert str(target) in str(caught.value)


@pytest.mark.skipif(IS_ROOT, reason=ROOT_REASON)
def test_the_path_in_the_error_is_escaped(tmp_path: Path) -> None:
    folder = make_skill(tmp_path, SIMPLE, folder="bad\x1b[2Jname")
    target = folder / "SKILL.md"
    target.chmod(0)
    try:
        with pytest.raises(SkillIOError) as caught:
            parse_skill(folder)
    finally:
        target.chmod(0o644)
    assert "\x1b" not in str(caught.value)
    assert "\\x1b" in str(caught.value)


@pytest.mark.skipif(IS_ROOT, reason=ROOT_REASON)
def test_an_unreadable_folder_is_an_error(tmp_path: Path) -> None:
    folder = make_skill(tmp_path, SIMPLE)
    folder.chmod(0)
    try:
        with pytest.raises(SkillIOError):
            parse_skill(folder)
    finally:
        folder.chmod(0o755)


def test_a_folder_that_does_not_exist_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(SkillIOError):
        parse_skill(tmp_path / "missing")


def test_a_path_that_is_a_file_is_an_error(tmp_path: Path) -> None:
    target = tmp_path / "plain"
    target.write_text("x", encoding="utf-8")
    with pytest.raises(SkillIOError):
        parse_skill(target)


def test_a_file_that_is_not_regular_by_the_time_it_is_opened_is_reported_not_raised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The file was swapped for a pipe between the listing and the open."""
    folder = make_skill(tmp_path, SIMPLE)
    real_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        fifo_mode = (info.st_mode & 0o7777) | 0o010000
        return os.stat_result((fifo_mode, *tuple(info)[1:]))

    monkeypatch.setattr(safeio, "os", fake_os(fstat=fstat))
    assert ids(parse_skill(folder)) == [("SK-LAY-001", "not_regular_file")]


def test_a_file_that_changes_while_it_is_read_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = make_skill(tmp_path, SIMPLE)
    target = folder / "SKILL.md"
    real_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        target.write_bytes(b"x" * 5000)
        return info

    monkeypatch.setattr(safeio, "os", fake_os(fstat=fstat))
    with pytest.raises(SkillIOError) as caught:
        parse_skill(folder)
    assert "changed while it was being read" in str(caught.value)


_LOADERS: Final[tuple[Callable[[Path], object], ...]] = (parse_skill, read_stage1)


@pytest.mark.parametrize("loader", _LOADERS)
def test_every_reader_reports_a_missing_folder_as_an_error(
    tmp_path: Path, loader: Callable[[Path], object]
) -> None:
    with pytest.raises(SkillIOError):
        loader(tmp_path / "absent")
