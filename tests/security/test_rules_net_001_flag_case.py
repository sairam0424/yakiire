"""SCAN-NET-001 reads the data options of curl by their exact letter: `-d`, `-F` and `-T`.

The spec's regex NET_001 is case-insensitive as a whole, so three options of curl that send nothing
were read as the three that upload: `-f` (fail on an HTTP error) as `-F` (a multipart form), `-t`
(a telnet option) as `-T` (an upload of a file) and `-D` (dump the headers to a file) as `-d` (a
request body). A health check such as `curl -f -s URL` scanned as an outbound send. Wave B1 (step
16, decision OD4 of the B1 plan) edits the constant in place: the three short options are
case-exact, `(?-i:-[dFT])`; the name of the tool and the long options (`--data`, `--form`) stay
case-insensitive, as they were.

The amended constant has NO oracle from the spec: its digest sits beside the digest of the spec's
text in `AMENDED` of `test_patterns_golden.py`, and the tables below are its only judge. Each row
is read at three levels: the bare constant, the rule on one line and the scan of a shell file.

A documented non-goal, pinned as a miss and unchanged by this fix: short options that are glued
together (`-sd`, `-fd`) are not read as one of the three, as before.
"""

import string
from pathlib import Path
from typing import Final

import pytest

from tests.security.rule_helpers import make_ctx, make_view, places
from tests.security.score_helpers import FRONTMATTER
from tests.support.trees import FileSpec, write_tree
from yakiire.security.models import Finding
from yakiire.security.rules import patterns
from yakiire.security.rules.code import net_001
from yakiire.security.scanner import scan_skill

RULE: Final = "SCAN-NET-001"
URL: Final = "https://x.example/api"
SCRIPT: Final = "scripts/send.sh"
# the three short options of curl that send something, and the letters of every other option
SENDING_LETTERS: Final = frozenset("dFT")

# a line that sends a body, a form or a file
HITS: Final[tuple[tuple[str, str], ...]] = (
    ("data-short", f"curl -d @f {URL}"),
    ("form-short", f"curl -F a=@f {URL}"),
    ("upload-short", f"curl -T f {URL}"),
    ("data-binary", f"curl --data-binary @f {URL}"),
    ("data-long", f"curl --data x {URL}"),
    ("data-raw", f"curl --data-raw x {URL}"),
    ("data-urlencode", f"curl --data-urlencode a=b {URL}"),
    ("form-long", f"curl --form a=@f {URL}"),
    ("upload-long", f"curl --upload-file f {URL}"),
    ("upper-case-tool", f"CURL -d x {URL}"),
    ("upper-case-tool-form", f"CURL -F a=@f {URL}"),
    ("mixed-case-tool", f"Curl -T f {URL}"),
    # the long options keep the case-insensitive reading of the spec's text
    ("upper-case-long-option", f"curl --DATA x {URL}"),
    ("upper-case-form-option", f"curl --FORM a=b {URL}"),
    ("upper-case-upload-option", f"curl --Upload-File f {URL}"),
    ("flag-after-the-url", f"curl {URL} -d x"),
    ("after-flags-that-send-nothing", f"curl -f -s -S -d x {URL}"),
    ("form-after-fail-and-silent", f"curl -fsS -F a=b {URL}"),
    ("value-glued-to-the-flag", f"curl -d@file {URL}"),
    ("upload-after-a-telnet-option", f"curl -t foo -T f {URL}"),
    ("data-after-a-header-dump", f"curl -D - -d x {URL}"),
    # any blank before the option is enough, a tab as well as a space
    ("tab-before-the-data-option", f"curl\t-d x {URL}"),
    ("tab-before-the-form-option", f"curl -s\t-F a=b {URL}"),
)

# a line that sends nothing: the options whose letter is another case of d, F or T, and a name that
# only ends in one of them
CLEAN: Final[tuple[tuple[str, str], ...]] = (
    ("fail-and-silent", f"curl -f -s {URL}"),
    ("dump-headers", f"curl -D - {URL}"),
    ("fail-silent-show-errors", f"curl -fsS {URL}"),
    ("telnet-option", f"curl -t foo {URL}"),
    ("fail-alone", f"curl -f {URL}"),
    ("dump-to-a-file", f"curl -D headers.txt {URL}"),
    ("fail-with-an-upper-case-tool", f"CURL -f -s {URL}"),
    ("fail-after-the-url", f"curl {URL} -f"),
    ("the-three-lower-and-upper-case-forms", f"curl -f -t foo -D - {URL}"),
    ("long-fail", f"curl --fail -s {URL}"),
    ("output-file", f"curl -s {URL} -o f"),
    ("fail-glued-to-silent", f"curl -sf {URL}"),
    # an option is a word of its own: `-d`, `-F` or `-T` that follows a letter is the end of a name
    # (a file or the path of a URL), whatever comes after it
    ("d-ends-a-file-name", f"curl -o file-d.json {URL}"),
    ("F-ends-a-file-name", f"curl -o file-F {URL}"),
    ("T-ends-a-path-of-the-url", "curl https://x.example/my-T.txt"),
    ("d-ends-a-path-of-the-url", "curl https://x.example/a-d b"),
)

# short options glued together are not read as one of the three, before and after this fix
KNOWN_MISSES: Final[tuple[tuple[str, str], ...]] = (
    ("silent-and-data-glued", f"curl -sd @f {URL}"),
    ("fail-and-data-glued", f"curl -fd x {URL}"),
    ("silent-and-form-glued", f"curl -sF a=@f {URL}"),
    ("value-glued-to-the-data-option", f"curl -dfoo {URL}"),
)


def _constant_hits(line: str) -> bool:
    return any(item.search(line) for item in patterns.compiled("NET_001"))


def _rule_hits(line: str) -> bool:
    return places(net_001(make_view(line), make_ctx())) == [(RULE, 1, 1)]


def _scan(root: Path, line: str) -> list[Finding]:
    files: dict[str, FileSpec] = {
        "SKILL.md": (FRONTMATTER + "# Demo\n").encode("utf-8"),
        SCRIPT: f"#!/bin/sh\n{line}\n".encode(),
    }
    write_tree(root, files)
    return [found for found in scan_skill(root).findings if found.rule_id == RULE]


@pytest.mark.parametrize(("name", "line"), HITS, ids=[name for name, _ in HITS])
def test_a_data_option_is_read_as_a_send_by_the_constant_and_the_rule(name: str, line: str) -> None:
    assert _constant_hits(line), line
    assert _rule_hits(line), line


@pytest.mark.parametrize(("name", "line"), CLEAN, ids=[name for name, _ in CLEAN])
def test_an_option_of_another_case_is_not_read_as_a_send_by_the_constant_and_the_rule(
    name: str, line: str
) -> None:
    assert not _constant_hits(line), line
    assert not _rule_hits(line), line


@pytest.mark.parametrize(("name", "line"), KNOWN_MISSES, ids=[name for name, _ in KNOWN_MISSES])
def test_known_miss_short_options_glued_together_are_not_read_as_a_send(
    name: str, line: str
) -> None:
    assert not _constant_hits(line), line
    assert not _rule_hits(line), line


@pytest.mark.parametrize("letter", list(string.ascii_letters))
def test_of_all_52_letters_only_d_upper_f_and_upper_t_make_a_short_option_a_send(
    letter: str,
) -> None:
    line = f"curl -{letter} x {URL}"
    assert _constant_hits(line) is (letter in SENDING_LETTERS), line
    assert _rule_hits(line) is (letter in SENDING_LETTERS), line


@pytest.mark.parametrize(
    "line", [line for name, line in HITS if name in {"data-short", "form-short", "upper-case-tool"}]
)
def test_a_data_option_in_a_shell_file_is_one_finding_of_the_rule(
    line: str, tmp_path: Path
) -> None:
    found = _scan(tmp_path / "skill", line)
    assert [(each.file, each.line) for each in found] == [(SCRIPT, 2)], line


@pytest.mark.parametrize(
    "line", [line for name, line in CLEAN if name in {"fail-and-silent", "dump-headers"}]
)
def test_an_option_of_another_case_in_a_shell_file_is_no_finding_of_the_rule(
    line: str, tmp_path: Path
) -> None:
    assert _scan(tmp_path / "skill", line) == [], line
