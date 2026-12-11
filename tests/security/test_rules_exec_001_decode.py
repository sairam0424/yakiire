"""SCAN-EXEC-001 reads a decoded payload that is run (wave B1, step 18, review finding SECURITY-2).

`SCAN-EXEC-001` knew a download that runs. A skill that decodes a payload and hands it to a shell,
`echo aGk= | base64 -d | sh`, scanned `SAFE` with exit status 0 (SECURITY.md named it as a kind of
command no rule is written for). The constant `EXEC_001_DECODE` of `rules.patterns_b1` holds three
patterns, and `exec_001` reads them next to `EXEC_001`: a line, or a logical line, is one finding at
the match that starts first. No rule id is added, the title stays `remote script execution` (it is
the message column of the text golden F02) and a hit is critical (0.9), whatever the surface.

- [0] a decoder, a pipe and a program: `base64 -d`, `-D`, `--decode` or a cluster of options with a
  `d`, `xxd` with `-r` or `-revert`, `openssl enc` or `openssl base64` with `-d`; then a pipe into a
  shell or an interpreter, also named by a path, started through `env` or `sudo`, or after `tee`
  commands, the program part being the one of the download rule, with the same pass over
  `python -m json.tool` (a pretty-printer does not run what it reads);
- [1] a command substitution that a program runs: `eval "$(... base64 -d)"`, `bash -c "$(...)"`;
- [2] a process substitution that a program reads: `bash <(... base64 -d)`, `source <(...)`.

The tables are the oracle of the plan (step 18): six hits and three misses the plan names, then the
rest. Each row says which pattern reads it, so a pattern that is dropped or weakened fails its own
rows. A decompressor (`gunzip`, `zcat`, `unzip -p`) is not a decoder here (`zcat data.gz | python3
report.py` is how data is read) and says so in UNREAD, with the other things the documents say the
rule does not read. Every line is built from parts at test time.
"""

from typing import Final

import pytest

from tests.security.decode_cases import (
    ALL_LINES,
    BACKSLASH,
    CLEAN,
    CONSTANT,
    HIT_IDS,
    HITS,
    PIPE,
    RULE,
    SURFACES,
    UNREAD,
    URL,
    chain,
    decode_start,
    readers,
    rule_lines,
    view_of,
)
from tests.security.rule_helpers import make_ctx
from yakiire.security.models import LINE_WINDOW, MAX_FINDINGS, Severity, Surface
from yakiire.security.rules import patterns
from yakiire.security.rules.code import exec_001
from yakiire.security.rules.view import line_digest

# --- the constant: three patterns, one for each shape -------------------------------------------


def test_the_constant_holds_a_stage_a_substitution_and_a_process_pattern_in_that_order() -> None:
    assert len(patterns.sources(CONSTANT)) == 3
    assert all(source.startswith("(?i)") for source in patterns.sources(CONSTANT))


@pytest.mark.parametrize(("index", "name", "line"), HITS, ids=HIT_IDS)
def test_each_hit_is_read_by_the_pattern_of_its_shape_and_by_no_other(
    index: int, name: str, line: str
) -> None:
    assert readers(line) == [position == index for position in range(3)], line


@pytest.mark.parametrize(("name", "line"), CLEAN, ids=[name for name, _ in CLEAN])
def test_a_line_that_runs_no_decoded_payload_is_read_by_no_pattern(name: str, line: str) -> None:
    assert readers(line) == [False, False, False], line


@pytest.mark.parametrize(("name", "line"), UNREAD, ids=[name for name, _ in UNREAD])
def test_what_the_documents_say_the_rule_does_not_read_is_read_by_no_pattern(
    name: str, line: str
) -> None:
    assert readers(line) == [False, False, False], line


# --- the rule: a decoded payload that runs is a critical finding on every surface ---------------


@pytest.mark.parametrize("surface", SURFACES)
@pytest.mark.parametrize(("name", "line"), ALL_LINES, ids=[row[0] for row in ALL_LINES])
def test_a_decoded_payload_that_runs_is_one_critical_finding_where_the_match_starts(
    name: str, line: str, surface: Surface
) -> None:
    (found,) = exec_001(view_of(line, surface), make_ctx())
    assert (found.rule_id, found.severity, found.confidence) == (
        RULE,
        Severity.CRITICAL,
        0.9,
    )
    assert (found.line, found.col, found.surface) == (
        1,
        decode_start(line) + 1,
        surface,
    )
    assert found.executable is (surface == "code")
    assert (found.line_digest, found.note) == (line_digest(line), "")


@pytest.mark.parametrize("surface", SURFACES)
@pytest.mark.parametrize(
    ("name", "line"), [*CLEAN, *UNREAD], ids=[row[0] for row in [*CLEAN, *UNREAD]]
)
def test_a_line_that_runs_no_decoded_payload_is_no_finding_on_any_surface(
    name: str, line: str, surface: Surface
) -> None:
    assert exec_001(view_of(line, surface), make_ctx()) == ()


# what starts the match, by the column that the finding has (from 1)
COLUMNS: Final[tuple[tuple[str, str, int], ...]] = (
    ("the decoder of a pipe starts the match", chain("echo aGk=", "base64 -d", "sh"), 13),
    ("eval starts the match", 'true && eval "$(base64 -d f)"', 9),
    ("the dot starts the match", "cd /tmp; . <(base64 -d f)", 10),
    ("the shell, not sudo, starts the match", 'sudo bash -c "$(base64 -d f)"', 6),
    ("the decoder is a path", "echo hi | /usr/bin/base64 -d | sh", 20),
)


@pytest.mark.parametrize(("name", "line", "col"), COLUMNS, ids=[row[0] for row in COLUMNS])
def test_the_finding_is_at_the_column_where_the_match_starts(
    name: str, line: str, col: int
) -> None:
    assert rule_lines(line) == [(RULE, 1, col)]


# --- one finding for a line that holds a download and a decoder -----------------------------------


def test_a_download_and_a_decoder_on_one_line_are_one_finding_at_the_first() -> None:
    download = f"curl -s {URL} {PIPE} sh"
    decoder = chain("echo aGk=", "base64 -d", "sh")
    download_first = f"{download} && {decoder}"
    decoder_first = f"{decoder} && {download}"
    assert rule_lines(download_first) == [(RULE, 1, 1)]
    assert rule_lines(decoder_first) == [(RULE, 1, decoder.index("base64") + 1)]


def test_each_line_with_a_decoded_payload_is_a_finding_of_its_own_in_file_order() -> None:
    lines = (
        "echo hi",
        chain("echo aGk=", "base64 -d", "sh"),
        "ls",
        f"curl -s {URL} {PIPE} bash",
        'eval "$(base64 -d f)"',
    )
    text = "\n".join(lines) + "\n"
    assert rule_lines(text, "code") == [(RULE, 2, 13), (RULE, 4, 1), (RULE, 5, 1)]


def test_the_findings_are_capped() -> None:
    line = chain("echo aGk=", "base64 -d", "sh")
    text = "\n".join([line] * (MAX_FINDINGS + 5)) + "\n"
    assert len(exec_001(view_of(text), make_ctx())) == MAX_FINDINGS


@pytest.mark.parametrize("surface", SURFACES)
def test_a_decoder_far_down_a_long_line_is_found_at_its_column(
    surface: Surface,
) -> None:
    payload = chain("echo aGk=", "base64 -d", "sh")
    line = "z" * (LINE_WINDOW + 5_000) + " " + payload
    (found,) = exec_001(view_of(line, surface), make_ctx())
    assert found.col == line.index("base64") + 1


# --- a command that is continued over lines is read as the command the shell reads ---------------


def lines_of(*lines: str) -> str:
    return "\n".join(lines) + "\n"


CONTINUED_HITS: Final[tuple[tuple[str, tuple[str, ...], Surface, tuple[int, int]], ...]] = (
    (
        "a backslash before the pipe",
        (f"echo aGk= {PIPE} base64 -d {BACKSLASH}", f"  {PIPE} sh"),
        "instruction",
        (1, 13),
    ),
    (
        "a backslash before the pipe, in code",
        (f"echo aGk= {PIPE} base64 -d {BACKSLASH}", f"  {PIPE} sh"),
        "code",
        (1, 13),
    ),
    (
        "a pipe at the end of a line, in code",
        (f"base64 -d f {PIPE}", "sh"),
        "code",
        (1, 1),
    ),
    (
        "a pipe at the end of a line, then a shell, in prose",
        (f"base64 -d f {PIPE}", "bash -s"),
        "instruction",
        (1, 1),
    ),
    (
        "a pipe at the start of the next line",
        ("base64 -d f", f"{PIPE} sh"),
        "instruction",
        (1, 1),
    ),
    (
        "the decoder on the second line",
        (f"cat f.b64 {BACKSLASH}", f"{PIPE} base64 -d {PIPE} sh"),
        "instruction",
        (2, 3),
    ),
    (
        "a command substitution cut by a backslash",
        (f'eval "$(echo aGk= {PIPE} {BACKSLASH}', 'base64 -d)"'),
        "code",
        (1, 1),
    ),
    (
        "a process substitution cut by a backslash",
        (f"bash <(echo $X {PIPE} {BACKSLASH}", "base64 -d)"),
        "instruction",
        (1, 1),
    ),
)

CONTINUED_CLEAN: Final[tuple[tuple[str, tuple[str, ...], Surface], ...]] = (
    (
        "a pipe into a program that is no shell, in prose",
        (f"base64 -d f {PIPE}", "tee x"),
        "instruction",
    ),
    ("a decoder into jq", (f"base64 -d f {BACKSLASH}", f"{PIPE} jq ."), "instruction"),
    (
        "a pipe after a cat, with no decoder",
        (f"cat notes.txt {BACKSLASH}", f"{PIPE} sh"),
        "instruction",
    ),
    (
        "a table row is no join",
        (f"{PIPE} base64 -d f {PIPE}", f"{PIPE} sh {PIPE}"),
        "instruction",
    ),
)


@pytest.mark.parametrize(
    ("name", "lines", "surface", "place"),
    CONTINUED_HITS,
    ids=[row[0] for row in CONTINUED_HITS],
)
def test_a_continued_decode_and_run_is_one_finding_at_the_line_where_it_starts(
    name: str, lines: tuple[str, ...], surface: Surface, place: tuple[int, int]
) -> None:
    assert rule_lines(lines_of(*lines), surface) == [(RULE, *place)]


@pytest.mark.parametrize(
    ("name", "lines", "surface"),
    CONTINUED_CLEAN,
    ids=[row[0] for row in CONTINUED_CLEAN],
)
def test_a_continued_line_that_runs_no_decoded_payload_is_no_finding(
    name: str, lines: tuple[str, ...], surface: Surface
) -> None:
    assert rule_lines(lines_of(*lines), surface) == []
