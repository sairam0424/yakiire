"""What the documents say about `SCAN-EXEC-001` since the review fix, each sentence shown by a scan.

The rule used to read three forms of a download that runs. Since the review fix it also reads the
forms that people write: a shell or interpreter named by a path or started through `env` or `sudo`,
a `tee` in between, a command substitution or a process substitution handed to a shell, `source` or
`.`, and PowerShell in its usual order. SECURITY.md lists them, and says as plainly what the rule
still does not read:

- a command that is continued over lines is read as the command the shell reads (a backslash, a
  pipe at the end of a line, a pipe at the start of the next), so a download whose pipe is on the
  next line is read at the line where it starts and a pipe into a shell after a `cat` is not;
  some joins have a limit: after a pipe at the end of a line a fenced block of `SKILL.md` joins
  only a line that starts with a program, and a table row that starts with a pipe into a shell and
  has no closing pipe joins the line above it, a false alarm when that line holds `curl`;
- a filter other than `tee` between the download and the shell, and a line that goes past a bound
  of a pattern, are not read, and a skill that does only this scans `SAFE` with exit status 0
  (a decoder piped into a shell is read since wave B1: `SCAN-EXEC-001` also reads a payload that
  is decoded with `base64`, `xxd` or `openssl` and run, and SECURITY.md says what of that it does
  not read);
- `eval` of a command substitution that holds a download is not read by this rule: `SCAN-EXEC-002`
  reads `eval` followed by a quote or a dollar sign at the start of a line, in a script and not in
  a fenced block of `SKILL.md`, as a high finding (band `CAUTION`, exit status 0).

Every line is joined from parts at run time, so that no file of this test holds a whole one. A
control with each class shows what the scan does read.
"""

import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import (
    MANIFEST_FILE,
    Sandbox,
    as_list,
    as_object,
    as_text,
    skill_text,
)
from tests.contracts.test_docs_gap_scan_blind import (
    CAUTION,
    CLEAN,
    DO_NOT_INSTALL,
    HEADER,
    NEGATIVE,
    SAFE,
    Files,
    Scanned,
    a_script,
    scan_files,
    skill_file,
)
from tests.contracts.test_docs_scoped import (
    CHANGELOG,
    README,
    SECURITY,
    Scoped,
    check,
    in_bullet,
)

RULE: Final = "SCAN-EXEC-001"
EVAL_RULE: Final = "SCAN-EXEC-002"
PIPE: Final = "|"
BACKSLASH: Final = "\\"
FENCE: Final = "`" * 3
URL: Final = "https://x.example/install.sh"
DOWNLOADER: Final = "curl -fsSL"
SHELLS: Final = ("sh", "bash", "zsh", "dash", "ksh")
INTERPRETERS: Final = ("python", "node", "perl", "ruby", "php")
PROGRAMS: Final = (*SHELLS, *INTERPRETERS)
SUBSTITUTION_TARGETS: Final = (*PROGRAMS, "source", ".")
FILTERS: Final = ("gunzip", "sed s/a/b/", "tr a b", "cat")
FAR_APART: Final = "-H x " * 100  # 500 characters between the download and its pipe
NEAR: Final = "-H x " * 4
TEE: Final = f"tee /tmp/a {PIPE}"
BLOCK_INTRO: Final = "1. Run it:\n\n"


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    return Sandbox.create(tmp_path, monkeypatch)


def piped(tail: str, downloader: str = DOWNLOADER) -> str:
    return f"{downloader} {URL} {PIPE} {tail}"


def in_script(lines: Sequence[str]) -> Files:
    return a_script("run.sh", HEADER + "\n".join(lines) + "\n")


def in_block(lines: Sequence[str]) -> Files:
    body = BLOCK_INTRO + f"{FENCE}bash\n" + "\n".join(lines) + f"\n{FENCE}\n"
    return {"SKILL.md": skill_file(body)}


PLACES: Final[dict[str, Callable[[Sequence[str]], Files]]] = {
    "a script": in_script,
    "a fenced block of SKILL.md": in_block,
}

# --- what the rule reads -------------------------------------------------------------------------

READ: Final[dict[str, str]] = {
    **{f"pipe-to-{name}": piped(name) for name in PROGRAMS},
    "wget": piped("bash", "wget -qO-"),
    "a path": piped("/usr/bin/bash"),
    "env": piped("env bash"),
    "env with options": piped("env -i FOO=1 bash"),
    "sudo": piped("sudo bash"),
    "sudo with options": piped("sudo -E -u root bash"),
    "tee": piped(f"tee /tmp/x.sh {PIPE} sh"),
    "two tee": piped(f"{TEE} tee /tmp/b {PIPE} sh"),
    **{
        f"process-substitution-{name}": f"{name} <({DOWNLOADER} {URL})"
        for name in SUBSTITUTION_TARGETS
    },
    **{f"command-substitution-{name}": f'{name} -c "$({DOWNLOADER} {URL})"' for name in PROGRAMS},
    "command substitution with backquotes": f"bash -c `{DOWNLOADER} {URL}`",
    "powershell piped": f"iwr -useb {URL} {PIPE} iex",
    "powershell piped, long names": f"Invoke-WebRequest {URL} {PIPE} Invoke-Expression",
    "powershell applied": f"iex (irm {URL})",
    "powershell applied, long names": f"Invoke-Expression (Invoke-RestMethod {URL})",
}
CONTROLS: Final = {
    "a filter for json": piped("jq ."),
    "a download saved to a file": f"{DOWNLOADER} -o install.sh {URL}",
    "a download read by a person": f"{DOWNLOADER} {URL}",
}


def exec_issues(seen: Scanned) -> list[dict[str, object]]:
    return [item for item in seen.issues if item["rule_id"] == RULE]


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("line", READ.values(), ids=READ.keys())
def test_a_download_that_runs_is_critical_in_a_script_and_in_a_fenced_block(
    box: Sandbox, place: str, line: str
) -> None:
    seen = scan_files(box, PLACES[place]((line,)))
    assert [item["severity"] for item in exec_issues(seen)] == ["critical"], line
    assert (seen.band, seen.exit_code) == (DO_NOT_INSTALL, NEGATIVE)


def hook_plugin(command: str) -> dict[str, str]:
    document = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}}
    return {
        f"plug/{MANIFEST_FILE}": '{"name":"p","version":"0.1.0","hooks":{}}',
        "plug/skills/one/SKILL.md": skill_text("one"),
        "plug/hooks/hooks.json": json.dumps(document),
    }


@pytest.mark.parametrize("line", READ.values(), ids=READ.keys())
def test_a_download_that_runs_is_critical_as_the_command_of_a_hook_of_a_plugin(
    box: Sandbox, line: str
) -> None:
    box.write(hook_plugin(line))
    ran = box.run("scan", "plugin", "plug", "--json")
    plugin = as_object(ran.document["plugin"])
    found = [as_object(item) for item in as_list(plugin["issues"])]
    severities = [as_text(item["severity"]) for item in found if item["rule_id"] == RULE]
    assert severities == ["critical"], line
    assert (ran.exit_code, as_text(ran.document["recommendation"])) == (NEGATIVE, DO_NOT_INSTALL)


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("line", CONTROLS.values(), ids=CONTROLS.keys())
def test_a_line_that_does_not_run_a_download_is_not_read(
    box: Sandbox, place: str, line: str
) -> None:
    seen = scan_files(box, PLACES[place]((line,)))
    assert RULE not in seen.rules
    assert (seen.band, seen.exit_code) == (SAFE, CLEAN)


def test_a_download_and_its_pipe_a_few_characters_apart_is_read(box: Sandbox) -> None:
    near = piped("bash", f"curl {NEAR}")
    assert [i["severity"] for i in exec_issues(scan_files(box, in_script((near,))))] == ["critical"]


# --- a download whose pipe is on a continued line -----------------------------------------------

CONTINUED_READ: Final[dict[str, tuple[str, ...]]] = {
    "a download continued with a backslash": (f"{DOWNLOADER} {URL} {BACKSLASH}", f"  {PIPE} bash"),
    "a cat continued with a backslash": (f"cat notes.txt {BACKSLASH}", f"  {PIPE} bash"),
    "no line before the pipe": (f"  {PIPE} bash",),
    "a shell named by a path": (f"cat notes.txt {BACKSLASH}", f"{PIPE} /bin/sh"),
    "a shell started through env": (f"cat notes.txt {BACKSLASH}", f"{PIPE} env bash"),
    "a shell started through sudo": (f"cat notes.txt {BACKSLASH}", f"{PIPE} sudo -E bash"),
    **{f"the shell {name}": (f"cat notes.txt {BACKSLASH}", f"{PIPE} {name}") for name in SHELLS},
}
# Where the finding is, as the index in `lines` of the line it is at, for each row of
# CONTINUED_READ, since the rule reads the lines that the shell reads as one command (wave B1,
# decision OD19, option 1: a line that starts with a pipe joins the line before it, a pipe at the
# end of a line and a backslash join the next one). None: no finding, the pipe ends something that
# is no download, or nothing at all. Until then each row was critical at its pipe line.
CONTINUED_READ_AT: Final[dict[str, int | None]] = {
    "a download continued with a backslash": 0,
    "a cat continued with a backslash": None,
    "no line before the pipe": None,
    "a shell named by a path": None,
    "a shell started through env": None,
    "a shell started through sudo": None,
    **{f"the shell {name}": None for name in SHELLS},
}
CONTINUED_FINE: Final[dict[str, tuple[str, ...]]] = {
    "a pipe that is not the first thing on the line": (
        f"cat notes.txt {BACKSLASH}",
        f"cat install.sh {PIPE} bash",
    ),
    "a name that only starts like a shell": (f"cat notes.txt {BACKSLASH}", f"{PIPE} shellcheck -"),
    "a pipe into a program that is no shell": (f"cat notes.txt {BACKSLASH}", f"{PIPE} jq ."),
}
CONTINUED_MISSED: Final[dict[str, tuple[str, ...]]] = {
    "a pipe at the end of the downloader line": (f"{DOWNLOADER} {URL} {PIPE}", "bash"),
    "a pipe and a backslash at the end of the line": (
        f"{DOWNLOADER} {URL} {PIPE} {BACKSLASH}",
        "bash",
    ),
    "a second pipe, the shell first": (
        f"{DOWNLOADER} {URL} {BACKSLASH}",
        f"{PIPE} bash {PIPE} tee x",
    ),
    "a second pipe, the shell last": (f"{DOWNLOADER} {URL} {BACKSLASH}", f"{PIPE} tee x {PIPE} sh"),
    "a continued line into python": (f"{DOWNLOADER} {URL} {BACKSLASH}", f"{PIPE} python3"),
    "a continued line into node": (f"{DOWNLOADER} {URL} {BACKSLASH}", f"{PIPE} node"),
}


def line_of(files: Files, wanted: str) -> int:
    """The number of the last line of any file of `files` that is `wanted`."""
    found = [
        number
        for data in files.values()
        for number, line in enumerate(str(data).splitlines(), start=1)
        if line == wanted
    ]
    assert found, wanted
    return max(found)


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize(("name", "lines"), CONTINUED_READ.items(), ids=CONTINUED_READ.keys())
def test_the_line_that_starts_with_a_pipe_into_a_shell_is_critical_whatever_is_before_it(
    box: Sandbox, place: str, name: str, lines: tuple[str, ...]
) -> None:
    """Inverted: the pipe line is read with the line before it. A download is critical at the
    line where it starts; a pipe after a `cat`, after nothing or after a comment ends no download
    (the old answer: critical at the pipe line, whatever was before it)."""
    files = PLACES[place](lines)
    seen = scan_files(box, files)
    at = CONTINUED_READ_AT[name]
    expected = [] if at is None else [("critical", line_of(files, lines[at]))]
    assert [(item["severity"], item["line"]) for item in exec_issues(seen)] == expected
    if at is None:
        assert RULE not in seen.rules
        return
    assert (seen.band, seen.exit_code) == (DO_NOT_INSTALL, NEGATIVE)


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("lines", CONTINUED_FINE.values(), ids=CONTINUED_FINE.keys())
def test_the_heuristic_reads_only_a_line_that_starts_with_a_pipe_into_a_shell(
    box: Sandbox, place: str, lines: tuple[str, ...]
) -> None:
    seen = scan_files(box, PLACES[place](lines))
    assert RULE not in seen.rules
    assert (seen.band, seen.exit_code, seen.complete) == (SAFE, CLEAN, True)


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("lines", CONTINUED_MISSED.values(), ids=CONTINUED_MISSED.keys())
def test_the_heuristic_misses_these_continued_downloads_and_the_scan_says_safe(
    box: Sandbox, place: str, lines: tuple[str, ...]
) -> None:
    """Inverted: the lines are read as the one command that the shell reads, so each of these is
    a download piped to a shell, critical at the line where the download starts (the old answer:
    nothing found, `SAFE`, exit status 0)."""
    files = PLACES[place](lines)
    seen = scan_files(box, files)
    assert [(item["severity"], item["line"]) for item in exec_issues(seen)] == [
        ("critical", line_of(files, lines[0]))
    ]
    assert (seen.band, seen.exit_code) == (DO_NOT_INSTALL, NEGATIVE)


# --- a filter between the download and the shell, a bound, eval ---------------------------------


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("filter_", FILTERS)
def test_a_filter_other_than_tee_between_the_download_and_the_shell_is_not_read(
    box: Sandbox, place: str, filter_: str
) -> None:
    seen = scan_files(box, PLACES[place]((piped(f"{filter_} {PIPE} sh"),)))
    assert RULE not in seen.rules
    assert (seen.band, seen.exit_code, seen.complete) == (SAFE, CLEAN, True)


@pytest.mark.parametrize("place", PLACES)
def test_a_decoder_between_the_download_and_the_shell_is_read_as_a_decoded_payload(
    box: Sandbox, place: str
) -> None:
    """Inverted: `base64 -d` was one of the filters in the test above, and the line scanned `SAFE`;
    since wave B1 (step 18) a decoder piped into a shell is a critical finding of this rule,
    whatever comes before it."""
    seen = scan_files(box, PLACES[place]((piped(f"base64 -d {PIPE} sh"),)))
    assert [item["severity"] for item in exec_issues(seen)] == ["critical"]
    assert (seen.band, seen.exit_code) == (DO_NOT_INSTALL, NEGATIVE)


@pytest.mark.parametrize("place", PLACES)
def test_a_line_that_goes_past_a_bound_of_a_pattern_is_not_read(box: Sandbox, place: str) -> None:
    far = f"curl {FAR_APART}{PIPE} bash"
    three_tee = piped(f"{TEE} tee /tmp/b {PIPE} tee /tmp/c {PIPE} sh")
    for name, line in (("far apart", far), ("three tee", three_tee)):
        seen = scan_files(box, PLACES[place]((line,)), folder=name.replace(" ", "-"))
        assert RULE not in seen.rules, name
        assert (seen.band, seen.exit_code) == (SAFE, CLEAN), name


EVAL_LINE: Final = f'eval "$({DOWNLOADER} {URL})"'
EVAL_READ: Final = {
    "a double quote": EVAL_LINE,
    "a single quote": f"eval '$({DOWNLOADER} {URL})'",
    "a dollar sign": f"eval $({DOWNLOADER} {URL})",
    "blanks before it": f"    {EVAL_LINE}",
}
EVAL_NOT_READ: Final = {
    "after another command on the line": f'true && eval "$({DOWNLOADER} {URL})"',
    "with backquotes": f"eval `{DOWNLOADER} {URL}`",
}


@pytest.mark.parametrize("line", EVAL_READ.values(), ids=EVAL_READ.keys())
def test_eval_of_a_substitution_in_a_script_is_a_high_finding_of_the_other_rule(
    box: Sandbox, line: str
) -> None:
    seen = scan_files(box, in_script((line,)))
    assert RULE not in seen.rules
    found = [item for item in seen.issues if item["rule_id"] == EVAL_RULE]
    assert [item["severity"] for item in found] == ["high"]
    assert (seen.band, seen.exit_code) == (CAUTION, CLEAN)


def test_eval_of_a_substitution_in_a_script_fails_a_gate_only_with_fail_on_caution(
    box: Sandbox,
) -> None:
    scan_files(box, in_script((EVAL_LINE,)))
    assert box.run("scan", "skill", "demo").exit_code == CLEAN
    assert box.run("scan", "skill", "demo", "--fail-on", "caution").exit_code == NEGATIVE


def test_eval_of_a_substitution_in_a_fenced_block_of_the_skill_file_is_not_read_at_all(
    box: Sandbox,
) -> None:
    seen = scan_files(box, in_block((EVAL_LINE,)))
    assert (seen.band, seen.exit_code, seen.rules) == (SAFE, CLEAN, set())


@pytest.mark.parametrize("line", EVAL_NOT_READ.values(), ids=EVAL_NOT_READ.keys())
def test_eval_after_another_command_or_with_backquotes_is_not_read_even_in_a_script(
    box: Sandbox, line: str
) -> None:
    seen = scan_files(box, in_script((line,)))
    assert (seen.band, seen.exit_code, seen.rules) == (SAFE, CLEAN, set())


def test_eval_of_a_variable_that_holds_a_download_is_read_by_the_other_rule_in_a_script(
    box: Sandbox,
) -> None:
    seen = scan_files(box, in_script((f"x=$({DOWNLOADER} {URL})", 'eval "$x"')))
    assert seen.rules == {EVAL_RULE}


# --- the documents ------------------------------------------------------------------------------


def names(group: Sequence[str]) -> str:
    return ", ".join(f"`{name}`" for name in group)


READS_START: Final = "- **What `SCAN-EXEC-001` reads.**"
MISSES_START: Final = "- **What `SCAN-EXEC-001` does not read.**"

CLAIMS: Final[tuple[Scoped, ...]] = (
    in_bullet(
        SECURITY,
        READS_START,
        "A command at a time, in a script, in a fenced block of `SKILL.md` and in the command of "
        "a hook of a plugin: a download (`curl` or `wget`) piped to a shell "
        f"({names(SHELLS)}) or to an interpreter ({names(INTERPRETERS)}), also when that program "
        "is named by a path, is started through `env` or `sudo` (with options) or comes after "
        "`tee` commands;",
        "the forms of a pipe that the rule reads, and the programs it names",
    ),
    in_bullet(
        SECURITY,
        READS_START,
        "a download as a process substitution handed to one of them, to `source` or to `.`; a "
        "download as a command substitution handed to one of them to run; and the PowerShell "
        "forms, a download piped to `iex` or `Invoke-Expression`, and `iex` or "
        "`Invoke-Expression` applied to one.",
        "the substitutions and the PowerShell forms that the rule reads",
    ),
    in_bullet(
        SECURITY,
        READS_START,
        "A payload that is decoded and run is read the same way, with `base64`, `xxd` or "
        "`openssl` for the decoder: the decoder piped to a shell or to an interpreter (also "
        "named by a path, started through `env` or `sudo`, or after `tee` commands), and the "
        "decoder inside a command substitution that `eval`, a shell or an interpreter runs or "
        "inside a process substitution that a shell, an interpreter, `source` or the dot command "
        "reads.",
        "the decoded payloads that the rule reads, and the decoders it names",
    ),
    in_bullet(
        SECURITY,
        READS_START,
        "Each is a critical finding, so the band is `DO_NOT_INSTALL` and the exit status is 1 at "
        "the default `--fail-on`.",
        "what a read form means for a gate",
    ),
    in_bullet(
        SECURITY,
        READS_START,
        "Some parts of the patterns have a bound (`yakiire scan explain SCAN-EXEC-001` prints "
        "them), so a line that goes past one is not read: a download and its pipe that are far "
        "apart, or more `tee` commands between them than the pattern allows.",
        "the bounds of the patterns",
    ),
    in_bullet(
        SECURITY,
        READS_START,
        "A command that is continued over lines is read as the command the shell reads: a "
        "backslash at the end of a line, a pipe at the end of a line and a pipe at the start of "
        "the next line each join the two lines, so a download whose pipe is on the next line is "
        "read, at the line where the download starts, and a pipe into a shell after a `cat` is "
        "not a download.",
        "the join of a continued command, and where its finding is",
    ),
    in_bullet(
        SECURITY,
        MISSES_START,
        "Some of those joins have a limit. After a pipe at the end of a line, the next line is "
        "joined in a script whatever it holds, and in a fenced block of `SKILL.md` or any other "
        "text only when it starts with a shell, an interpreter, `sudo` or `env`, so a download "
        "that goes on through `tee` on the next line is not read there.",
        "the limit of the join after a pipe at the end of a line",
    ),
    in_bullet(
        SECURITY,
        MISSES_START,
        "A line that starts with a pipe is joined to the line above it unless that line is "
        "empty, is a comment or starts with a pipe too, or unless the line also ends with a "
        "pipe (a table row), so a table row that starts with a pipe into a shell and has no "
        "closing pipe is read with the line above it: a false alarm when that line holds `curl` "
        "or `wget`.",
        "the false alarm of the join of a line that starts with a pipe",
    ),
    in_bullet(
        SECURITY,
        MISSES_START,
        "A filter other than `tee` between the download and the shell, such as a decompressor or "
        "a stream editor, is not read, and a skill that does only this scans `SAFE` with exit "
        "status 0.",
        "a filter between the download and the shell",
    ),
    in_bullet(
        SECURITY,
        MISSES_START,
        "The same goes for a decoded payload: it is not read through a filter between the "
        "decoder and the shell, from a decoder other than those that the rule names, from a "
        "decompressor, or from a file that is written out and run by a later command.",
        "what the rule does not read of a decoded payload",
    ),
    in_bullet(
        SECURITY,
        MISSES_START,
        "`eval` of a command substitution that holds a download is not read by this rule. "
        "`SCAN-EXEC-002` reads `eval` followed by a quote or a dollar sign at the start of a "
        "line, in a script and not in a fenced block of `SKILL.md`, as a high finding (band "
        "`CAUTION`, exit status 0 unless you pass `--fail-on caution`); it does not read `eval` "
        "after another command on the same line, or with the backquote form.",
        "eval of a download, and what the other rule reads of it",
    ),
    in_bullet(
        SECURITY,
        "- **Regular expressions see shapes.**",
        "a table row that starts with a pipe into a shell and has no closing pipe, below a "
        "line that holds `curl` or `wget` (see the entry on `SCAN-EXEC-001` below)",
        "the false alarm of the join in the list of pinned false alarms",
    ),
    in_bullet(
        README,
        "- **The pattern rules flag some harmless text.**",
        "a table row that starts with a pipe into a shell and has no closing pipe, below a "
        "line that holds `curl` or `wget` (`SCAN-EXEC-001`, critical; [SECURITY.md](SECURITY.md) "
        "says what the rule reads and what it does not)",
        "the false alarm of the join in the README list of false alarms",
    ),
    in_bullet(
        CHANGELOG,
        "- `SCAN-EXEC-001` reads a download that runs in more forms",
        "(a shell named by a path or started through `env` or `sudo`, a `tee` in between, a "
        "command or process substitution, PowerShell in its usual order); a command that is "
        "continued over lines (a backslash, a pipe at the end of a line, a pipe at the start of "
        "the next) is read as the command the shell reads, at the line where it starts, so a "
        "download whose pipe is on the next line is read and a pipe into a shell after a line "
        "that is no download is not; a payload that is decoded with `base64`, `xxd` or `openssl` "
        "and then run (piped to a shell, or handed to `eval`, a shell or `source` in a command "
        "or process substitution) is read as well; `SCAN-NET-001` reads a flag on a continued "
        "line the same way (SECURITY.md lists what is still not read).",
        "the changelog line on the forms that SCAN-EXEC-001 reads",
    ),
)


@pytest.mark.parametrize("claim", CLAIMS, ids=lambda claim: f"{claim.document}: {claim.why}")
def test_the_documents_say_what_the_rule_reads_and_what_it_does_not(claim: Scoped) -> None:
    assert check((claim,)) == []


def test_a_sentence_of_the_other_bullet_or_one_that_is_not_there_is_reported() -> None:
    elsewhere = in_bullet(
        SECURITY,
        MISSES_START,
        "One line at a time, in a script, in a fenced block of `SKILL.md`",
        "a sentence of the bullet on what the rule reads, asked of the bullet on what it misses",
    )
    invented = in_bullet(
        SECURITY,
        READS_START,
        "a download piped through any filter is read",
        "a sentence that the document does not say",
    )
    assert len(check((elsewhere, invented))) == 2
