"""core.proc, review finding PROC-2: the arguments of git and gh are vetted against one table.

ARGUMENT_RULES is the data: a row per allowed subcommand, with the options it accepts. Before the
subcommand git allows `--git-dir=<absolute path>` only; gh allows nothing. After it, an option must
be in the row, a value must not start with a hyphen, and a positional argument must come after
`--` (or, for git, `--end-of-options`). Every row has its tests here; a row added without a test
here turns `test_the_table_has_exactly_the_rows_that_are_tested` red.
"""

from pathlib import Path
from typing import Any

import pytest

from tests.core.test_proc import (
    CAP,
    Replaced,
    gh_env,
    marker_program,
    never_exec,
    pinned_env,
    replacing,
)
from tests.core.test_proc_resolve import shown_texts
from yakiire.core import proc
from yakiire.core.proc import ProcRefused

REPO = "/var/yk/repo.git"
EXPECTED_ROWS = {
    ("git", "clone"),
    ("git", "fetch"),
    ("git", "ls-remote"),
    ("git", "archive"),
    ("git", "rev-parse"),
    ("git", "init"),
    ("git", "show"),
    ("git", "ls-tree"),
    ("git", "diff"),
    ("git", "status"),
    ("git", "cat-file"),
    ("git", "rev-list"),
    ("git", "hash-object"),
    ("git", "read-tree"),
    ("git", "update-index"),
    ("git", "write-tree"),
    ("git", "commit-tree"),
    ("git", "tag"),
    ("git", "push"),
    ("gh", "attestation", "verify"),
    ("gh", "api"),
    ("gh", "pr", "create"),
}


def _env(program: str, home: Path) -> dict[str, str]:
    return gh_env(home) if program == "gh" else pinned_env(home)


def via_run(program: str, tail: list[str], home: Path) -> Any:
    binary = marker_program(home / "bin", program, home / "marker")
    return proc.run(
        [binary, *tail],
        cwd=home,
        env=_env(program, home),
        timeout_s=5.0,
        max_output_bytes=CAP,
        trusted_dirs=[home / "bin"],
    )


def via_spawn(program: str, tail: list[str], home: Path) -> object:
    binary = marker_program(home / "bin", program, home / "marker")
    return proc.spawn_detached(
        [binary, *tail],
        cwd=home,
        env=_env(program, home),
        log_path=home / "detached.log",
        trusted_dirs=[home / "bin"],
    )


def via_exec(program: str, tail: list[str], home: Path) -> object:
    binary = marker_program(home / "bin", program, home / "marker")
    return proc.exec_replace(
        [binary, *tail], _env(program, home), execvpe=never_exec, trusted_dirs=[home / "bin"]
    )


ENTRIES = [
    pytest.param(via_run, id="run"),
    pytest.param(via_spawn, id="spawn_detached"),
    pytest.param(via_exec, id="exec_replace"),
]


def accepted(program: str, tail: list[str], home: Path) -> bool:
    """True when the arguments pass every rule: exec_replace is handed to a stand-in, nothing
    starts."""
    binary = marker_program(home / "bin", program, home / "marker")
    try:
        proc.exec_replace(
            [binary, *tail], _env(program, home), execvpe=replacing, trusted_dirs=[home / "bin"]
        )
    except Replaced:
        return True
    except ProcRefused:
        return False
    raise AssertionError("exec_replace came back")


REFUSED_GIT = [
    pytest.param(["-c", "core.fsmonitor=/tmp/p", "rev-parse"], id="dash-c-fsmonitor"),
    pytest.param(["-c", "protocol.ext.allow=always", "ls-remote", "ext::p", "x"], id="dash-c-ext"),
    pytest.param(["-c", "alias.x=!p", "init"], id="dash-c-alias"),
    pytest.param(["-c", "core.sshCommand=p", "ls-remote", "ssh://example.invalid/x"], id="ssh"),
    pytest.param(["-ccore.fsmonitor=p", "rev-parse"], id="dash-c-glued"),
    pytest.param(["--config-env=core.sshCommand=V", "ls-remote"], id="config-env"),
    pytest.param(["--exec-path=/tmp/d", "rev-parse"], id="exec-path"),
    pytest.param(["--exec-path", "rev-parse"], id="exec-path-bare"),
    pytest.param(["-C", "/tmp", "rev-parse"], id="dash-capital-c"),
    pytest.param(["--work-tree=/tmp", "rev-parse"], id="work-tree"),
    pytest.param(["--namespace=n", "fetch"], id="namespace"),
    pytest.param(["--git-dir=relative", "fetch"], id="relative-git-dir"),
    pytest.param(["--git-dir", REPO, "fetch"], id="git-dir-with-a-space"),
    pytest.param([f"--git-dir={REPO}", f"--git-dir={REPO}", "fetch"], id="git-dir-twice"),
    pytest.param([], id="no-subcommand"),
    pytest.param([f"--git-dir={REPO}"], id="only-git-dir"),
    pytest.param(["status", "--untracked-files=all"], id="status-unlisted-option"),
    pytest.param(["config", "--get", "user.name"], id="config"),
    pytest.param(["remote", "add", "x", "y"], id="remote"),
    pytest.param(["push", "--force", "--", "origin", "main"], id="push-force"),
    pytest.param(["ls-remote", "--upload-pack=/tmp/p", "/local"], id="ls-remote-upload-pack"),
    pytest.param(["clone", "--upload-pack=p", "--", "u"], id="clone-upload-pack"),
    pytest.param(
        ["clone", "--bare", "--depth", "1", "--branch", "main", "--upload-pack=p"], id="url-slot"
    ),
    pytest.param(["clone", "--bare", "--", "--upload-pack=p"], id="dashed-url-after-the-marker"),
    pytest.param(["clone", "--bare", "https://example.invalid/r.git", "dir"], id="no-marker"),
    pytest.param(["clone", "--branch", "--upload-pack=p", "--", "u"], id="dashed-value"),
    pytest.param(["clone", "--branch=--upload-pack=p", "--", "u"], id="dashed-glued-value"),
    pytest.param(["fetch", "--depth"], id="missing-value"),
    pytest.param(["fetch", "--depth=", "--", "origin"], id="empty-value"),
    pytest.param(["fetch", "--depth", "--", "origin"], id="marker-as-value"),
    pytest.param(["fetch", "--end-of-options", "origin", "--upload-pack=x"], id="dashed-ref"),
    pytest.param(["archive", "--output=/tmp/x", "--end-of-options", "HEAD"], id="archive-output"),
    pytest.param(["rev-parse", "--show-toplevel=x"], id="switch-with-a-value"),
    pytest.param(["init", "--template=/tmp/t", "--", "d"], id="init-template"),
]
REFUSED_GH = [
    pytest.param(["alias", "set", "x", "y"], id="alias"),
    pytest.param(["extension", "install", "o/r"], id="extension"),
    pytest.param(["config", "set", "x", "y"], id="config"),
    pytest.param(["codespace", "ssh"], id="codespace"),
    pytest.param(["auth", "login"], id="auth"),
    pytest.param(["pr", "merge", "--", "1"], id="pr-merge"),
    pytest.param(["pr", "create", "--web"], id="pr-create-web"),
    pytest.param([], id="no-subcommand"),
    pytest.param(["--repo", "o/r", "api"], id="global-option"),
    pytest.param(["attestation"], id="attestation-alone"),
    pytest.param(["attestation", "download", "x"], id="attestation-download"),
    pytest.param(["api", "--hostname", "evil.example", "--", "x"], id="api-hostname"),
    pytest.param(["api", "-X", "POST", "--", "x"], id="api-short-method"),
    pytest.param(["api", "--input", "/etc/hosts", "--", "x"], id="api-input"),
    pytest.param(["api", "repos/o/r"], id="api-no-marker"),
    pytest.param(["api", "--end-of-options", "x"], id="api-git-marker"),
    pytest.param(["attestation", "verify", "--repo", "o/r", "subject"], id="verify-no-marker"),
    pytest.param(["attestation", "verify", "--repo", "--bundle", "--", "x"], id="dashed-value"),
]


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("tail", REFUSED_GIT)
def test_git_arguments_that_break_a_rule_are_refused_and_nothing_starts(
    entry: Any, tail: list[str], tmp_path: Path
) -> None:
    with pytest.raises(ProcRefused):
        entry("git", tail, tmp_path)
    assert not (tmp_path / "marker").exists()


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("tail", REFUSED_GH)
def test_gh_arguments_that_break_a_rule_are_refused_and_nothing_starts(
    entry: Any, tail: list[str], tmp_path: Path
) -> None:
    with pytest.raises(ProcRefused):
        entry("gh", tail, tmp_path)
    assert not (tmp_path / "marker").exists()


ACCEPTED = [
    pytest.param(
        "git", [f"--git-dir={REPO}", "fetch", "--depth", "1", "--", "origin", "main"], id="fetch"
    ),
    pytest.param(
        "git",
        [f"--git-dir={REPO}", "fetch", "--depth=1", "--end-of-options", "origin", "x"],
        id="fetch-end",
    ),
    pytest.param(
        "git",
        [
            "clone",
            "--bare",
            "--depth",
            "1",
            "--branch",
            "main",
            "--",
            "https://x.invalid/r.git",
            "r.git",
        ],
        id="clone",
    ),
    pytest.param("git", ["ls-remote", "--heads", "--tags", "--", "origin"], id="ls-remote"),
    pytest.param("git", ["archive", "--format=tar", "--end-of-options", "abc123"], id="archive"),
    pytest.param("git", ["rev-parse", "--show-toplevel"], id="rev-parse"),
    pytest.param("git", ["init", "--bare", "--", "dir"], id="init"),
    pytest.param(
        "gh", ["attestation", "verify", "--repo", "o/r", "--format", "json", "--", "s"], id="verify"
    ),
    pytest.param("gh", ["api", "--jq", ".name", "--", "repos/o/r"], id="api"),
    pytest.param("gh", ["api", "--paginate", "--", "repos/o/r"], id="api-paginate"),
]


@pytest.mark.parametrize(("program", "tail"), ACCEPTED)
def test_the_arguments_a_caller_really_needs_pass(
    program: str, tail: list[str], tmp_path: Path
) -> None:
    assert accepted(program, tail, tmp_path)


def test_an_accepted_fetch_is_really_started_with_every_argument_kept(tmp_path: Path) -> None:
    tail = [f"--git-dir={REPO}", "fetch", "--depth", "1", "--", "origin", "main"]
    result = via_run("git", tail, tmp_path)
    assert result.returncode == 0
    assert (tmp_path / "marker").exists()


# --- one test per row of the table ----------------------------------------------------------------

ROWS = sorted(proc.ARGUMENT_RULES.items(), key=lambda row: row[0])
ROW_IDS = [" ".join(key) for key, _verb in ROWS]


def test_the_table_has_exactly_the_rows_that_are_tested() -> None:
    assert set(proc.ARGUMENT_RULES) == EXPECTED_ROWS


@pytest.mark.parametrize(("key", "verb"), ROWS, ids=ROW_IDS)
def test_every_option_of_a_row_is_accepted_in_every_spelling(
    key: tuple[str, ...], verb: Any, tmp_path: Path
) -> None:
    program, words = key[0], list(key[1:])
    assert accepted(program, words, tmp_path)
    for switch in sorted(verb.switches):
        assert accepted(program, [*words, switch], tmp_path), switch
    for flag in sorted(verb.valued):
        value = dict(verb.only_values).get(flag, ("v",))[0]  # an option with a fixed list takes it
        assert accepted(program, [*words, flag, value], tmp_path), flag
        assert accepted(program, [*words, f"{flag}={value}"], tmp_path), flag


@pytest.mark.parametrize(("key", "verb"), ROWS, ids=ROW_IDS)
def test_a_row_refuses_what_it_does_not_list(
    key: tuple[str, ...], verb: Any, tmp_path: Path
) -> None:
    program, words = key[0], list(key[1:])
    assert not accepted(program, [*words, "--yk-not-an-option"], tmp_path)
    assert not accepted(program, [*words, "--yk-not-an-option=v"], tmp_path)
    assert not accepted(program, [*words, "positional"], tmp_path)
    for switch in sorted(verb.switches):
        assert not accepted(program, [*words, f"{switch}=x"], tmp_path), switch
    for flag in sorted(verb.valued):
        assert not accepted(program, [*words, flag], tmp_path), flag
        assert not accepted(program, [*words, flag, "-x"], tmp_path), flag
        assert not accepted(program, [*words, f"{flag}=-x"], tmp_path), flag
        assert not accepted(program, [*words, f"{flag}="], tmp_path), flag


@pytest.mark.parametrize(("key", "verb"), ROWS, ids=ROW_IDS)
def test_a_row_takes_positionals_only_after_the_marker(
    key: tuple[str, ...], verb: Any, tmp_path: Path
) -> None:
    program, words = key[0], list(key[1:])
    assert accepted(program, [*words, "--", "positional"], tmp_path)
    assert not accepted(program, [*words, "--", "-dashed"], tmp_path)
    assert not accepted(program, [*words, "--", "--upload-pack=x"], tmp_path)
    assert not accepted(program, [*words, "positional", "--", "positional"], tmp_path)
    assert accepted(program, [*words, "--end-of-options", "positional"], tmp_path) == (
        program == "git"
    )


def test_the_only_programs_with_rows_are_git_and_gh() -> None:
    assert {key[0] for key in proc.ARGUMENT_RULES} == {proc.GIT_PROGRAM, proc.GH_PROGRAM}


# --- a refusal never shows an argument ---------------------------------------------------------

MARK = "ARG-NEEDLE-4d2f"
LEAKY = [
    pytest.param("git", ["rev-parse", f"--opt={MARK}"], "not allowed here", id="git-option"),
    pytest.param("git", ["rev-parse", f"--{MARK}"], "not allowed here", id="git-bare-option"),
    pytest.param(
        "git", ["rev-parse", f"--show-toplevel={MARK}"], "not allowed here", id="git-switch-value"
    ),
    pytest.param("git", [f"--{MARK}=x", "rev-parse"], "git-dir", id="git-option-before-verb"),
    pytest.param(
        "git", [f"--git-dir=relative/{MARK}", "fetch"], "git-dir", id="git-relative-git-dir"
    ),
    pytest.param("git", ["-c", f"core.sshCommand={MARK}", "ls-remote"], "git-dir", id="git-dash-c"),
    pytest.param("git", [MARK], "not an allowed subcommand", id="git-verb"),
    pytest.param("git", ["config", "--get", MARK], "not an allowed subcommand", id="git-config"),
    pytest.param("git", ["fetch", MARK], "positional argument", id="git-positional"),
    pytest.param("git", ["fetch", "--depth", f"-{MARK}"], "plain value", id="git-dashed-value"),
    pytest.param("git", ["fetch", f"--depth=-{MARK}"], "plain value", id="git-dashed-glued"),
    pytest.param(
        "git", ["fetch", "--", f"-{MARK}"], "after the end of options", id="git-dashed-after-marker"
    ),
    pytest.param("git", ["push", "--", f"+{MARK}"], "this row refuses", id="git-forced-ref"),
    pytest.param("git", ["push", "--", f":{MARK}"], "this row refuses", id="git-deleted-ref"),
    pytest.param("gh", ["api", f"--hostname={MARK}", "--", "x"], "not allowed here", id="gh-opt"),
    pytest.param(
        "gh", ["api", "--method", MARK, "--", "x"], "may only be one of", id="gh-method-value"
    ),
    pytest.param(
        "gh", ["api", f"--method={MARK}", "--", "x"], "may only be one of", id="gh-method-glued"
    ),
    pytest.param("gh", [MARK], "not an allowed subcommand", id="gh-verb"),
    pytest.param("gh", ["pr", MARK], "not an allowed subcommand", id="gh-second-word"),
    pytest.param("gh", ["--repo", MARK, "api"], "not an allowed subcommand", id="gh-global"),
    pytest.param("gh", ["api", MARK], "positional argument", id="gh-positional"),
    pytest.param(
        "gh", ["api", "--", f"-{MARK}"], "after the end of options", id="gh-dashed-after-marker"
    ),
    pytest.param(
        "gh",
        ["attestation", "verify", "--repo", f"-{MARK}", "--", "x"],
        "plain value",
        id="gh-dashed-value",
    ),
]


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize(("program", "tail", "says"), LEAKY)
def test_a_refusal_of_an_argument_never_shows_the_argument(
    entry: Any, program: str, tail: list[str], says: str, tmp_path: Path
) -> None:
    """The module promises "never an argument and never the value of a variable": the refusal says
    which argument by its number and why, and the marker in the token reaches no text of the error.
    `says` pins that each case is refused by the rule it is made for, not by an earlier one."""
    with pytest.raises(ProcRefused, match=says) as caught:
        entry(program, tail, tmp_path)
    assert [text for text in shown_texts(caught.value) if MARK in text] == []
    assert not (tmp_path / "marker").exists()
