"""R-1: every argv of the sync lane is accepted by the REAL `core.proc` vetting, and a bad twin is
refused by it, so the oracle is shown to be real. Then the parsers and the error mapping.

A fake git program (a shell script on a PATH of its own) stands for git; the vetting, the process
start, the limits and the timeout are the real ones. The mapping tests that need an exact answer
use a recording runner.
"""

import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.sync_fakes import (
    CAT,
    FAKE_STDOUT_NAME,
    HEAD,
    SLEEP,
    RecordingRun,
    failed_result,
    fake_git_folder,
    ok_result,
    tar_of,
)
from yakiire.core import proc
from yakiire.install.errors import InstallError
from yakiire.install.sync.gitrun import (
    FETCH_HEAD_MAX_BYTES,
    FETCH_OUTPUT_LIMIT,
    GIT_TIMEOUT_S,
    INIT_OUTPUT_LIMIT,
    LS_REMOTE_OUTPUT_LIMIT,
    LS_TREE_OUTPUT_LIMIT,
    GitRunError,
    ProcGit,
    archive_argv,
    build_git_env,
    fetch_argv,
    init_argv,
    ls_remote_argv,
    parse_ls_remote,
    read_fetch_head,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SHA_A: Final = "a" * 40
SHA_B: Final = "b" * 40
URL: Final = "https://example.test/org/market.git"
REF_NAME: Final = "refs/heads/main"
USERINFO_URL: Final = "https://user:s3cretpass@example.test/org/market.git"


def real_env(tmp_path: Path, folder: Path) -> dict[str, str]:
    return build_git_env(
        home=tmp_path / "home",
        config_global=tmp_path / "home" / ".gitconfig",
        path=str(folder),
        ceiling=tmp_path,
    )


def real_run(tmp_path: Path, argv: list[str]) -> proc.RunResult:
    """`argv` through the real `proc.run` with a fake git that exits 0."""
    folder = fake_git_folder(tmp_path / "fakebin")
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    return proc.run(
        argv,
        cwd=work,
        env=real_env(tmp_path, folder),
        timeout_s=10.0,
        max_output_bytes=4096,
    )


def repo(tmp_path: Path) -> Path:
    market = tmp_path / "market"
    market.mkdir(exist_ok=True)
    return market / "repo.git"


def make_repo(git_dir: Path) -> None:
    (git_dir / "objects").mkdir(parents=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")


BUILDERS: Final[dict[str, Callable[[Path], list[str]]]] = {
    "init": lambda gd: init_argv(gd),
    "ls-remote": lambda gd: ls_remote_argv(gd, URL, "main"),
    "fetch": lambda gd: fetch_argv(gd, URL, "main"),
    "archive": lambda gd: archive_argv(gd, SHA_A),
}


# --- the argv, as written ----------------------------------------------------------------------


def test_the_four_argv_are_exactly_as_read_against_the_rules(tmp_path: Path) -> None:
    gd = tmp_path / "m" / "repo.git"
    option = f"--git-dir={gd}"
    assert init_argv(gd) == ["git", "init", "--bare", "--quiet", "--", str(gd)]
    assert ls_remote_argv(gd, URL, "main") == [
        "git", option, "ls-remote", "--heads", "--quiet", "--", URL, REF_NAME,
    ]  # fmt: skip
    assert fetch_argv(gd, URL, "main") == [
        "git", option, "fetch", "--depth", "1", "--no-tags", "--quiet", "--", URL, REF_NAME,
    ]  # fmt: skip
    assert archive_argv(gd, SHA_A) == [
        "git", option, "archive", "--format=tar", "--end-of-options", SHA_A,
    ]  # fmt: skip


@pytest.mark.parametrize("verb", ["ls-remote", "fetch", "archive"])
def test_no_argv_names_a_working_tree_an_output_file_or_a_remote_name(
    tmp_path: Path, verb: str
) -> None:
    argv = BUILDERS[verb](tmp_path / "m" / "repo.git")
    assert argv[1].startswith("--git-dir=")
    assert not {"-C", "-c", "--work-tree", "--output", "origin", "--exec"} & set(argv)
    assert not any(item.startswith("--output") for item in argv)


@pytest.mark.parametrize("verb", ["ls-remote", "fetch"])
def test_the_url_comes_after_the_end_of_options_and_the_ref_is_fully_qualified(
    tmp_path: Path, verb: str
) -> None:
    argv = BUILDERS[verb](tmp_path / "m" / "repo.git")
    assert argv.index("--") < argv.index(URL) < argv.index(REF_NAME)
    assert "main" not in argv


def test_the_builders_refuse_a_bad_ref_url_or_sha(tmp_path: Path) -> None:
    gd = tmp_path / "m" / "repo.git"
    for bad_ref in ("-x", "../x", "a..b", "", "x y", "refs/heads/../x"):
        with pytest.raises(InstallError):
            ls_remote_argv(gd, URL, bad_ref)
        with pytest.raises(InstallError):
            fetch_argv(gd, URL, bad_ref)
    for bad_url in ("-oProxyCommand=x", "ftp://example.test/x", "http://example.test/x", ""):
        with pytest.raises(InstallError):
            ls_remote_argv(gd, bad_url, "main")
        with pytest.raises(InstallError):
            fetch_argv(gd, bad_url, "main")
    for bad_sha in ("main", "A" * 40, "a" * 39, "a" * 64, "--output=x"):
        with pytest.raises(InstallError):
            archive_argv(gd, bad_sha)


# --- R-1: the real vetting accepts each argv and refuses its bad twin --------------------------


@pytest.mark.parametrize("verb", sorted(BUILDERS))
def test_r1_the_real_proc_accepts_each_argv_of_the_lane(tmp_path: Path, verb: str) -> None:
    result = real_run(tmp_path, BUILDERS[verb](tmp_path / "market" / "repo.git"))
    assert result.returncode == 0


def bad_twins(gd: Path) -> dict[str, list[str]]:
    option = f"--git-dir={gd}"
    return {
        "fetch positional without --": [
            "git", option, "fetch", "--depth", "1", "--no-tags", "--quiet", URL, REF_NAME,
        ],
        "ls-remote positional without --": [
            "git", option, "ls-remote", "--heads", "--quiet", URL, REF_NAME,
        ],
        "archive positional without a marker": [
            "git", option, "archive", "--format=tar", SHA_A,
        ],
        "-C": ["git", "-C", str(gd.parent), "fetch", "--quiet", "--", URL, REF_NAME],
        "archive --output": [
            "git", option, "archive", "--format=tar", "--output=/tmp/x", "--end-of-options", SHA_A,
        ],
        "relative --git-dir": [
            "git", "--git-dir=repo.git", "ls-remote", "--heads", "--quiet", "--", URL, REF_NAME,
        ],
        "url that reads as an option": [
            "git", option, "fetch", "--quiet", "--", "-oProxyCommand=x", REF_NAME,
        ],
        "no --git-dir and a work tree option": [
            "git", "--work-tree=/tmp", "fetch", "--quiet", "--", URL, REF_NAME,
        ],
        "an option that is not in the row": [
            "git", option, "fetch", "--depth", "1", "--prune", "--", URL, REF_NAME,
        ],
    }  # fmt: skip


@pytest.mark.parametrize(
    "twin",
    [
        "fetch positional without --",
        "ls-remote positional without --",
        "archive positional without a marker",
        "-C",
        "archive --output",
        "relative --git-dir",
        "url that reads as an option",
        "no --git-dir and a work tree option",
        "an option that is not in the row",
    ],
)
def test_r1_the_real_proc_refuses_the_bad_twin(tmp_path: Path, twin: str) -> None:
    argv = bad_twins(tmp_path / "market" / "repo.git")[twin]
    with pytest.raises(proc.ProcRefused):
        real_run(tmp_path, argv)


# --- parse_ls_remote ---------------------------------------------------------------------------


def line(sha: str, name: str) -> bytes:
    return f"{sha}\t{name}\n".encode()


def test_ls_remote_with_no_output_is_no_ref_and_not_an_error() -> None:
    assert parse_ls_remote(b"", REF_NAME) is None


def test_ls_remote_gives_the_sha_of_the_exact_name() -> None:
    assert parse_ls_remote(line(SHA_A, REF_NAME), REF_NAME) == SHA_A
    assert parse_ls_remote(line(SHA_A, REF_NAME).rstrip(b"\n"), REF_NAME) == SHA_A


def test_a_tail_match_is_not_the_ref() -> None:
    tail = line(SHA_A, "refs/heads/feature/main")
    assert parse_ls_remote(tail, REF_NAME) is None
    assert parse_ls_remote(tail + line(SHA_B, REF_NAME), REF_NAME) == SHA_B
    assert parse_ls_remote(line(SHA_A, "refs/heads/mainx"), REF_NAME) is None


def test_a_tag_of_the_same_short_name_is_not_the_branch() -> None:
    tag = line(SHA_A, "refs/tags/main")
    assert parse_ls_remote(tag, REF_NAME) is None
    assert parse_ls_remote(tag + line(SHA_B, REF_NAME), REF_NAME) == SHA_B


@pytest.mark.parametrize(
    "output",
    [
        b"garbage\n",
        f"{SHA_A} {REF_NAME}\n".encode(),
        f"{SHA_A[:39]}\t{REF_NAME}\n".encode(),
        f"{SHA_A.upper()}\t{REF_NAME}\n".encode(),
        f"{SHA_A}\t\n".encode(),
        line(SHA_A, REF_NAME) + b"\n" + line(SHA_B, "refs/heads/other"),
        line(SHA_A, REF_NAME) + b"not a line\n",
        f"{SHA_A}\t{REF_NAME}\r\n".encode(),
        f"{SHA_A}\t{REF_NAME}\x00\n".encode(),
        b"\xff\xfe\n",
    ],
    ids=[
        "garbage",
        "space-not-tab",
        "short-sha",
        "upper-sha",
        "empty-name",
        "blank-line",
        "one-good-one-bad",
        "crlf",
        "nul-in-name",
        "not-utf8",
    ],
)
def test_a_malformed_output_is_a_failed_error(output: bytes) -> None:
    with pytest.raises(GitRunError) as caught:
        parse_ls_remote(output, REF_NAME)
    assert caught.value.kind == "failed"
    assert caught.value.verb == "ls-remote"


def test_two_lines_for_the_ref_are_a_failed_error() -> None:
    with pytest.raises(GitRunError) as caught:
        parse_ls_remote(line(SHA_A, REF_NAME) + line(SHA_B, REF_NAME), REF_NAME)
    assert caught.value.kind == "failed"


# --- read_fetch_head ---------------------------------------------------------------------------


def within_two_seconds(function: Callable[[], object]) -> GitRunError | None:
    """Run `function` in a thread and fail the test if it does not end in 2 s (a FIFO hang)."""
    outcome: list[GitRunError] = []

    def target() -> None:
        try:
            function()
        except GitRunError as exc:
            outcome.append(exc)

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(2.0)
    assert not thread.is_alive(), "the read did not end in 2 seconds"
    return outcome[0] if outcome else None


def fetch_head_of(tmp_path: Path) -> Path:
    git_dir = repo(tmp_path)
    git_dir.mkdir()
    return git_dir / "FETCH_HEAD"


def test_fetch_head_gives_the_first_token(tmp_path: Path) -> None:
    path = fetch_head_of(tmp_path)
    path.write_text(f"{SHA_A}\t\tbranch 'main' of {USERINFO_URL}\n", encoding="utf-8")
    assert read_fetch_head(path.parent) == SHA_A


@pytest.mark.parametrize(
    "content",
    [b"", b"\n", b"main\t\tbranch\n", (SHA_A[:39] + "\n").encode(), SHA_A.upper().encode()],
    ids=["empty", "newline", "word", "short-sha", "upper-sha"],
)
def test_fetch_head_without_a_commit_is_a_failed_error(tmp_path: Path, content: bytes) -> None:
    path = fetch_head_of(tmp_path)
    path.write_bytes(content)
    with pytest.raises(GitRunError) as caught:
        read_fetch_head(path.parent)
    assert caught.value.kind == "failed"


def test_a_missing_fetch_head_is_a_failed_error(tmp_path: Path) -> None:
    path = fetch_head_of(tmp_path)
    with pytest.raises(GitRunError) as caught:
        read_fetch_head(path.parent)
    assert caught.value.kind == "failed"


def test_an_oversize_fetch_head_is_a_failed_error(tmp_path: Path) -> None:
    path = fetch_head_of(tmp_path)
    path.write_bytes(SHA_A.encode() + b"\t\t" + b"x" * FETCH_HEAD_MAX_BYTES)
    with pytest.raises(GitRunError) as caught:
        read_fetch_head(path.parent)
    assert caught.value.kind == "failed"


def test_a_symlinked_fetch_head_is_not_followed(tmp_path: Path) -> None:
    path = fetch_head_of(tmp_path)
    target = tmp_path / "elsewhere"
    target.write_text(SHA_A + "\n", encoding="utf-8")
    path.symlink_to(target)
    with pytest.raises(GitRunError) as caught:
        read_fetch_head(path.parent)
    assert caught.value.kind == "failed"


def test_a_fifo_as_fetch_head_does_not_hang(tmp_path: Path) -> None:
    path = fetch_head_of(tmp_path)
    os.mkfifo(path)
    error = within_two_seconds(lambda: read_fetch_head(path.parent))
    assert error is not None
    assert error.kind == "failed"


# --- ProcGit: calls, limits and the error mapping ----------------------------------------------


def proc_git(run: RecordingRun, tmp_path: Path) -> ProcGit:
    market = tmp_path / "market"
    market.mkdir(exist_ok=True)
    env = build_git_env(
        home=tmp_path / "home",
        config_global=tmp_path / "home" / ".gitconfig",
        path=str(tmp_path / "bin"),
        ceiling=tmp_path,
    )
    return ProcGit(env, run=run)


def test_each_verb_runs_in_the_market_folder_with_its_limit(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    tar = tar_of({})
    run = RecordingRun(
        results=[
            ok_result(),
            ok_result(line(SHA_A, REF_NAME)),
            ok_result(),
            ok_result(tar),
            ok_result(),
        ]
    )
    git = proc_git(run, tmp_path)
    git.ensure_repo(git_dir)
    assert git.remote_sha(git_dir, URL, "main") == SHA_A
    (git_dir).mkdir()
    (git_dir / "FETCH_HEAD").write_text(SHA_B + "\n", encoding="utf-8")
    assert git.fetch(git_dir, URL, "main") == SHA_B
    assert git.archive(git_dir, SHA_B, max_bytes=12345) == tar
    verbs = [
        call.argv[2] if call.argv[1].startswith("--git-dir") else call.argv[1] for call in run.calls
    ]
    assert verbs == ["init", "ls-remote", "fetch", "archive", "ls-tree"]
    assert [call.max_output_bytes for call in run.calls] == [
        INIT_OUTPUT_LIMIT,
        LS_REMOTE_OUTPUT_LIMIT,
        FETCH_OUTPUT_LIMIT,
        12345,
        LS_TREE_OUTPUT_LIMIT,
    ]
    assert {call.timeout_s for call in run.calls} == {GIT_TIMEOUT_S}
    assert {call.cwd for call in run.calls} == {git_dir.parent}
    assert run.calls[0].argv == tuple(init_argv(git_dir))
    assert run.calls[2].argv == tuple(fetch_argv(git_dir, URL, "main"))


def test_a_fetch_uses_the_given_url_and_never_a_stored_remote(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    git_dir.mkdir()
    (git_dir / "FETCH_HEAD").write_text(SHA_A + "\n", encoding="utf-8")
    run = RecordingRun()
    proc_git(run, tmp_path).fetch(git_dir, URL, "main")
    argv = run.calls[0].argv
    assert URL in argv
    assert "origin" not in argv


def test_ensure_repo_starts_nothing_for_a_repository_that_exists(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    make_repo(git_dir)
    run = RecordingRun()
    proc_git(run, tmp_path).ensure_repo(git_dir)
    assert run.calls == []


def test_every_verb_refuses_a_repository_folder_that_is_a_link(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    outside = tmp_path / "outside"
    make_repo(outside)
    git_dir.symlink_to(outside)
    run = RecordingRun()
    git = proc_git(run, tmp_path)
    actions: list[Callable[[], object]] = [
        lambda: git.ensure_repo(git_dir),
        lambda: git.remote_sha(git_dir, URL, "main"),
        lambda: git.fetch(git_dir, URL, "main"),
        lambda: git.archive(git_dir, SHA_A, max_bytes=10),
    ]
    for action in actions:
        with pytest.raises(GitRunError) as caught:
            action()
        assert caught.value.kind == "refused"
    assert run.calls == []


@pytest.mark.parametrize(
    ("verb", "returncode", "stderr", "kind"),
    [
        ("ls-remote", 128, b"fatal: unable to access: Could not resolve host", "unreachable"),
        ("fetch", 128, b"fatal: repository not found", "unreachable"),
        ("fetch", 128, b"fatal: couldn't find remote ref refs/heads/gone", "ref_missing"),
        ("ls-remote", 128, b"fatal: transport 'file' not allowed", "transport_not_allowed"),
        ("fetch", 128, b"fatal: transport 'ext' not allowed", "transport_not_allowed"),
        ("fetch", 1, b"error: something else", "failed"),
        ("archive", 128, b"fatal: not a valid object name", "failed"),
        ("init", 128, b"fatal: cannot mkdir", "failed"),
    ],
)
def test_a_non_zero_exit_is_mapped_by_its_status_and_stderr(
    tmp_path: Path, verb: str, returncode: int, stderr: bytes, kind: str
) -> None:
    git_dir = repo(tmp_path)
    make_repo(git_dir)
    run = RecordingRun(results=[failed_result(returncode, stderr)])
    git = proc_git(run, tmp_path)
    actions: dict[str, Callable[[], object]] = {
        "ls-remote": lambda: git.remote_sha(git_dir, URL, "main"),
        "fetch": lambda: git.fetch(git_dir, URL, "main"),
        "archive": lambda: git.archive(git_dir, SHA_A, max_bytes=10),
        "init": lambda: git.ensure_repo(tmp_path / "market" / "new.git"),
    }
    with pytest.raises(GitRunError) as caught:
        actions[verb]()
    assert (caught.value.kind, caught.value.verb, caught.value.returncode) == (
        kind,
        verb,
        returncode,
    )


@pytest.mark.parametrize(
    ("raised", "kind"),
    [
        (proc.ProcTimeout("git", GIT_TIMEOUT_S), "timeout"),
        (proc.OutputTooLarge("git", 10), "output_too_large"),
        (proc.ProgramNotFound("git", "No such file"), "not_found"),
        (proc.ProcRefused("git is refused: something"), "refused"),
        (proc.LogUnavailable("log"), "refused"),
    ],
)
def test_a_proc_error_is_mapped_to_a_kind_with_no_exit_status(
    tmp_path: Path, raised: Exception, kind: str
) -> None:
    git_dir = repo(tmp_path)
    make_repo(git_dir)
    with pytest.raises(GitRunError) as caught:
        proc_git(RecordingRun(results=[raised]), tmp_path).remote_sha(git_dir, URL, "main")
    assert caught.value.kind == kind
    assert caught.value.returncode == -1


def test_the_error_never_holds_a_url_or_its_userinfo(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    make_repo(git_dir)
    stderr = f"fatal: unable to access '{USERINFO_URL}/': Could not resolve host\n".encode()
    with pytest.raises(GitRunError) as caught:
        proc_git(RecordingRun(results=[failed_result(128, stderr)]), tmp_path).fetch(
            git_dir, URL, "main"
        )
    error = caught.value
    assert "://" not in str(error)
    assert "s3cretpass" not in error.detail
    assert "user:" not in error.detail
    assert "s3cretpass" not in repr(error)


# --- the same mapping through the real proc ----------------------------------------------------


def real_git(tmp_path: Path, folder: Path, *, timeout_s: float = 10.0) -> ProcGit:
    env = real_env(tmp_path, folder)
    return ProcGit(env, timeout_s=timeout_s)


def test_a_real_run_gives_the_ls_remote_sha_and_the_archive_bytes(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    make_repo(git_dir)
    listing = fake_git_folder(tmp_path / "ls", stdout=line(SHA_A, REF_NAME))
    assert real_git(tmp_path, listing).remote_sha(git_dir, URL, "main") == SHA_A
    empty_tar = tar_of({})
    folder = tmp_path / "ar"
    archive = fake_git_folder(
        folder,
        stdout=empty_tar,
        body=f"case \"$2\" in ls-tree) exit 0 ;; esac\n{CAT} '{folder / FAKE_STDOUT_NAME}'\n",
    )
    assert real_git(tmp_path, archive).archive(git_dir, SHA_A, max_bytes=20000) == empty_tar
    with pytest.raises(GitRunError) as caught:
        real_git(tmp_path, archive).archive(git_dir, SHA_A, max_bytes=len(empty_tar) - 1)
    assert caught.value.kind == "output_too_large"


def test_a_real_run_maps_a_refused_transport(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    make_repo(git_dir)
    folder = fake_git_folder(
        tmp_path / "t", exit_code=128, stderr=b"fatal: transport 'file' not allowed\n"
    )
    with pytest.raises(GitRunError) as caught:
        real_git(tmp_path, folder).fetch(git_dir, URL, "main")
    assert caught.value.kind == "transport_not_allowed"


def test_a_real_run_that_prints_too_much_is_cut_at_the_limit(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    make_repo(git_dir)
    folder = fake_git_folder(
        tmp_path / "big", body=f"{HEAD} -c {LS_REMOTE_OUTPUT_LIMIT + 4096} /dev/zero\n"
    )
    with pytest.raises(GitRunError) as caught:
        real_git(tmp_path, folder).remote_sha(git_dir, URL, "main")
    assert caught.value.kind == "output_too_large"


def test_a_real_run_that_never_ends_is_a_timeout(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    make_repo(git_dir)
    folder = fake_git_folder(tmp_path / "slow", body=f"exec {SLEEP} 30\n")
    with pytest.raises(GitRunError) as caught:
        real_git(tmp_path, folder, timeout_s=0.3).remote_sha(git_dir, URL, "main")
    assert caught.value.kind == "timeout"


def test_a_real_run_without_a_git_program_is_not_found(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    make_repo(git_dir)
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(GitRunError) as caught:
        real_git(tmp_path, empty).remote_sha(git_dir, URL, "main")
    assert caught.value.kind == "not_found"
