"""The open-pull-request port: one push by id, then one `gh pr create` through an injected runner.

What is pinned here (M3-U20):

- `GhCliPullRequests` calls the runner once with exactly `pr create --repo --base --head --title
  --body [--draft]`, with the named limits `PR_TIMEOUT_S` and `PR_MAX_OUTPUT_BYTES`; the token is
  in the environment under GH_TOKEN and in no argument; the environment it builds and the argument
  list pass the vetting of `core.proc` (a control shows that a body starting with a hyphen would
  not), and nothing is started.
- A repository that is not an owner/name slug, a base or head that is not a branch name, and a
  title or body that is empty, over 200 or 8000 characters, holds a NUL or starts with a hyphen are
  a `PullRequestError` before the runner is called.
- A non-zero reply is `PullRequestError('gh pr create failed (exit N)')` with a masked, sanitized
  detail; a runner that raises, an oversized output and any stdout that is not one pull request URL
  are refused without repeating what was printed.
- `open_move_pr` pushes `<commit>:refs/heads/<branch>` once (never forced) and only then calls the
  port once; a rejected push is a `MoveError` and the port is never called; bad input is refused
  before the push; a failure of the port after the push leaves the branch and a retry opens it.

Mutation check (each turns a named test red): `prs.open` called before the push, the token put
into an argument list, a `+` refspec, the repository slug check skipped, any stdout accepted as the
URL, a title that starts with a hyphen allowed.

Nothing here starts a process or opens a socket; git and gh are never run.
"""

import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market.support import fakegh, fixtures
from tests.market.support.fakeremote import FakeRemote, PushCall
from yakiire.core import proc
from yakiire.market.errors import GitError, GitHubApiError, MarketError, exit_code_of
from yakiire.market.gh_env import gh_env
from yakiire.market.gh_pr import (
    MAX_BODY_CHARS,
    MAX_TITLE_CHARS,
    MOVE_BODY_FIRST_LINE,
    PR_MAX_OUTPUT_BYTES,
    PR_TIMEOUT_S,
    GhCliPullRequests,
    PullRequestError,
    PullRequestPort,
    open_move_pr,
)
from yakiire.market.git_port import GitRefusal
from yakiire.market.github import TOKEN_ENV_KEY, GhReply
from yakiire.market.gitremote import GitRemote
from yakiire.market.gittree import MoveError

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

TOKEN: Final = "".join(("gh", "p_", "Canary", "Y" * 30))
REPO: Final = "acme/market"
BASE: Final = "main"
BRANCH: Final = "yakiire/graduate-demo-incubating-to-domain"
SHA: Final = "a1" * 20
OTHER_SHA: Final = "b2" * 20
REMOTE: Final = "origin"
URL: Final = "https://github.com/acme/market/pull/7"
TITLE: Final = "Move demo to the domain tier"
BODY: Final = "Why: the gates passed.\n- evidence added\n- tree moved"
PUSH_REFSPEC: Final = f"{SHA}:refs/heads/{BRANCH}"
FULL_ARGS: Final = (
    "pr",
    "create",
    "--repo",
    REPO,
    "--base",
    BASE,
    "--head",
    BRANCH,
    "--title",
    TITLE,
    "--body",
    BODY,
)
STRAY_STDOUT: Final = "unrelated stdout text"


@dataclass(frozen=True, slots=True)
class Move:
    """What `open_move_pr` reads of a built move: a commit id and a branch name."""

    commit: str = SHA
    branch: str = BRANCH


@dataclass(frozen=True, slots=True)
class OpenCall:
    repo: str
    base: str
    head: str
    title: str
    body: str
    draft: bool
    pushes_seen: int


class FakePullRequests:
    """A `PullRequestPort` that records each call and how many pushes the remote had by then."""

    def __init__(
        self, remote: FakeRemote | None = None, *, raises: Exception | None = None
    ) -> None:
        self._remote = remote
        self._raises = raises
        self.calls: list[OpenCall] = []

    def open(
        self, repo: str, base: str, head: str, title: str, body: str, *, draft: bool = True
    ) -> str:
        seen = 0 if self._remote is None else len(self._remote.push_log)
        self.calls.append(OpenCall(repo, base, head, title, body, draft, seen))
        if self._raises is not None:
            raise self._raises
        return URL


class RecordingRun:
    """A `GitRun` that records the argument lists and answers b'' (or raises what it was given)."""

    def __init__(self, raises: GitError | None = None) -> None:
        self.argvs: list[tuple[str, ...]] = []
        self._raises = raises

    def run(
        self,
        args: Sequence[str],
        *,
        stdin: bytes | None = None,
        env_extra: Mapping[str, str] | None = None,
    ) -> bytes:
        self.argvs.append(tuple(args))
        if self._raises is not None:
            raise self._raises
        return b""


def _runner(*replies: GhReply | BaseException) -> fakegh.FakeGhRunner:
    return fakegh.FakeGhRunner(replies or (fakegh.ok_reply(f"{URL}\n"),))


def _port(runner: fakegh.FakeGhRunner, env: Mapping[str, str] | None = None) -> GhCliPullRequests:
    return GhCliPullRequests(runner, token=TOKEN, env={"HOME": "/home/yk"} if env is None else env)


def _open(port: GhCliPullRequests, **changes: Any) -> str:
    given: dict[str, Any] = {
        "repo": REPO,
        "base": BASE,
        "head": BRANCH,
        "title": TITLE,
        "body": BODY,
    }
    return port.open(**{**given, **changes})


def _make_gh_binary(root: Path) -> Path:
    """A folder with an executable file named gh in it; the file is never run."""
    folder = root / "bin"
    folder.mkdir()
    program = folder / "gh"
    program.write_text("#!/bin/sh\n", encoding="utf-8")
    program.chmod(program.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return folder


def _caller_env(root: Path) -> dict[str, str]:
    """The environment github_from_env stores for a port: the whole gh child env, no token."""
    full = gh_env(
        home=root / "home",
        config_global=root / "home" / "gitconfig",
        config_dir=root / "home" / "gh",
        path=str(root / "bin"),
        token=TOKEN,
    )
    return {name: value for name, value in full.items() if name != TOKEN_ENV_KEY}


class TestConstants:
    def test_the_limits_are_the_named_values(self) -> None:
        assert PR_TIMEOUT_S == 60.0
        assert PR_MAX_OUTPUT_BYTES == 65_536
        assert MAX_TITLE_CHARS == 200
        assert MAX_BODY_CHARS == 8_000

    def test_the_error_is_a_github_error_with_exit_code_2(self) -> None:
        error = PullRequestError("x", "detail")
        assert isinstance(error, GitHubApiError)
        assert isinstance(error, MarketError)
        assert exit_code_of(error) == 2

    def test_the_adapter_is_a_pull_request_port(self) -> None:
        port: PullRequestPort = _port(_runner())
        assert port.open(REPO, BASE, BRANCH, TITLE, BODY) == URL


class TestArguments:
    def test_a_draft_call_is_exactly_the_row_with_draft_last(self) -> None:
        runner = _runner()
        assert _open(_port(runner)) == URL
        assert [call.args for call in runner.calls] == [(*FULL_ARGS, "--draft")]

    def test_a_ready_call_has_no_draft_switch(self) -> None:
        runner = _runner()
        _open(_port(runner), draft=False)
        assert [call.args for call in runner.calls] == [FULL_ARGS]

    def test_the_runner_gets_the_named_limits(self) -> None:
        runner = _runner()
        _open(_port(runner))
        call = runner.calls[0]
        assert call.timeout_s == PR_TIMEOUT_S
        assert call.max_output_bytes == PR_MAX_OUTPUT_BYTES

    def test_the_token_is_only_in_the_environment(self) -> None:
        runner = _runner()
        port = _port(runner, {"HOME": "/home/yk", TOKEN_ENV_KEY: "stale"})
        _open(port)
        call = runner.calls[0]
        assert call.env[TOKEN_ENV_KEY] == TOKEN
        assert call.env["HOME"] == "/home/yk"
        assert all(TOKEN not in argument for argument in call.args)
        assert [name for name, value in call.env.items() if TOKEN in value] == [TOKEN_ENV_KEY]
        assert TOKEN not in repr(port)

    @pytest.mark.parametrize("draft", [True, False])
    def test_the_call_and_its_environment_pass_the_rules_of_core_proc(
        self, tmp_path: Path, draft: bool
    ) -> None:
        _make_gh_binary(tmp_path)
        runner = _runner()
        _open(_port(runner, _caller_env(tmp_path)), draft=draft)
        call = runner.calls[0]
        vetted = proc._vet(("gh", *call.args), dict(call.env), ())
        assert vetted.program == "gh"
        assert vetted.env[TOKEN_ENV_KEY] == TOKEN

    def test_core_proc_does_refuse_a_value_that_starts_with_a_hyphen(self, tmp_path: Path) -> None:
        # The control of the guard below: the rule exists, so refusing first is not decoration.
        _make_gh_binary(tmp_path)
        argv = ("gh", *FULL_ARGS[:-1], "- item")
        with pytest.raises(proc.ProcRefused):
            proc._vet(argv, _caller_env(tmp_path) | {TOKEN_ENV_KEY: TOKEN}, ())

    @pytest.mark.parametrize("token", ["", "two words", "tab\there", "line\nbreak"])
    def test_a_bad_token_is_refused_without_showing_it(self, token: str) -> None:
        with pytest.raises(ValueError, match="token") as caught:
            GhCliPullRequests(_runner(), token=token, env={})
        assert token == "" or token not in str(caught.value)


class TestRefusedBeforeTheRunner:
    @pytest.mark.parametrize(
        "repo",
        [
            "",
            "noslash",
            "a/b/c",
            "-x/y",
            "../x",
            "a/..",
            "a b/c",
            "acme/",
            "/market",
            "acme/ma rket",
        ],
    )
    def test_a_bad_repository_is_refused(self, repo: str) -> None:
        runner = _runner()
        with pytest.raises(PullRequestError, match="owner/name"):
            _open(_port(runner), repo=repo)
        assert runner.calls == []

    @pytest.mark.parametrize("field", ["base", "head"])
    @pytest.mark.parametrize(
        "name",
        [
            "",
            "-x",
            "--force",
            "a b",
            "HEAD",
            SHA,
            "a..b",
            "x:y",
            "+x",
            "a/",
            "a//b",
            ".hidden",
            "x.lock",
        ],
    )
    def test_a_bad_branch_is_refused(self, field: str, name: str) -> None:
        runner = _runner()
        with pytest.raises(PullRequestError, match=f"{field} is not a branch name") as caught:
            _open(_port(runner), **{field: name})
        assert runner.calls == []
        assert str(caught.value) == f"{field} is not a branch name"

    @pytest.mark.parametrize("field", ["title", "body"])
    @pytest.mark.parametrize(
        "text",
        ["", "   ", "- item", "-x", "-", "has\0nul", "x" * 8_001, "lone \ud800 surrogate"],
    )
    def test_a_bad_text_is_refused(self, field: str, text: str) -> None:
        runner = _runner()
        with pytest.raises(PullRequestError, match=field) as caught:
            _open(_port(runner), **{field: text})
        assert runner.calls == []
        assert "item" not in str(caught.value)

    @pytest.mark.parametrize(("field", "limit"), [("title", 200), ("body", 8_000)])
    def test_the_length_limit_is_inclusive(self, field: str, limit: int) -> None:
        runner = _runner()
        _open(_port(runner), **{field: "x" * limit})
        assert len(runner.calls) == 1
        with pytest.raises(PullRequestError, match=field):
            _open(_port(runner), **{field: "x" * (limit + 1)})
        assert len(runner.calls) == 1

    @pytest.mark.parametrize("value", [None, 7, b"bytes"])
    def test_a_value_that_is_not_text_is_refused(self, value: object) -> None:
        runner = _runner()
        for field in ("title", "body", "repo", "base", "head"):
            with pytest.raises(PullRequestError):
                _open(_port(runner), **{field: value})
        assert runner.calls == []

    def test_a_hyphen_inside_the_text_is_fine(self) -> None:
        runner = _runner()
        _open(_port(runner), title="a - b", body="Intro\n- bullet")
        assert len(runner.calls) == 1


class TestReplies:
    def test_a_failed_reply_is_the_verb_and_status_with_a_masked_detail(self) -> None:
        stderr = f"error: bad credentials {TOKEN} rejected\nsecond line"
        runner = _runner(fakegh.failed_reply(4, stderr=stderr))
        with pytest.raises(PullRequestError) as caught:
            _open(_port(runner))
        error = caught.value
        assert str(error) == "gh pr create failed (exit 4)"
        assert error.detail == "error: bad credentials *** rejected"
        assert TOKEN not in f"{error} {error!r} {error.detail} {error.args}"

    def test_a_failed_reply_without_stderr_uses_stdout(self) -> None:
        runner = _runner(fakegh.failed_reply(1, stdout=f"stdout says {TOKEN}"))
        with pytest.raises(PullRequestError) as caught:
            _open(_port(runner))
        assert caught.value.detail == "stdout says ***"

    def test_a_failed_reply_is_not_retried(self) -> None:
        runner = _runner(fakegh.failed_reply(1, stderr="boom"), fakegh.ok_reply(URL))
        with pytest.raises(PullRequestError):
            _open(_port(runner))
        assert len(runner.calls) == 1

    @pytest.mark.parametrize("text", [URL, f"{URL}\n", f"\n  {URL}  \n"])
    def test_one_pull_request_url_line_is_the_answer(self, text: str) -> None:
        assert _open(_port(_runner(fakegh.ok_reply(text)))) == URL

    @pytest.mark.parametrize(
        "stdout",
        [
            "",
            "\n",
            STRAY_STDOUT,
            "http://github.com/acme/market/pull/7",
            "https://example.com/acme/market/pull/7",
            "https://github.com.evil.example/acme/market/pull/7",
            "https://github.com/acme/market/issues/7",
            "https://github.com/acme/market/pull/",
            "https://github.com/acme/market/pull/7 and more",
            f"{URL}\n{URL}",
            f"warning\n{URL}",
            f"<{URL}>",
            "https://github.com/acme/pull/7",
        ],
    )
    def test_any_other_stdout_is_refused_without_repeating_it(self, stdout: str) -> None:
        with pytest.raises(PullRequestError, match="did not print") as caught:
            _open(_port(_runner(fakegh.ok_reply(stdout))))
        assert caught.value.detail == ""
        assert STRAY_STDOUT not in str(caught.value)

    def test_an_output_over_the_cap_is_refused(self) -> None:
        stdout = f"{URL}\n" + " " * PR_MAX_OUTPUT_BYTES
        with pytest.raises(PullRequestError, match="too large"):
            _open(_port(_runner(fakegh.ok_reply(stdout))))

    def test_a_runner_that_raises_is_reduced_to_its_class_name(self) -> None:
        runner = _runner(RuntimeError(f"env dump {TOKEN}"))
        with pytest.raises(PullRequestError) as caught:
            _open(_port(runner))
        assert str(caught.value) == "gh pr create could not be run (RuntimeError)"
        assert TOKEN not in f"{caught.value!r} {caught.value.__cause__!r}"

    def test_a_market_error_of_the_runner_goes_out_as_it_is(self) -> None:
        original = GitHubApiError("runner says no")
        with pytest.raises(GitHubApiError) as caught:
            _open(_port(_runner(original)))
        assert caught.value is original


def _publish(
    remote: FakeRemote,
    prs: PullRequestPort,
    move: Move | None = None,
    **changes: Any,
) -> str:
    given: dict[str, Any] = {"remote_name": REMOTE, "repo": REPO, "base_branch": BASE}
    return open_move_pr(Move() if move is None else move, remote, prs, **{**given, **changes})


class TestOpenMovePr:
    def test_one_push_by_id_then_one_open_call_in_that_order(self) -> None:
        remote = FakeRemote()
        prs = FakePullRequests(remote)
        assert _publish(remote, prs) == URL
        assert remote.push_log == (PushCall(REMOTE, (PUSH_REFSPEC,), accepted=True),)
        assert remote.refs == {f"refs/heads/{BRANCH}": SHA}
        assert len(prs.calls) == 1
        call = prs.calls[0]
        assert (call.repo, call.base, call.head, call.draft) == (REPO, BASE, BRANCH, True)
        assert call.pushes_seen == 1

    def test_a_ready_pull_request_is_asked_for_when_draft_is_off(self) -> None:
        remote = FakeRemote()
        prs = FakePullRequests(remote)
        _publish(remote, prs, draft=False)
        assert prs.calls[0].draft is False

    def test_the_generated_text_is_safe_for_the_port(self) -> None:
        remote = FakeRemote()
        prs = FakePullRequests(remote)
        _publish(remote, prs)
        call = prs.calls[0]
        assert call.body.splitlines()[0] == MOVE_BODY_FIRST_LINE
        assert not call.title.startswith("-")
        assert not call.body.startswith("-")
        assert BRANCH in call.title
        assert f"Branch: {BRANCH}" in call.body
        assert f"Commit: {SHA}" in call.body
        assert 0 < len(call.title) <= MAX_TITLE_CHARS
        assert 0 < len(call.body) <= MAX_BODY_CHARS

    def test_through_the_real_adapter_the_gh_call_is_the_row_and_vets(self, tmp_path: Path) -> None:
        _make_gh_binary(tmp_path)
        remote = FakeRemote()
        runner = _runner()
        port = _port(runner, _caller_env(tmp_path))
        assert _publish(remote, port) == URL
        assert len(remote.push_log) == 1
        call = runner.calls[0]
        assert call.args[:2] == ("pr", "create")
        assert call.args[call.args.index("--head") + 1] == BRANCH
        assert call.args[-1] == "--draft"
        assert TOKEN not in " ".join(call.args)
        assert proc._vet(("gh", *call.args), dict(call.env), ()).program == "gh"

    def test_a_rejected_push_is_a_move_error_and_nothing_is_opened(self) -> None:
        remote = FakeRemote({f"refs/heads/{BRANCH}": OTHER_SHA})
        prs = FakePullRequests(remote)
        runner = _runner()
        with pytest.raises(MoveError, match="not pushed"):
            _publish(remote, _port(runner))
        with pytest.raises(MoveError):
            _publish(remote, prs)
        assert prs.calls == []
        assert runner.calls == []
        assert remote.push_log == (
            PushCall(REMOTE, (PUSH_REFSPEC,), accepted=False),
            PushCall(REMOTE, (PUSH_REFSPEC,), accepted=False),
        )
        assert remote.refs == {f"refs/heads/{BRANCH}": OTHER_SHA}

    def test_a_push_that_is_never_forced(self) -> None:
        remote = FakeRemote()
        _publish(remote, FakePullRequests(remote))
        (spec,) = remote.pushed_refspecs
        assert spec == PUSH_REFSPEC
        assert not spec.startswith(("+", ":"))
        assert spec.count(":") == 1

    def test_a_branch_that_is_already_there_at_the_same_commit_is_a_retry(self) -> None:
        remote = FakeRemote({f"refs/heads/{BRANCH}": SHA})
        prs = FakePullRequests(remote)
        assert _publish(remote, prs) == URL
        assert len(prs.calls) == 1

    def test_a_failure_of_the_port_keeps_the_pushed_branch_and_a_retry_opens_it(self) -> None:
        remote = FakeRemote()
        failing = FakePullRequests(remote, raises=PullRequestError("gh pr create failed (exit 1)"))
        with pytest.raises(PullRequestError):
            _publish(remote, failing)
        assert remote.refs == {f"refs/heads/{BRANCH}": SHA}
        retry = FakePullRequests(remote)
        assert _publish(remote, retry) == URL
        assert len(retry.calls) == 1
        assert len(remote.push_log) == 2

    @pytest.mark.parametrize(
        ("changes", "error"),
        [
            ({"repo": "not a slug"}, PullRequestError),
            ({"repo": "-x/y"}, PullRequestError),
            ({"base_branch": "-x"}, PullRequestError),
            ({"base_branch": "HEAD"}, PullRequestError),
            ({"remote_name": "-evil"}, GitRefusal),
            ({"remote_name": "ext::sh -c x"}, GitRefusal),
        ],
    )
    def test_bad_input_is_refused_before_anything_is_opened(
        self, changes: dict[str, Any], error: type[Exception]
    ) -> None:
        remote = FakeRemote()
        prs = FakePullRequests(remote)
        with pytest.raises(error):
            _publish(remote, prs, **changes)
        assert prs.calls == []
        assert remote.push_log == ()

    @pytest.mark.parametrize("branch", ["-x", "a b", "x:y", "+x", "HEAD", SHA, ""])
    def test_a_bad_move_branch_is_refused_before_the_push(self, branch: str) -> None:
        remote = FakeRemote()
        prs = FakePullRequests(remote)
        with pytest.raises(PullRequestError, match="head"):
            _publish(remote, prs, Move(branch=branch))
        assert prs.calls == []
        assert remote.push_log == ()

    @pytest.mark.parametrize("commit", ["", "abc", "A1" * 20, "a1" * 21, "refs/heads/x"])
    def test_a_bad_move_commit_is_a_refusal_of_the_remote_port(self, commit: str) -> None:
        remote = FakeRemote()
        prs = FakePullRequests(remote)
        with pytest.raises(GitRefusal):
            _publish(remote, prs, Move(commit=commit))
        assert prs.calls == []
        assert remote.push_log == ()

    def test_without_a_call_there_is_no_push(self) -> None:
        remote = FakeRemote()
        prs = FakePullRequests(remote)
        _port(_runner()).open(REPO, BASE, BRANCH, TITLE, BODY)
        assert remote.push_log == ()
        assert prs.calls == []


class TestThroughTheGitAdapter:
    def test_the_push_is_one_atomic_argument_list_without_force(self) -> None:
        run = RecordingRun()
        prs = FakePullRequests()
        assert (
            open_move_pr(
                Move(), GitRemote(run), prs, remote_name=REMOTE, repo=REPO, base_branch=BASE
            )
            == URL
        )
        assert run.argvs == [
            ("push", "--porcelain", "--atomic", "--no-verify", "--", REMOTE, PUSH_REFSPEC)
        ]
        assert len(prs.calls) == 1

    def test_a_failed_git_push_is_a_move_error_and_the_port_is_not_asked(self) -> None:
        run = RecordingRun(GitError("push", 1, "rejected"))
        prs = FakePullRequests()
        with pytest.raises(MoveError) as caught:
            open_move_pr(
                Move(), GitRemote(run), prs, remote_name=REMOTE, repo=REPO, base_branch=BASE
            )
        assert isinstance(caught.value.__cause__, GitError)
        assert prs.calls == []
