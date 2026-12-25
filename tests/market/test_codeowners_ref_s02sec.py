"""MK-017 asks GitHub about the CODEOWNERS file of the pull request head (S02 security read, D1).

Without a `ref` GitHub reports on the default branch, so a broken CODEOWNERS that a pull request
proposes passed the check without ever being read. What is pinned here: the one argument list names
the head commit; a ref that is not 40 lower-case hex digits is refused before any call; the check
hands over `ctx.pr.head_sha` and no other ref of the context; the rules of `core.proc` accept the
argument list. Everything runs against fakes: no process starts and no socket opens.

Mutants this module is written to catch: the `?ref=` query dropped, `ctx.head`, `ctx.head_sha` or
`ctx.base` handed over instead of the pull request head, the commit check removed, `match` used
instead of `fullmatch`.
"""

import json
from pathlib import Path
from typing import Final, cast

import pytest

from tests.market.support import fakegh, fixtures
from tests.market.support.fakechecks import make_context
from yakiire.core import proc
from yakiire.market.checks.codeowners_api import CodeownersApiCheck
from yakiire.market.ci_model import CheckContext, PullContext
from yakiire.market.errors import GitHubApiError
from yakiire.market.gh_env import gh_env
from yakiire.market.github import GhCliGitHub

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

REPO: Final = "acme/market"
TOKEN: Final = "".join(("gh", "p_", "Canary", "W" * 30))
PR_HEAD: Final = "0123456789abcdef" * 2 + "01234567"
ENDPOINT: Final = f"repos/{REPO}/codeowners/errors?ref={PR_HEAD}"
ARGV: Final = ("api", "--", ENDPOINT)
NO_ERRORS: Final = json.dumps({"errors": []})
REFUSED_REFS: Final[dict[str, object]] = {
    "empty": "",
    "short": "a" * 39,
    "long": "a" * 41,
    "upper-case": "A" * 40,
    "not-hex": "g" * 40,
    "branch-name": "main",
    "trailing-newline": "a" * 40 + "\n",
    "leading-space": " " + "a" * 40,
    "second-parameter": "a" * 40 + "&ref=main",
    "query-like": "?ref=main",
    "none": None,
    "bytes": b"a" * 40,
}


def _adapter(runner: fakegh.FakeGhRunner) -> GhCliGitHub:
    return GhCliGitHub(runner, token=TOKEN, env={})


def _ctx(github: GhCliGitHub | fakegh.FakeGitHub, head_sha: str) -> CheckContext:
    """A context whose base, head and head commit all differ from the head of the pull request."""
    pull = PullContext(REPO, 7, head_sha, "zoe")
    return make_context(github=github, pr=pull, base="b" * 40, head="c" * 40, head_sha="d" * 40)


def test_the_codeowners_call_names_the_commit_it_asks_about() -> None:
    runner = fakegh.FakeGhRunner([fakegh.ok_reply(NO_ERRORS)])

    assert _adapter(runner).codeowners_errors(REPO, PR_HEAD) == ()
    assert [call.args for call in runner.calls] == [ARGV]


@pytest.mark.parametrize("ref", list(REFUSED_REFS.values()), ids=list(REFUSED_REFS))
def test_a_ref_that_is_not_a_full_commit_id_is_refused_before_any_call(ref: object) -> None:
    runner = fakegh.FakeGhRunner()

    with pytest.raises(GitHubApiError, match="commit"):
        _adapter(runner).codeowners_errors(REPO, cast(str, ref))
    assert runner.calls == []


def test_the_check_asks_about_the_head_of_the_pull_request() -> None:
    github = fakegh.FakeGitHub()

    assert CodeownersApiCheck().run(_ctx(github, PR_HEAD)) == ()
    assert github.codeowners_calls == [REPO]
    assert github.codeowners_refs == [PR_HEAD]


def test_the_check_on_the_real_adapter_reports_what_github_says_of_the_head() -> None:
    body = {"errors": [{"path": ".github/CODEOWNERS", "line": 3, "message": "Unknown owner"}]}
    runner = fakegh.FakeGhRunner([fakegh.ok_reply(json.dumps(body))])

    found = CodeownersApiCheck().run(_ctx(_adapter(runner), PR_HEAD))

    assert [item.message for item in found] == [".github/CODEOWNERS:3: Unknown owner"]
    assert [call.args for call in runner.calls] == [ARGV]


def test_a_pull_request_head_that_is_no_commit_id_fails_the_check_without_a_call() -> None:
    runner = fakegh.FakeGhRunner()

    with pytest.raises(GitHubApiError, match="commit"):
        CodeownersApiCheck().run(_ctx(_adapter(runner), "main"))
    assert runner.calls == []


def test_the_rules_of_core_proc_accept_the_argument_list(tmp_path: Path) -> None:
    program = tmp_path / "gh"
    program.write_text("#!/bin/sh\n", encoding="utf-8")
    program.chmod(0o700)
    env = gh_env(
        home=tmp_path,
        config_global=tmp_path / "gitconfig",
        config_dir=tmp_path,
        path=str(tmp_path),
        token=TOKEN,
    )

    assert proc._vet(("gh", *ARGV), env, ()).program == "gh"
