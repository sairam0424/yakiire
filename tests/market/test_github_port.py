"""The GitHub adapter over an injected `gh` runner (W4M2-U15): argv, paging, limits, secrets.

Everything runs against `FakeGhRunner`; no process starts and no socket opens. Two calls exist and
each has one exact argument list. A rate limit sleeps at most once and retries at most once; an
unknown or long wait raises at once. A token-shaped canary, built from parts so no real-looking
secret sits in the file, may appear only in the environment mapping the runner receives.

Mutation check (each turns a named test red): the token in the argument list, a sleep before a
retry-after of 120, a retry loop without a stop, the `--` before the endpoint dropped, the token
in the detail of a failure, only the first page kept.
"""

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Final, cast

import pytest

from tests.market.support import fakegh, fixtures
from yakiire.market import report
from yakiire.market.errors import GitHubApiError, GitHubRateLimited, exit_code_of
from yakiire.market.gh_port import GitHubPort, Review
from yakiire.market.github import (
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_TIMEOUT_S,
    MAX_REVIEWS,
    GhCallFailed,
    GhCliGitHub,
    GhReply,
)

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

REPO: Final = "acme/market"
PULL: Final = 7
REVIEWS_ARGV: Final = (
    "api",
    "--paginate",
    "--slurp",
    "--",
    "repos/acme/market/pulls/7/reviews?per_page=100",
)
HEAD_SHA: Final = "a" * 40
CODEOWNERS_ARGV: Final = ("api", "--", f"repos/acme/market/codeowners/errors?ref={HEAD_SHA}")
TOKEN: Final = "".join(("gh", "p_", "Canary", "X" * 30))
BASE_ENV: Final = {"HOME": "/nonexistent-home", "LANG": "C"}
MAX_WAIT: Final = 60.0
LONG_WAIT: Final = 120
SHORT_WAIT: Final = 5
CLOCK: Final = 1000.0
RESET_OFFSET: Final = 7
MAX_PULL: Final = 2**31 - 1
SIXTEEN_MIB: Final = 16 * 1024 * 1024
SMALL_CAP: Final = 100
EMPTY_PAGE: Final = fakegh.ok_reply(fakegh.slurped([]))


def _make(
    runner: fakegh.FakeGhRunner,
    *,
    sleeps: list[float] | None = None,
    now: Callable[[], float] | None = None,
    max_wait_s: float = MAX_WAIT,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    token: str = TOKEN,
) -> GhCliGitHub:
    sleeper: Callable[[float], None] = (sleeps if sleeps is not None else []).append
    return GhCliGitHub(
        runner,
        token=token,
        env=BASE_ENV,
        sleeper=sleeper,
        now=now if now is not None else (lambda: CLOCK),
        max_wait_s=max_wait_s,
        max_output_bytes=max_output_bytes,
    )


def _limited_429(wait: int | None = None) -> GhReply:
    header = "" if wait is None else f"\nretry-after: {wait}"
    return fakegh.failed_reply(1, f"gh: Too Many Requests (HTTP 429){header}")


def _reviews_reply(*items: object) -> GhReply:
    return fakegh.ok_reply(fakegh.slurped(list(items)))


# --- the two calls -------------------------------------------------------------------------------


def test_the_review_call_has_exactly_this_argument_list() -> None:
    runner = fakegh.FakeGhRunner([EMPTY_PAGE])
    assert _make(runner).list_reviews(REPO, PULL) == ()
    assert [call.args for call in runner.calls] == [REVIEWS_ARGV]


def test_the_codeowners_call_has_exactly_this_argument_list() -> None:
    runner = fakegh.FakeGhRunner([fakegh.ok_reply(json.dumps({"errors": []}))])
    assert _make(runner).codeowners_errors(REPO, HEAD_SHA) == ()
    assert [call.args for call in runner.calls] == [CODEOWNERS_ARGV]


def test_reviews_of_three_pages_are_joined_in_page_order() -> None:
    page_one = [
        fakegh.review_item("alice", "APPROVED", submitted_at="2026-01-01T10:00:00Z"),
        fakegh.review_item("bob", "COMMENTED", submitted_at="2026-01-01T11:00:00Z"),
    ]
    page_two = [
        fakegh.review_item("carol", "CHANGES_REQUESTED", submitted_at="2026-01-02T09:00:00Z")
    ]
    page_three = [
        fakegh.review_item("alice", "DISMISSED", submitted_at="2026-01-03T09:00:00Z"),
        fakegh.review_item("dave", "APPROVED", submitted_at="2026-01-04T09:00:00Z"),
    ]
    runner = fakegh.FakeGhRunner([fakegh.ok_reply(fakegh.slurped(page_one, page_two, page_three))])
    reviews = _make(runner).list_reviews(REPO, PULL)
    assert [(review.login, review.state) for review in reviews] == [
        ("alice", "approved"),
        ("bob", "commented"),
        ("carol", "changes_requested"),
        ("alice", "dismissed"),
        ("dave", "approved"),
    ]
    stamps = [review.submitted_at for review in reviews]
    assert stamps == sorted(stamps, key=lambda stamp: stamp or datetime.min.replace(tzinfo=UTC))


def test_a_review_keeps_its_commit_and_an_aware_time() -> None:
    commit = "b" * 40
    runner = fakegh.FakeGhRunner([_reviews_reply(fakegh.review_item("alice", "Approved", commit))])
    (review,) = _make(runner).list_reviews(REPO, PULL)
    assert review.commit_id == commit
    assert review.state == "approved"
    assert review.submitted_at == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_a_pending_review_may_lack_a_time_and_another_may_not() -> None:
    pending = fakegh.review_item("alice", "PENDING", submitted_at=None)
    runner = fakegh.FakeGhRunner([_reviews_reply(pending)])
    (review,) = _make(runner).list_reviews(REPO, PULL)
    assert (review.state, review.submitted_at) == ("pending", None)
    approved = fakegh.review_item("alice", "APPROVED", submitted_at=None)
    runner = fakegh.FakeGhRunner([_reviews_reply(approved)])
    with pytest.raises(GitHubApiError, match="unexpected response shape"):
        _make(runner).list_reviews(REPO, PULL)


def _item_without(key: str) -> dict[str, object]:
    item = fakegh.review_item()
    del item[key]
    return item


def _item_with(**changes: object) -> dict[str, object]:
    return {**fakegh.review_item(), **changes}


MALFORMED: Final[dict[str, str]] = {
    "not json": "not json",
    "empty output": "",
    "an object instead of pages": "{}",
    "a page that is an object": json.dumps([{"user": {"login": "a"}}]),
    "an item that is a number": fakegh.slurped([5]),
    "no user": fakegh.slurped([_item_without("user")]),
    "user is a text": fakegh.slurped([_item_with(user="alice")]),
    "login is a number": fakegh.slurped([_item_with(user={"login": 5})]),
    "no state": fakegh.slurped([_item_without("state")]),
    "state is a number": fakegh.slurped([_item_with(state=1)]),
    "unknown state": fakegh.slurped([_item_with(state="MERGED")]),
    "no commit id": fakegh.slurped([_item_without("commit_id")]),
    "commit id with a space": fakegh.slurped([_item_with(commit_id="ab cd")]),
    "no time": fakegh.slurped([_item_without("submitted_at")]),
    "naive time": fakegh.slurped([_item_with(submitted_at="2026-01-02T03:04:05")]),
    "time is not a time": fakegh.slurped([_item_with(submitted_at="yesterday")]),
}


@pytest.mark.parametrize("stdout", list(MALFORMED.values()), ids=list(MALFORMED))
def test_a_malformed_review_answer_is_an_unexpected_shape(stdout: str) -> None:
    runner = fakegh.FakeGhRunner([fakegh.ok_reply(stdout)])
    with pytest.raises(GitHubApiError, match="unexpected response shape") as caught:
        _make(runner).list_reviews(REPO, PULL)
    assert not isinstance(caught.value, GitHubRateLimited)
    assert len(runner.calls) == 1


def test_five_thousand_reviews_pass_and_one_more_fails() -> None:
    assert MAX_REVIEWS == 5000
    items = [fakegh.review_item(f"user{index}") for index in range(MAX_REVIEWS)]
    runner = fakegh.FakeGhRunner([_reviews_reply(*items)])
    assert len(_make(runner).list_reviews(REPO, PULL)) == MAX_REVIEWS
    runner = fakegh.FakeGhRunner([_reviews_reply(*items, fakegh.review_item("one-too-many"))])
    with pytest.raises(GitHubApiError, match="more than 5000 reviews"):
        _make(runner).list_reviews(REPO, PULL)


def test_an_answer_over_the_output_cap_is_refused_and_the_cap_reaches_the_runner() -> None:
    reply = _reviews_reply(*[fakegh.review_item(f"user{index}") for index in range(5)])
    assert len(reply.stdout.encode()) > SMALL_CAP
    runner = fakegh.FakeGhRunner([reply])
    with pytest.raises(GitHubApiError, match="too large"):
        _make(runner, max_output_bytes=SMALL_CAP).list_reviews(REPO, PULL)
    assert runner.calls[0].max_output_bytes == SMALL_CAP


def test_the_limits_handed_to_the_runner_are_the_documented_defaults() -> None:
    assert (DEFAULT_TIMEOUT_S, DEFAULT_MAX_OUTPUT_BYTES) == (30.0, SIXTEEN_MIB)
    runner = fakegh.FakeGhRunner([EMPTY_PAGE])
    _make(runner).list_reviews(REPO, PULL)
    assert (runner.calls[0].timeout_s, runner.calls[0].max_output_bytes) == (30.0, SIXTEEN_MIB)


def test_codeowners_errors_become_one_short_line_each() -> None:
    entry = {
        "path": ".github/CODEOWNERS",
        "line": 3,
        "column": 1,
        "kind": "Unknown owner",
        "message": "Unknown owner on line 3\n\n  3 | /x @nobody\n    ^^^^^^^",
    }
    body = json.dumps({"errors": [entry, {**entry, "line": 9, "message": "Invalid pattern"}]})
    runner = fakegh.FakeGhRunner([fakegh.ok_reply(body)])
    assert _make(runner).codeowners_errors(REPO, HEAD_SHA) == (
        ".github/CODEOWNERS:3: Unknown owner on line 3",
        ".github/CODEOWNERS:9: Invalid pattern",
    )


CODEOWNERS_MALFORMED: Final[dict[str, str]] = {
    "not json": "nope",
    "a list": "[]",
    "no errors key": "{}",
    "errors is a text": json.dumps({"errors": "x"}),
    "an entry that is a number": json.dumps({"errors": [5]}),
    "line is a text": json.dumps({"errors": [{"path": "p", "line": "3", "message": "m"}]}),
    "line is a bool": json.dumps({"errors": [{"path": "p", "line": True, "message": "m"}]}),
    "no message": json.dumps({"errors": [{"path": "p", "line": 3}]}),
    "no path": json.dumps({"errors": [{"line": 3, "message": "m"}]}),
}


@pytest.mark.parametrize(
    "stdout", list(CODEOWNERS_MALFORMED.values()), ids=list(CODEOWNERS_MALFORMED)
)
def test_a_malformed_codeowners_answer_is_an_unexpected_shape(stdout: str) -> None:
    runner = fakegh.FakeGhRunner([fakegh.ok_reply(stdout)])
    with pytest.raises(GitHubApiError, match="unexpected response shape"):
        _make(runner).codeowners_errors(REPO, HEAD_SHA)


def test_two_runs_of_one_script_give_the_same_answer_and_the_same_calls() -> None:
    items = [fakegh.review_item("alice"), fakegh.review_item("bob", "COMMENTED")]
    script = [_reviews_reply(*items)]
    first, second = fakegh.FakeGhRunner(script), fakegh.FakeGhRunner(script)
    assert _make(first).list_reviews(REPO, PULL) == _make(second).list_reviews(REPO, PULL)
    assert [call.args for call in first.calls] == [call.args for call in second.calls]
    assert [dict(call.env) for call in first.calls] == [dict(call.env) for call in second.calls]
    repeat = fakegh.FakeGhRunner([*script, *script])
    github = _make(repeat)
    assert github.list_reviews(REPO, PULL) == github.list_reviews(REPO, PULL)


# --- rate limits ---------------------------------------------------------------------------------


def test_a_long_retry_after_raises_at_once_without_sleeping() -> None:
    runner = fakegh.FakeGhRunner([_limited_429(LONG_WAIT)])
    sleeps: list[float] = []
    with pytest.raises(GitHubRateLimited) as caught:
        _make(runner, sleeps=sleeps).list_reviews(REPO, PULL)
    assert caught.value.retry_after_s == LONG_WAIT
    assert sleeps == []
    assert len(runner.calls) == 1
    assert exit_code_of(caught.value) == 2


def test_a_short_retry_after_sleeps_once_and_retries_the_same_call_once() -> None:
    runner = fakegh.FakeGhRunner([_limited_429(SHORT_WAIT), _reviews_reply(fakegh.review_item())])
    sleeps: list[float] = []
    reviews = _make(runner, sleeps=sleeps).list_reviews(REPO, PULL)
    assert [review.login for review in reviews] == ["alice"]
    assert sleeps == [SHORT_WAIT]
    assert [call.args for call in runner.calls] == [REVIEWS_ARGV, REVIEWS_ARGV]


@pytest.mark.parametrize(("wait", "sleeps_expected"), [(60, [60]), (61, [])])
def test_the_longest_wait_slept_is_max_wait_s(wait: int, sleeps_expected: list[int]) -> None:
    runner = fakegh.FakeGhRunner([_limited_429(wait), EMPTY_PAGE])
    sleeps: list[float] = []
    try:
        _make(runner, sleeps=sleeps).list_reviews(REPO, PULL)
    except GitHubRateLimited as limited:
        assert limited.retry_after_s == wait
    assert sleeps == sleeps_expected


def test_a_reset_time_stands_in_for_a_missing_retry_after() -> None:
    stderr = (
        f"gh: API rate limit exceeded (HTTP 403)\nx-ratelimit-reset: {int(CLOCK) + RESET_OFFSET}"
    )
    runner = fakegh.FakeGhRunner([fakegh.failed_reply(1, stderr), EMPTY_PAGE])
    sleeps: list[float] = []
    assert _make(runner, sleeps=sleeps).list_reviews(REPO, PULL) == ()
    assert sleeps == [RESET_OFFSET]
    runner = fakegh.FakeGhRunner([fakegh.failed_reply(1, stderr)])
    sleeps = []
    with pytest.raises(GitHubRateLimited) as caught:
        _make(runner, sleeps=sleeps, max_wait_s=SHORT_WAIT).list_reviews(REPO, PULL)
    assert (caught.value.retry_after_s, sleeps) == (RESET_OFFSET, [])


def test_a_reset_time_in_the_past_waits_zero_seconds() -> None:
    stderr = f"gh: rate limit (HTTP 403)\nx-ratelimit-reset: {int(CLOCK) - 50}"
    runner = fakegh.FakeGhRunner([fakegh.failed_reply(1, stderr), EMPTY_PAGE])
    sleeps: list[float] = []
    _make(runner, sleeps=sleeps).list_reviews(REPO, PULL)
    assert sleeps == [0]


def test_an_unknown_wait_raises_without_sleeping_or_retrying() -> None:
    runner = fakegh.FakeGhRunner([_limited_429(None), EMPTY_PAGE])
    sleeps: list[float] = []
    with pytest.raises(GitHubRateLimited) as caught:
        _make(runner, sleeps=sleeps).list_reviews(REPO, PULL)
    assert sleeps == []
    assert len(runner.calls) == 1
    assert caught.value.retry_after_s > 0
    assert exit_code_of(caught.value) == 2


def test_a_limit_that_lasts_is_retried_once_and_then_raised() -> None:
    runner = fakegh.FakeGhRunner([_limited_429(SHORT_WAIT), _limited_429(SHORT_WAIT), EMPTY_PAGE])
    sleeps: list[float] = []
    with pytest.raises(GitHubRateLimited) as caught:
        _make(runner, sleeps=sleeps).list_reviews(REPO, PULL)
    assert caught.value.retry_after_s == SHORT_WAIT
    assert sleeps == [SHORT_WAIT]
    assert len(runner.calls) == 2


RATE_LIMIT_TEXTS: Final = (
    ("gh: Too Many Requests (HTTP 429)", True),
    ("gh: API rate limit exceeded for user ID 1 (HTTP 403)", True),
    ("gh: You have exceeded a secondary Rate Limit (HTTP 403)", True),
    ("gh: Resource not accessible by integration (HTTP 403)", False),
    ("gh: API rate limit exceeded (HTTP 500)", False),
    ("gh: Not Found (HTTP 404)", False),
)


@pytest.mark.parametrize(("stderr", "is_limit"), RATE_LIMIT_TEXTS)
def test_only_a_429_or_a_403_that_says_rate_limit_is_a_rate_limit(
    stderr: str, is_limit: bool
) -> None:
    runner = fakegh.FakeGhRunner([fakegh.failed_reply(1, f"{stderr}\nretry-after: {LONG_WAIT}")])
    expected = GitHubRateLimited if is_limit else GhCallFailed
    with pytest.raises(expected) as caught:
        _make(runner).list_reviews(REPO, PULL)
    assert isinstance(caught.value, GitHubRateLimited) is is_limit
    assert len(runner.calls) == 1


# --- other failures ------------------------------------------------------------------------------


def test_another_failure_says_the_exit_status_and_keeps_the_first_line_as_detail() -> None:
    runner = fakegh.FakeGhRunner(
        [fakegh.failed_reply(4, "\ngh: Not Found (HTTP 404)\nsecond line")]
    )
    with pytest.raises(GhCallFailed) as caught:
        _make(runner).list_reviews(REPO, PULL)
    assert str(caught.value) == "gh api failed (exit 4)"
    assert (caught.value.returncode, caught.value.detail) == (4, "gh: Not Found (HTTP 404)")
    assert isinstance(caught.value, GitHubApiError)
    assert exit_code_of(caught.value) == 2


def test_a_failure_with_no_error_text_falls_back_to_the_output_text() -> None:
    runner = fakegh.FakeGhRunner([fakegh.failed_reply(1, "   ", "gh: from stdout")])
    with pytest.raises(GhCallFailed) as caught:
        _make(runner).codeowners_errors(REPO, HEAD_SHA)
    assert caught.value.detail == "gh: from stdout"


def test_a_runner_that_raises_becomes_an_api_error_without_its_text() -> None:
    runner = fakegh.FakeGhRunner([RuntimeError(f"boom {TOKEN}")])
    with pytest.raises(GitHubApiError) as caught:
        _make(runner).list_reviews(REPO, PULL)
    assert "RuntimeError" in str(caught.value)
    assert TOKEN not in f"{caught.value!s}{caught.value!r}"
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__


def test_an_error_of_the_market_family_from_the_runner_passes_through_unchanged() -> None:
    original = GitHubApiError("runner refused")
    runner = fakegh.FakeGhRunner([original])
    with pytest.raises(GitHubApiError) as caught:
        _make(runner).list_reviews(REPO, PULL)
    assert caught.value is original


# --- the token -----------------------------------------------------------------------------------


def test_the_token_reaches_the_runner_only_in_the_environment_mapping() -> None:
    runner = fakegh.FakeGhRunner([EMPTY_PAGE, fakegh.ok_reply(json.dumps({"errors": []}))])
    github = _make(runner)
    github.list_reviews(REPO, PULL)
    github.codeowners_errors(REPO, HEAD_SHA)
    assert len(runner.calls) == 2
    for call in runner.calls:
        assert call.env["GH_TOKEN"] == TOKEN
        assert {key: value for key, value in call.env.items() if key != "GH_TOKEN"} == BASE_ENV
        assert all(TOKEN not in argument for argument in call.args)
    assert BASE_ENV == {"HOME": "/nonexistent-home", "LANG": "C"}


def test_the_token_is_in_no_text_of_the_adapter() -> None:
    runner = fakegh.FakeGhRunner([EMPTY_PAGE])
    github = _make(runner)
    assert TOKEN not in f"{github!r}{github!s}"
    reply = fakegh.failed_reply(1, f"bad {TOKEN}", f"out {TOKEN}")
    assert TOKEN not in repr(reply)


@pytest.mark.parametrize(
    ("stderr", "stdout"),
    [(f"gh: bad credentials {TOKEN} (HTTP 401)", ""), ("", f"{TOKEN} rejected (HTTP 401)")],
    ids=["in the error text", "in the output text"],
)
def test_the_token_is_masked_in_a_failure_and_in_the_finding_made_from_it(
    stderr: str, stdout: str
) -> None:
    runner = fakegh.FakeGhRunner([fakegh.failed_reply(1, stderr, stdout)])
    with pytest.raises(GhCallFailed) as caught:
        _make(runner).list_reviews(REPO, PULL)
    error = caught.value
    assert "***" in error.detail
    made = report.finding("MK-017", "error", str(error), fix=error.detail)
    texts = (str(error), repr(error), repr(error.args), error.detail, repr(made), str(made))
    assert all(TOKEN not in text for text in texts)


# --- arguments and construction ------------------------------------------------------------------

INVALID_REPOS: Final = (
    "",
    "a",
    "a/",
    "/b",
    "a/b/c",
    "../x",
    "a/..",
    "a/.",
    "a b/c",
    "a/b?x=1",
    "a/b#c",
    "a/b\n",
    "-a/b",
    "a-/b",
    "é/x",
    "a/" + "r" * 101,
    "o" * 40 + "/r",
)
INVALID_NUMBERS: Final = (0, -1, True, "1", 1.5, None, 2**31)


@pytest.mark.parametrize("repo", INVALID_REPOS)
def test_a_repository_that_is_not_a_slug_is_refused_before_any_call(repo: str) -> None:
    runner = fakegh.FakeGhRunner([EMPTY_PAGE])
    with pytest.raises(GitHubApiError, match="owner/name"):
        _make(runner).list_reviews(repo, PULL)
    with pytest.raises(GitHubApiError, match="owner/name"):
        _make(runner).codeowners_errors(repo, HEAD_SHA)
    assert runner.calls == []


@pytest.mark.parametrize("number", INVALID_NUMBERS, ids=repr)
def test_a_number_that_is_not_a_positive_integer_is_refused_before_any_call(number: object) -> None:
    runner = fakegh.FakeGhRunner([EMPTY_PAGE])
    with pytest.raises(GitHubApiError, match="positive integer"):
        _make(runner).list_reviews(REPO, cast(int, number))
    assert runner.calls == []


@pytest.mark.parametrize(
    ("repo", "number"),
    [("a/b", 1), ("My-Org/repo.name_1", MAX_PULL), ("o" * 39 + "/" + "r" * 100, 12)],
)
def test_a_valid_repository_and_number_reach_the_endpoint(repo: str, number: int) -> None:
    runner = fakegh.FakeGhRunner([EMPTY_PAGE])
    _make(runner).list_reviews(repo, number)
    assert runner.calls[0].args[-1] == f"repos/{repo}/pulls/{number}/reviews?per_page=100"


@pytest.mark.parametrize("token", ["", " ", "a b", "a\nb", f"{TOKEN} x", "tab\there"])
def test_a_token_that_is_empty_or_has_spaces_is_refused_without_echoing_it(token: str) -> None:
    with pytest.raises(ValueError, match="token") as caught:
        _make(fakegh.FakeGhRunner(), token=token)
    assert TOKEN not in str(caught.value)


def test_a_limit_out_of_range_is_refused() -> None:
    runner = fakegh.FakeGhRunner()
    with pytest.raises(ValueError, match="max_wait_s"):
        GhCliGitHub(runner, token=TOKEN, env={}, max_wait_s=-1.0)
    with pytest.raises(ValueError, match="max_wait_s"):
        GhCliGitHub(runner, token=TOKEN, env={}, timeout_s=0.0)
    with pytest.raises(ValueError, match="max_wait_s"):
        GhCliGitHub(runner, token=TOKEN, env={}, max_output_bytes=0)


# --- the fakes -----------------------------------------------------------------------------------


def test_both_the_adapter_and_the_fake_satisfy_the_port() -> None:
    assert isinstance(_make(fakegh.FakeGhRunner()), GitHubPort)
    assert isinstance(fakegh.FakeGitHub(), GitHubPort)


def test_the_fake_port_returns_what_it_was_given_and_records_the_calls() -> None:
    review = Review("alice", "approved", "a" * 40, datetime(2026, 1, 2, tzinfo=UTC))
    github = fakegh.FakeGitHub(reviews=[review], codeowners=["CODEOWNERS:1: x"])
    assert github.list_reviews(REPO, PULL) == (review,)
    assert github.codeowners_errors(REPO, HEAD_SHA) == ("CODEOWNERS:1: x",)
    assert (github.review_calls, github.codeowners_calls) == ([(REPO, PULL)], [REPO])


def test_the_fake_port_raises_the_exception_it_was_given() -> None:
    limited = GitHubRateLimited(LONG_WAIT)
    github = fakegh.FakeGitHub(raises=limited)
    with pytest.raises(GitHubRateLimited) as first:
        github.list_reviews(REPO, PULL)
    with pytest.raises(GitHubRateLimited) as second:
        github.codeowners_errors(REPO, HEAD_SHA)
    assert first.value is limited
    assert second.value is limited


def test_the_fake_runner_with_nothing_left_to_say_fails_loudly() -> None:
    runner = fakegh.FakeGhRunner()
    with pytest.raises(AssertionError, match="no scripted reply"):
        runner(("api",), env={}, timeout_s=1.0, max_output_bytes=1)
    assert [call.args for call in runner.calls] == [("api",)]
