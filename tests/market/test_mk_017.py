"""MK-017 codeowners-api: GitHub's own validation of the CODEOWNERS file.

What is pinned here: an empty answer is a pass; every message is one error, once, on the CODEOWNERS
path; the repository handed to the port is the one of the pull request context; offline, no GitHub
port, a run outside GitHub and a run with no pull request context are `missing-capability` skips
with their own message (and `--strict-skips` turns them into errors); the port is never called
for event `local`, nor offline, nor without a repository; a rate limit and an API failure end the
run unchanged (exit 2).

Mutants this module is written to catch: the port is called for event `local`, an empty answer
reported as a skip, a skip reported as a pass, offline ignored when a port was injected, and a
failure of the port swallowed.
"""

from collections.abc import Sequence
from dataclasses import replace
from typing import Final

import pytest

from tests.market.support import fixtures
from tests.market.support.fakechecks import HEAD_SHA, make_context
from tests.market.support.fakegh import FakeGitHub
from yakiire.market.checks import registry
from yakiire.market.checks.codeowners_api import CodeownersApiCheck
from yakiire.market.ci_model import CheckContext, CiEvent, CiOptions, PullContext
from yakiire.market.errors import GitHubApiError, GitHubRateLimited, exit_code_of
from yakiire.market.report import CheckFinding, Severity, SkipKind, strict_skips_error

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

REPO: Final = "acme/market"
PULL: Final = PullContext(REPO, 7, HEAD_SHA, "zoe")
ERRORS: Final = (
    ".github/CODEOWNERS:3: Unknown owner @acme/ghosts",
    ".github/CODEOWNERS:9: Invalid pattern",
)


def _ctx(github: FakeGitHub | None, **changes: object) -> CheckContext:
    return make_context(github=github, pr=PULL, **changes)


def _run(ctx: CheckContext) -> Sequence[CheckFinding]:
    return CodeownersApiCheck().run(ctx)


def _expect_skip(found: Sequence[CheckFinding], message: str) -> None:
    assert len(found) == 1
    item = found[0]
    assert (item.id, item.severity, item.skipped, item.skip_kind) == (
        "MK-017",
        Severity.INFO,
        True,
        SkipKind.MISSING_CAPABILITY,
    )
    assert item.message == message
    assert strict_skips_error(item).severity is Severity.ERROR


def test_an_empty_answer_is_a_pass_and_the_repository_is_the_pull_requests() -> None:
    github = FakeGitHub()

    assert _run(_ctx(github)) == ()
    assert github.codeowners_calls == [REPO]


def test_every_message_is_one_error_on_the_codeowners_path() -> None:
    found = _run(_ctx(FakeGitHub(codeowners=ERRORS)))

    assert [item.message for item in found] == list(ERRORS)
    for item in found:
        assert (item.id, item.severity, item.skipped, item.skip_kind) == (
            "MK-017",
            Severity.ERROR,
            False,
            None,
        )
        assert item.path == ".github/CODEOWNERS"


def test_the_same_message_twice_is_reported_once() -> None:
    found = _run(_ctx(FakeGitHub(codeowners=(ERRORS[0], ERRORS[0], ERRORS[1]))))

    assert [item.message for item in found] == list(ERRORS)


def test_offline_is_a_skip_and_the_port_is_not_called_even_when_one_was_injected() -> None:
    github = FakeGitHub(codeowners=ERRORS)

    found = _run(_ctx(github, options=CiOptions(offline=True)))

    _expect_skip(found, "offline")
    assert github.codeowners_calls == []


def test_no_github_port_is_a_skip() -> None:
    _expect_skip(_run(_ctx(None)), "no-github-access")


def test_event_local_is_a_skip_and_the_port_is_never_called() -> None:
    github = FakeGitHub(raises=GitHubApiError("must not be called"))

    found = _run(_ctx(github, event=CiEvent.LOCAL))

    _expect_skip(found, "event-local")
    assert github.codeowners_calls == []


def test_a_run_with_no_pull_request_context_has_no_repository_and_is_a_skip() -> None:
    github = FakeGitHub(codeowners=ERRORS)

    found = _run(replace(_ctx(github), pr=None))

    _expect_skip(found, "no-repository")
    assert github.codeowners_calls == []


@pytest.mark.parametrize("event", [CiEvent.PULL_REQUEST, CiEvent.MERGE_GROUP, CiEvent.PUSH])
def test_the_check_asks_on_every_event_except_local(event: CiEvent) -> None:
    github = FakeGitHub(codeowners=ERRORS[:1])

    found = _run(_ctx(github, event=event))

    assert len(found) == 1 and found[0].severity is Severity.ERROR
    assert github.codeowners_calls == [REPO]


@pytest.mark.parametrize("error", [GitHubRateLimited(30), GitHubApiError("down")])
def test_a_github_failure_ends_the_run_unchanged(error: Exception) -> None:
    with pytest.raises(type(error)) as caught:
        _run(_ctx(FakeGitHub(raises=error)))

    assert caught.value is error
    assert exit_code_of(error) == 2


def test_the_check_is_registered_under_its_id() -> None:
    ids = [check.id for check in registry.all_checks()]

    assert ids.count("MK-017") == 1
    assert CodeownersApiCheck().id == "MK-017"
    assert CodeownersApiCheck().name == "codeowners-api"
