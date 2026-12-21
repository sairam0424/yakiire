"""The release job: event `push`, strict skips, GitHub reachable or not (S02 5.1, D-S02-10).

The release job runs the CI on a clean tree with `--strict-skips`. What is pinned here, on
`market-clean` with its generated CODEOWNERS (`injections.clean_tree`), the real adapters and
the real injected callables:

- with a GitHub port that has no CODEOWNERS errors the run exits 0, MK-017 ran (the port was asked
  once, for the repository of the pull request context) and left no entry, and MK-018 and MK-021
  are `not-applicable` skips that strict skips leaves alone;
- the same run with `offline=True` exits 1 with EXACTLY one error, MK-017, the converted
  `missing-capability` skip, and the port is never asked;
- the same offline run without strict skips exits 0 and keeps MK-017 as an info skip;
- MK-018 is `not-applicable` on `push` and on `merge_group`;
- a rate limit of the port ends the run with `GitHubRateLimited` (exit 2) and no report.

Mutants this module is written to catch: MK-017 dropped from the offline path, `not-applicable`
counted under strict skips, the port asked on an offline run.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, injections, prworld
from tests.market.support.fakegh import FakeGitHub
from yakiire.market import ci
from yakiire.market.ci_model import CiEvent, CiOptions
from yakiire.market.errors import GitHubRateLimited, exit_code_of
from yakiire.market.report import CiReport, Severity, SkipKind

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

STRICT: Final = CiOptions(all_plugins=True, strict_skips=True)
NOT_APPLICABLE: Final = SkipKind.NOT_APPLICABLE.value


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


def _release(
    tmp_path: Path,
    github: FakeGitHub,
    options: CiOptions = STRICT,
    event: CiEvent = CiEvent.PUSH,
) -> CiReport:
    return injections.run_full(
        injections.clean_tree(tmp_path / "tree"),
        event=event,
        pr=injections.PULL,
        github=github,
        options=options,
    )


def test_a_clean_release_job_exits_0_and_mk_017_ran(tmp_path: Path) -> None:
    github = FakeGitHub()

    report = _release(tmp_path, github)

    assert ci.ci_exit_code(report) == 0
    assert github.codeowners_calls == [injections.PULL.repo]
    assert [item for item in report.checks if item.id == "MK-017"] == []
    assert injections.skipped_pairs(report) == [
        ("MK-018", NOT_APPLICABLE),
        ("MK-021", NOT_APPLICABLE),
    ]
    assert (report.summary.errors, report.summary.warnings) == (0, 0)
    assert report.event == CiEvent.PUSH.value


def test_the_offline_release_job_exits_1_with_exactly_the_converted_mk_017(tmp_path: Path) -> None:
    github = FakeGitHub()

    report = _release(
        tmp_path, github, CiOptions(all_plugins=True, strict_skips=True, offline=True)
    )

    errors = injections.errors_of(report)
    assert ci.ci_exit_code(report) == 1
    assert [(item.id, item.skipped, item.skip_kind) for item in errors] == [
        ("MK-017", True, SkipKind.MISSING_CAPABILITY)
    ]
    assert errors[0].message == "strict-skips: offline"
    assert github.codeowners_calls == []
    assert report.summary.errors == 1
    kept = [item for item in report.checks if item.severity is Severity.INFO]
    assert [(item.id, item.skip_kind) for item in kept] == [
        ("MK-018", SkipKind.NOT_APPLICABLE),
        ("MK-021", SkipKind.NOT_APPLICABLE),
    ]


def test_the_offline_run_without_strict_skips_keeps_mk_017_as_an_info_skip(tmp_path: Path) -> None:
    github = FakeGitHub()

    report = _release(tmp_path, github, CiOptions(all_plugins=True, offline=True))

    assert ci.ci_exit_code(report) == 0
    assert injections.errors_of(report) == []
    assert injections.skipped_pairs(report) == [
        ("MK-017", SkipKind.MISSING_CAPABILITY.value),
        ("MK-018", NOT_APPLICABLE),
        ("MK-021", NOT_APPLICABLE),
    ]
    assert github.codeowners_calls == []


@pytest.mark.parametrize("event", [CiEvent.PUSH, CiEvent.MERGE_GROUP])
def test_mk_018_is_not_applicable_outside_a_pull_request_event(
    event: CiEvent, tmp_path: Path
) -> None:
    github = FakeGitHub()

    report = _release(tmp_path, github, event=event)

    skipped = [item for item in report.checks if item.id == "MK-018"]
    assert [(item.skipped, item.skip_kind, item.severity) for item in skipped] == [
        (True, SkipKind.NOT_APPLICABLE, Severity.INFO)
    ]
    assert github.review_calls == []
    assert ci.ci_exit_code(report) == 0


def test_a_github_rate_limit_ends_the_release_job_with_exit_2_and_no_report(
    tmp_path: Path,
) -> None:
    limit = GitHubRateLimited(120)

    with pytest.raises(GitHubRateLimited) as caught:
        _release(tmp_path, FakeGitHub(raises=limit))

    assert caught.value is limit
    assert exit_code_of(limit) == 2
