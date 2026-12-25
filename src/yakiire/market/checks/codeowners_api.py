"""MK-017 codeowners-api (S02 section 5.1): GitHub accepts the CODEOWNERS file of the repository.

GitHub reports the problems of a CODEOWNERS file (a line that names a team without access, a bad
pattern, a missing owner) through `GET /repos/{owner}/{repo}/codeowners/errors`. This check asks
for them at the head commit of the pull request (`ctx.pr.head_sha`), so the file judged is the one
the pull request proposes and not the one on the default branch, and reports one `error` per
message. An empty list is a pass (no finding).

It runs only when a `GitHubPort` exists. Otherwise it is a `missing-capability` skip, never a
silent pass, and under `--strict-skips` it turns into an error (the release job relies on that):

- `event-local`: a run outside GitHub. The port is never called, even when one was injected;
- `offline`: `--offline` was given, whatever port was injected;
- `no-github-access`: no port (no token, or no `gh`).

PROPOSAL: the repository slug comes from the pull request context (`ctx.pr.repo`), because
`CheckContext` has no repository field. With no `PullContext` (a `push` or `merge_group` run) the
slug is unknown and the check is a `missing-capability` skip, `no-repository`. The wiring wave must
either give `CheckContext` a repository field or build a `PullContext` for those events, otherwise
the release job (event `push`) cannot run this check. A rate limit or an API failure is a
`MarketError` and ends the run (exit 2) unchanged.

This module is pure: it asks the port and reads the context.
"""

from collections.abc import Sequence
from typing import Final

from yakiire.market.ci_model import CheckContext, CiEvent
from yakiire.market.codeowners import CODEOWNERS_PATH
from yakiire.market.report import CheckFinding, Severity, SkipKind, finding, skipped

__all__ = ["CHECK_ID", "CodeownersApiCheck"]

CHECK_ID: Final = "MK-017"
_FIX: Final = (
    "Fix the line GitHub names in the CODEOWNERS file, or regenerate the file from the area "
    "files and the platform owners."
)


def _skip(reason: str) -> tuple[CheckFinding, ...]:
    return (skipped(CHECK_ID, SkipKind.MISSING_CAPABILITY, reason),)


class CodeownersApiCheck:
    """MK-017: the CODEOWNERS file passes GitHub's own validation."""

    id = CHECK_ID
    name = "codeowners-api"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        if ctx.event is CiEvent.LOCAL:
            return _skip("event-local")
        if ctx.options.offline:
            return _skip("offline")
        if ctx.github is None:
            return _skip("no-github-access")
        if ctx.pr is None:
            return _skip("no-repository")
        messages = dict.fromkeys(ctx.github.codeowners_errors(ctx.pr.repo, ctx.pr.head_sha))
        return tuple(
            finding(CHECK_ID, Severity.ERROR, message, path=CODEOWNERS_PATH, fix=_FIX)
            for message in messages
        )
