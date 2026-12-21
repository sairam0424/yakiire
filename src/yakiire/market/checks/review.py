"""MK-018 review-policy (S02 section 5.4): the tier approval counts that GitHub's own rules lack.

GitHub's native rules decide WHO may approve. This check adds HOW MANY, per tier, and it is the
only place that counts. It runs on a `pull_request` only: for `merge_group`, `push` and `local`
there is no pull request to count approvals on (`not-applicable`), and a pull request run with no
GitHub port (offline, no token) is a `missing-capability` skip, never a silent pass.

What a change touches decides who must approve (paths come from `ctx.diff_paths`):

- `plugins/domain/<area>/...`: the reviewers of that area, read from the BASE `AREA.yaml` (the file
  at `ctx.base`), so a pull request cannot name its own reviewers. An area that has no usable base
  file (a new area, D-S02-4, or a base file that does not parse) falls back to the platform owners.
  With no base at all the head area file is read, because there is nothing older to trust;
- `plugins/core/...` and `plugins/always-on/...`: `cfg.github.platform_owners`;
- `.github/`, `yakiire.market.yaml`, `retired.yaml`, `graduations/`: `platform_owners`, 1 approval.

`needed` is the largest `tiers.<tier>.approvals` over the touched tiers (a platform-owned path
counts 1), read from the JUDGING configuration. The ELIGIBLE logins are the user tokens (`@login`,
no slash) of every touched list plus `github.platform_reviewers`, compared ignoring case. A team
token is never resolved: the job token has no organization read.

Counting. Per login only the latest DECISION review is kept (approved, changes_requested,
dismissed). PROPOSAL, a refinement of the spec's "latest review per login" (risk R3): a `commented`
or `pending` review never replaces a decision, because a comment under an approval is not a
withdrawal. The ten reference cases of the spec give the same answer under both readings (none has
a comment after an approval); `test_mk_018_cases` pins this reading and the literal one apart. A
login counts when its latest decision is `approved`, was given on the head commit, is not the pull
request author and is eligible. One decision is made over the union of the touched lists:

1. counted >= needed: pass (no finding);
2. otherwise, if a touched list holds a team token: `info`, skipped, `missing-capability`,
   `team-not-resolvable` (the ruleset has to decide, so this never errors);
3. otherwise an error with the shortfall (`found N`).

PROPOSALS where the spec is silent: with several touched lists the skip names the first list that
holds a team (areas by name, then the platform owners) and lists only that list's teams; the error
names every touched list, and the tier it quotes is the one with the largest `needed` (ties go to
the stricter tier); a pull request run with a GitHub port but no `PullContext` is a
`missing-capability` skip (`no-pull-request`).

This module is pure: it reads the configuration and the context, and asks git (through the port)
only for the base `AREA.yaml`.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from yakiire.market.area import AREA_FILE, parse_area
from yakiire.market.ci_model import CheckContext, CiEvent
from yakiire.market.config_model import tier_settings
from yakiire.market.errors import ConfigError, GitError
from yakiire.market.gh_port import Review
from yakiire.market.git_port import GitRunner
from yakiire.market.models import Tier
from yakiire.market.report import CheckFinding, Severity, SkipKind, finding, skipped

__all__ = ["CHECK_ID", "ReviewPolicyCheck", "count_approvals"]

CHECK_ID: Final = "MK-018"
SHA_CHARS: Final = 7
_DOMAIN_ROOT: Final = "plugins/domain"
_CORE_ROOT: Final = "plugins/core"
_ALWAYS_ON_ROOT: Final = "plugins/always-on"
_PLATFORM_FILES: Final = frozenset({"yakiire.market.yaml", "retired.yaml"})
_PLATFORM_DIRS: Final = (".github/", "graduations/")
_PLATFORM_TIER: Final = "platform"
_PLATFORM_SUBJECT: Final = "platform owners"
_DECISIONS: Final = frozenset({"approved", "changes_requested", "dismissed"})
_RANK_PLATFORM: Final = 0
_RANK_DOMAIN: Final = 1
_RANK_CORE: Final = 2
_RANK_ALWAYS_ON: Final = 3
_FIX: Final = "Ask a listed reviewer to approve the latest commit of the pull request."


@dataclass(frozen=True, slots=True)
class _Touch:
    """One kind of path a change touches: the tier it is judged as and the area, if any."""

    tier_name: str
    rank: int
    area: str | None
    tier: Tier | None


@dataclass(frozen=True, slots=True)
class _Owners:
    """One touched owner list and how a message names it."""

    subject: str
    tokens: tuple[str, ...]

    @property
    def teams(self) -> tuple[str, ...]:
        return tuple(token for token in self.tokens if _is_team(token))


def _is_team(token: str) -> bool:
    return token.startswith("@") and "/" in token


def _login_of(token: str) -> str | None:
    if token.startswith("@") and "/" not in token and len(token) > 1:
        return token[1:].lower()
    return None


def _touch_of(path: str) -> _Touch | None:
    if path in _PLATFORM_FILES or path.startswith(_PLATFORM_DIRS):
        return _Touch(_PLATFORM_TIER, _RANK_PLATFORM, None, None)
    if path.startswith(f"{_ALWAYS_ON_ROOT}/"):
        return _Touch(Tier.ALWAYS_ON.value, _RANK_ALWAYS_ON, None, Tier.ALWAYS_ON)
    if path.startswith(f"{_CORE_ROOT}/"):
        return _Touch(Tier.CORE.value, _RANK_CORE, None, Tier.CORE)
    parts = path.split("/")
    if path.startswith(f"{_DOMAIN_ROOT}/") and len(parts) >= 4 and parts[2]:
        return _Touch(Tier.DOMAIN.value, _RANK_DOMAIN, parts[2], Tier.DOMAIN)
    return None


def _is_readable_area_name(name: str) -> bool:
    return bool(name) and all(char.islower() or char.isdigit() or char == "-" for char in name)


def _is_blob_at(git: GitRunner, ref: str, path: str) -> bool:
    return any(entry.path == path and entry.kind == "blob" for entry in git.ls_tree(ref))


def _head_area_reviewers(ctx: CheckContext, area: str) -> tuple[str, ...] | None:
    entry = ctx.areas.get(area)
    return None if entry is None or entry.spec is None else entry.spec.reviewers


def _base_area_reviewers(ctx: CheckContext, area: str) -> tuple[str, ...] | None:
    """The reviewers of `area` in the BASE `AREA.yaml`; None when the base has no usable file."""
    if ctx.base is None:
        return _head_area_reviewers(ctx, area)
    git = ctx.ports.git
    if git is None:
        raise ConfigError("the review policy needs the git port to read the base AREA.yaml")
    if not _is_readable_area_name(area):
        return None
    path = f"{_DOMAIN_ROOT}/{area}/{AREA_FILE}"
    try:
        raw = git.show(ctx.base, path, max_bytes=ctx.cfg.limits.max_config_bytes)
    except GitError:
        if _is_blob_at(git, ctx.base, path):
            raise
        return None
    try:
        return parse_area(raw.decode("utf-8"), directory_name=area).reviewers
    except (ConfigError, ValueError):
        return None


@dataclass(frozen=True, slots=True)
class _Plan:
    """What the change needs: the count, the tier that sets it and the lists that may approve."""

    needed: int
    tier_name: str
    owners: tuple[_Owners, ...]


def _plan(ctx: CheckContext) -> _Plan:
    touches = {touch for entry in ctx.diff_paths if (touch := _touch_of(entry.path)) is not None}
    if not touches:
        return _Plan(0, _PLATFORM_TIER, ())
    needs = [
        (
            1 if touch.tier is None else tier_settings(ctx.cfg, touch.tier).approvals,
            touch.rank,
            touch.tier_name,
        )
        for touch in touches
    ]
    needed, _, tier_name = max(needs)
    platform = _Owners(_PLATFORM_SUBJECT, ctx.cfg.github.platform_owners)
    lists: list[_Owners] = []
    uses_platform = False
    for area in sorted({touch.area for touch in touches if touch.area is not None}):
        reviewers = _base_area_reviewers(ctx, area)
        if reviewers is None:
            uses_platform = True
        else:
            lists.append(_Owners(f"area {area}", reviewers))
    if uses_platform or any(touch.area is None for touch in touches):
        lists.append(platform)
    return _Plan(needed, tier_name, tuple(lists))


def _eligible(ctx: CheckContext, owners: Sequence[_Owners]) -> frozenset[str]:
    tokens = [token for owner in owners for token in owner.tokens]
    tokens.extend(ctx.cfg.github.platform_reviewers)
    return frozenset(login for token in tokens if (login := _login_of(token)) is not None)


def count_approvals(
    reviews: Sequence[Review], *, head_sha: str, author: str, eligible: frozenset[str]
) -> int:
    """The eligible logins whose latest decision is an approval of `head_sha` by someone else.

    `reviews` are in chronological order, as `GitHubPort.list_reviews` returns them, so the last
    decision of a login wins. A `commented` or `pending` review is not a decision.
    """
    latest: dict[str, Review] = {}
    for review in reviews:
        if review.state in _DECISIONS:
            latest[review.login.lower()] = review
    head = head_sha.lower()
    own = author.lower()
    return sum(
        1
        for login, review in latest.items()
        if review.state == "approved"
        and review.commit_id.lower() == head
        and login != own
        and login in eligible
    )


def _approvals_text(count: int) -> str:
    return f"{count} approval" if count == 1 else f"{count} approvals"


def _team_skip(plan: _Plan, counted: int, sha7: str) -> CheckFinding | None:
    holder = next((owner for owner in plan.owners if owner.teams), None)
    if holder is None:
        return None
    verb = "list" if holder.subject == _PLATFORM_SUBJECT else "lists"
    return skipped(
        CHECK_ID,
        SkipKind.MISSING_CAPABILITY,
        f"team-not-resolvable; {holder.subject} {verb} {', '.join(holder.teams)}, "
        f"{counted} of {plan.needed} approvals counted from its user reviewers on head {sha7}",
    )


def _shortfall(plan: _Plan, counted: int, sha7: str) -> CheckFinding:
    subjects = ", ".join(
        f"{owner.subject} reviewers" if owner.subject != _PLATFORM_SUBJECT else owner.subject
        for owner in plan.owners
    )
    return finding(
        CHECK_ID,
        Severity.ERROR,
        f"tier {plan.tier_name} needs {_approvals_text(plan.needed)} from {subjects} "
        f"on head {sha7}; found {counted}",
        fix=_FIX,
    )


class ReviewPolicyCheck:
    """MK-018: a pull request has the approvals its touched tiers ask for."""

    id = CHECK_ID
    name = "review-policy"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        if ctx.event is not CiEvent.PULL_REQUEST:
            return (
                skipped(
                    CHECK_ID,
                    SkipKind.NOT_APPLICABLE,
                    f"not applicable for event {ctx.event.value}: "
                    "there is no pull request to count approvals on",
                ),
            )
        if ctx.github is None:
            return (skipped(CHECK_ID, SkipKind.MISSING_CAPABILITY, "no-github-access"),)
        if ctx.pr is None:
            return (skipped(CHECK_ID, SkipKind.MISSING_CAPABILITY, "no-pull-request"),)
        plan = _plan(ctx)
        if plan.needed < 1 or not plan.owners:
            return ()
        reviews = ctx.github.list_reviews(ctx.pr.repo, ctx.pr.number)
        counted = count_approvals(
            reviews,
            head_sha=ctx.pr.head_sha,
            author=ctx.pr.author,
            eligible=_eligible(ctx, plan.owners),
        )
        if counted >= plan.needed:
            return ()
        sha7 = ctx.pr.head_sha[:SHA_CHARS]
        skip = _team_skip(plan, counted, sha7)
        return (skip,) if skip is not None else (_shortfall(plan, counted, sha7),)
