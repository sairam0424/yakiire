"""The repository ruleset a marketplace asks for, as the JSON body of `gh api` (S02 5.11, D-S02-5).

`render_ruleset` is a pure function of the configuration and three switches. It never sends
anything and holds no credential (D-S02-21): the operator reads the printed JSON, replaces the
placeholder team id `0` of each `required_reviewers` entry by the numeric id of the team, and
sends it. The body is composed from the documented schema, it is not an official example.

How the values come out of the configuration:
- `required_approving_review_count` is `tiers.domain.approvals` (D-S02-5);
- `required_reviewers` has one entry per platform-owned tier, core first and always-on second,
  with `minimum_approvals` of that tier; it is left out for a user-owned repository, because teams
  exist only in organizations (the per-tier counts are then held by MK-018 alone);
- the one status check is `github.ci_context`; an integration id pins it to one GitHub App and the
  key is absent, never null, when there is none;
- `merge_queue` appends the rule of D-S02-26: seven required parameters and no defaults, valid for
  organization-owned repositories only, so it is refused for the owner type `user`.

PROPOSALS where the spec is silent, recorded in the unit notes:
- the integration id of the call wins; when the call gives none, `github.ci_integration_id` of the
  configuration is used, so a configured pin is not dropped by a caller that forgot the flag;
- an owner type other than `org` or `user` and an integration id that is not a whole number of at
  least 1 are a `ConfigError`;
- the seven merge queue values (`MERGE_QUEUE_PARAMETERS`) are 60, ALLGREEN, 5, 5, SQUASH, 1, 5:
  inside the ranges and enums of the cited fact (1..360, ALLGREEN or HEADGREEN, 0..100, 0..100,
  MERGE or SQUASH or REBASE, 0..100, 0..360), chosen as the cautious squash-only setting.

The module is pure: no file, process, network or clock. Every call builds new objects.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Final

from yakiire.market.config_model import MarketConfig
from yakiire.market.errors import ConfigError

__all__ = [
    "MERGE_QUEUE_PARAMETERS",
    "PLACEHOLDER_TEAM_ID",
    "RULESET_NAME",
    "render_ruleset",
]

RULESET_NAME: Final = "yakiire-default-branch"
DEFAULT_BRANCH_REF: Final = "~DEFAULT_BRANCH"
PLACEHOLDER_TEAM_ID: Final = 0
OWNER_TYPE_ORG: Final = "org"
OWNER_TYPE_USER: Final = "user"
MIN_INTEGRATION_ID: Final = 1

MERGE_QUEUE_PARAMETERS: Final[Mapping[str, int | str]] = MappingProxyType(
    {
        "check_response_timeout_minutes": 60,
        "grouping_strategy": "ALLGREEN",
        "max_entries_to_build": 5,
        "max_entries_to_merge": 5,
        "merge_method": "SQUASH",
        "min_entries_to_merge": 1,
        "min_entries_to_merge_wait_minutes": 5,
    }
)


def _checked_owner_type(owner_type: str) -> str:
    if owner_type not in (OWNER_TYPE_ORG, OWNER_TYPE_USER):
        raise ConfigError("the owner type is neither org nor user")
    return owner_type


def _checked_integration_id(integration_id: int | None) -> int | None:
    if integration_id is None:
        return None
    if isinstance(integration_id, bool) or integration_id < MIN_INTEGRATION_ID:
        raise ConfigError("the integration id is not a whole number of at least 1")
    return integration_id


def _required_reviewer(pattern: str, approvals: int) -> dict[str, Any]:
    return {
        "file_patterns": [pattern],
        "minimum_approvals": approvals,
        "reviewer": {"id": PLACEHOLDER_TEAM_ID, "type": "Team"},
    }


def _pull_request_rule(cfg: MarketConfig, owner_type: str) -> dict[str, Any]:
    parameters: dict[str, Any] = {
        "required_approving_review_count": cfg.tiers.domain.approvals,
        "dismiss_stale_reviews_on_push": True,
        "require_code_owner_review": True,
        "require_last_push_approval": True,
        "required_review_thread_resolution": True,
        "allowed_merge_methods": ["squash"],
    }
    if owner_type == OWNER_TYPE_ORG:
        parameters["required_reviewers"] = [
            _required_reviewer("plugins/core/**", cfg.tiers.core.approvals),
            _required_reviewer("plugins/always-on/**", cfg.tiers.always_on.approvals),
        ]
    return {"type": "pull_request", "parameters": parameters}


def _status_checks_rule(cfg: MarketConfig, integration_id: int | None) -> dict[str, Any]:
    check: dict[str, Any] = {"context": cfg.github.ci_context}
    if integration_id is not None:
        check["integration_id"] = integration_id
    return {
        "type": "required_status_checks",
        "parameters": {
            "strict_required_status_checks_policy": True,
            "required_status_checks": [check],
        },
    }


def _merge_queue_rule() -> dict[str, Any]:
    return {"type": "merge_queue", "parameters": dict(MERGE_QUEUE_PARAMETERS)}


def render_ruleset(
    cfg: MarketConfig,
    *,
    merge_queue: bool,
    integration_id: int | None,
    owner_type: str | None = None,
) -> dict[str, Any]:
    """The ruleset body for the default branch; `owner_type` None means `cfg.github.owner_type`."""
    kind = _checked_owner_type(cfg.github.owner_type if owner_type is None else owner_type)
    if merge_queue and kind == OWNER_TYPE_USER:
        raise ConfigError("a merge queue is available only to organization-owned repositories")
    pin = _checked_integration_id(
        cfg.github.ci_integration_id if integration_id is None else integration_id
    )
    rules = [_pull_request_rule(cfg, kind), _status_checks_rule(cfg, pin)]
    if merge_queue:
        rules.append(_merge_queue_rule())
    return {
        "name": RULESET_NAME,
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {"ref_name": {"include": [DEFAULT_BRANCH_REF], "exclude": []}},
        "rules": rules,
    }
