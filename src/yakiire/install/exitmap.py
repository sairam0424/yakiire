"""The exit status of every installer error code, in one pinned table (spec 4.1 and 4.4).

Statuses: 1 failure, 2 usage or invalid configuration, 3 policy, strict or security refusal,
4 partial, 5 drift or frozen mismatch. `core.exitcodes.ExitCode` is NOT reused: there 3 means
PARTIAL, here 3 is a refusal. Codes whose status the spec text states are in `SPEC_CODES`; every
other code carries a labelled proposal (plan S03 step 1) that the owner may change in this file.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

EXIT_FAILURE: Final = 1
EXIT_USAGE: Final = 2
EXIT_POLICY: Final = 3
EXIT_PARTIAL: Final = 4
EXIT_DRIFT: Final = 5
EXIT_STATUSES: Final = (EXIT_FAILURE, EXIT_USAGE, EXIT_POLICY, EXIT_PARTIAL, EXIT_DRIFT)

_STATUS_BY_CODE: Final[dict[str, int]] = {
    # configuration and references: 2
    "E_CONFIG_PARSE": EXIT_USAGE,
    "E_CONFIG_UNKNOWN_KEY": EXIT_USAGE,
    "E_CONFIG_REMOVAL_KEY": EXIT_USAGE,
    "E_CONFIG_FORBIDDEN_KEY": EXIT_USAGE,
    "E_VERSION_CONFLICT": EXIT_USAGE,
    "E_UNKNOWN_PLUGIN": EXIT_USAGE,
    "E_UNKNOWN_SKILL": EXIT_USAGE,
    "E_APPROVAL_MISMATCH": EXIT_USAGE,
    "E_UNKNOWN_PERSONA": EXIT_USAGE,
    "E_UNKNOWN_GROUP": EXIT_USAGE,
    "E_AMBIGUOUS_REF": EXIT_USAGE,
    "E_URL_SCHEME": EXIT_USAGE,
    "E_MARKETPLACE_INVALID": EXIT_USAGE,
    "E_MODE_UNSUPPORTED": EXIT_USAGE,
    # the filesystem and the agent commands: 1
    "E_NAME_COLLISION": EXIT_FAILURE,
    "E_SKILL_INVALID": EXIT_FAILURE,
    "E_SYMLINK_IN_SKILL": EXIT_FAILURE,
    "E_SKILL_TOO_LARGE": EXIT_FAILURE,
    "E_PATH_ESCAPE": EXIT_FAILURE,
    "E_CROSS_DEVICE": EXIT_FAILURE,
    "E_TARGET_NOT_MANAGED": EXIT_FAILURE,
    "E_LOCAL_MODIFICATION": EXIT_FAILURE,
    "E_AGENT_CMD_FAILED": EXIT_FAILURE,
    # policy, strict and security refusals: 3
    "E_MCP_IN_PLUGIN": EXIT_POLICY,
    "E_REQUIRED_BY_LAYER": EXIT_POLICY,
    "E_UNENFORCED_CONTROL": EXIT_POLICY,
    "E_SECURITY_GATE": EXIT_POLICY,
    # drift or frozen: 5
    "E_FROZEN_MISMATCH": EXIT_DRIFT,
    # the gateway (S10 defines the codes beyond the three of spec 4.4; `mcp call` exit list)
    "E_GATEWAY_NOT_CONFIGURED": EXIT_USAGE,
    "E_GATEWAY_BAD_ARGS": EXIT_USAGE,
    "E_GATEWAY_TOO_LARGE": EXIT_FAILURE,
    "E_GATEWAY_DENIED": EXIT_POLICY,
    "E_GATEWAY_RATE_LIMITED": EXIT_POLICY,
    "E_GATEWAY_TRANSPORT": EXIT_PARTIAL,
    "E_GATEWAY_UPSTREAM": EXIT_PARTIAL,
    "E_GATEWAY_TIMEOUT": EXIT_PARTIAL,
    "E_GATEWAY_UNSUPPORTED": EXIT_PARTIAL,
    "E_GATEWAY_INTERNAL": EXIT_PARTIAL,
}

EXIT_BY_CODE: Final[Mapping[str, int]] = MappingProxyType(_STATUS_BY_CODE)

# The statuses the spec text itself gives (acceptance rows AT-S03-06, 15, 23, 27, 29 and the
# `mcp call` exit list of 4.1). Every other entry above is a labelled proposal.
SPEC_CODES: Final = frozenset(
    {
        "E_VERSION_CONFLICT",
        "E_UNKNOWN_GROUP",
        "E_UNKNOWN_PERSONA",
        "E_APPROVAL_MISMATCH",
        "E_UNENFORCED_CONTROL",
        "E_FROZEN_MISMATCH",
        "E_SECURITY_GATE",
        "E_GATEWAY_NOT_CONFIGURED",
        "E_GATEWAY_BAD_ARGS",
        "E_GATEWAY_TOO_LARGE",
        "E_GATEWAY_DENIED",
        "E_GATEWAY_RATE_LIMITED",
        "E_GATEWAY_TRANSPORT",
        "E_GATEWAY_UPSTREAM",
        "E_GATEWAY_TIMEOUT",
        "E_GATEWAY_UNSUPPORTED",
        "E_GATEWAY_INTERNAL",
    }
)
PROPOSED_CODES: Final = frozenset(EXIT_BY_CODE) - SPEC_CODES

# The first five are the warning codes of the spec. The last two are PROPOSED (not spec text), added
# by the H2-S03 hardening. W_REGISTRY_VERSION: the Claude plugin registry has an unknown version or
# is unreadable, so its destructive ops were suppressed (R-12). W_GIT_UNSAFE_REPO: git refused the
# repository (for example dubious ownership), so the exclude block was skipped (R-11).
WARNING_CODES: Final = (
    "W_IGNORED_FIELD",
    "W_COMPONENT_NOT_INSTALLED",
    "W_UNSCANNED",
    "W_DEP_RANGE_UNCHECKED",
    "W_MCP_SURFACE",
    "W_REGISTRY_VERSION",
    "W_GIT_UNSAFE_REPO",
)


def exit_status(code: str) -> int:
    """The exit status of an error code; an unknown code is a bug of the caller (ValueError)."""
    try:
        return EXIT_BY_CODE[code]
    except KeyError:
        raise ValueError(f"unknown installer error code {code!r}") from None
