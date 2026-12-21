"""The registry of the CI checks: the one place that lists them.

This module is pure. `all_checks()` is what the engine runs when it is not handed a list of its
own; the tests of the engine hand it fake checks and never touch this table.

Every check unit adds exactly two lines here, in its own commit: one import of its module and one
entry in `_REGISTERED`. Nothing else in this file changes, and the order of the entries does not
matter, because `ordered_checks` sorts by id.
"""

import re
from collections.abc import Iterable
from typing import Final

from yakiire.market.checks.area import AreaCheck
from yakiire.market.checks.budget import BudgetCheck
from yakiire.market.checks.claude import ClaudeValidateCheck
from yakiire.market.checks.code import CodeComponentsCheck
from yakiire.market.checks.codeowners_api import CodeownersApiCheck
from yakiire.market.checks.deps import DepsCheck
from yakiire.market.checks.evals import EvalsCheck
from yakiire.market.checks.generated import (
    CodeownersDriftCheck,
    ConfigChangedCheck,
    IndexBuildCheck,
)
from yakiire.market.checks.hygiene import HygieneCheck
from yakiire.market.checks.layout import HashCapsCheck, LayoutCheck, SkillsCheck, SymlinkCheck
from yakiire.market.checks.lint import SkillLintCheck
from yakiire.market.checks.manifest import ManifestCheck
from yakiire.market.checks.mcp import NoMcpCheck
from yakiire.market.checks.names import NamesCheck
from yakiire.market.checks.readme import ReadmeCheck
from yakiire.market.checks.retire import RetireCheck
from yakiire.market.checks.review import ReviewPolicyCheck
from yakiire.market.checks.scan import ScanCheck
from yakiire.market.checks.tier_move import TierMoveCheck
from yakiire.market.checks.version import VersionCheck
from yakiire.market.ci_model import Check

__all__ = ["all_checks", "ordered_checks"]

_MK_REGISTRY_ID: Final = re.compile(r"MK-[0-9]{3}")

_REGISTERED: Final[tuple[Check, ...]] = (
    LayoutCheck(),
    SymlinkCheck(),
    HygieneCheck(),
    SkillsCheck(),
    HashCapsCheck(),
    ManifestCheck(),
    NamesCheck(),
    AreaCheck(),
    RetireCheck(),
    VersionCheck(),
    DepsCheck(),
    SkillLintCheck(),
    NoMcpCheck(),
    CodeComponentsCheck(),
    ScanCheck(),
    BudgetCheck(),
    EvalsCheck(),
    ReadmeCheck(),
    ClaudeValidateCheck(),
    CodeownersDriftCheck(),
    ConfigChangedCheck(),
    IndexBuildCheck(),
    CodeownersApiCheck(),
    ReviewPolicyCheck(),
    TierMoveCheck(),
)


def ordered_checks(checks: Iterable[Check]) -> tuple[Check, ...]:
    """The checks sorted by id. An id that is not `MK-nnn`, or that two checks share, is refused."""
    items = tuple(checks)
    seen: set[str] = set()
    for check in items:
        if _MK_REGISTRY_ID.fullmatch(check.id) is None:
            raise ValueError("a check id must have the form MK-nnn")
        if check.id in seen:
            raise ValueError(f"two checks share the id {check.id}")
        seen.add(check.id)
    return tuple(sorted(items, key=lambda check: check.id))


def all_checks() -> tuple[Check, ...]:
    """Every registered check, sorted by id."""
    return ordered_checks(_REGISTERED)
