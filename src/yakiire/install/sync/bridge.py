"""The seam between a sync and the updater: types only (S03 5.8 step 8, W10-U8).

The engine knows nothing of the reconcile and apply lanes. After a sync it hands the new catalog,
the release folder and the arm decisions of the experiment feed to an `UpdateBridge`; the bridge
applies ONLY `update` ops of the recorded scope roots of this marketplace (the W11 wiring builds it
over `reconcile.plan_reconcile` and `apply.apply_plan`). It returns the reload hints; it never runs
them, and never installs, removes or repairs anything.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Protocol

from yakiire.core.arms import ArmDecision
from yakiire.install.catalog_model import Catalog
from yakiire.install.seam import ReloadHint

__all__ = ["ApplyOutcome", "UpdateBridge"]


@dataclass(frozen=True, slots=True)
class ApplyOutcome:
    """What the updater did: items updated, hints to show, failures by experiment, error codes.

    `failures` maps an experiment id to the E_ code of the failed candidate update; the arm entry
    of that experiment stays in the event. `errors` holds E_ codes of failures with no experiment.
    """

    items_updated: int
    hints: tuple[ReloadHint, ...]
    failures: Mapping[str, str]
    errors: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "failures", MappingProxyType(dict(self.failures)))


class UpdateBridge(Protocol):
    """Applies the updates of one marketplace after a sync (see the module text)."""

    def apply_updates(
        self, catalog: Catalog, release_dir: Path, decisions: Mapping[str, ArmDecision]
    ) -> ApplyOutcome: ...
