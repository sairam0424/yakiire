"""R-12: a plugin registry the installer cannot trust plans no remove (pure, no I/O).

`installed_plugins.json` of a version the installer does not know, or one that cannot be read,
used to look like "nothing is installed". A destructive op built from stored rows must not run on
that evidence, so `guard_destructive` replaces every native Claude `remove` with the do-nothing
`skip` op and says why with a `W_REGISTRY_VERSION` warning. The registry of a machine that has
none (`absent`) and a version 2 registry (`ok`) leave the plan alone, and so do all other ops:
other agents, skills-dir links, and update, repair and install ops are never touched.

The guard is not wired into the apply path here; the gated apply entry point of W8 calls it.
"""

from collections.abc import Sequence
from dataclasses import replace
from typing import Final

from yakiire.install.adapters.claude import AGENT, RegistryRead
from yakiire.install.errors import scrub_text
from yakiire.install.plan_model import PlanWarning
from yakiire.install.seam import PlannedOp

REGISTRY_VERSION_WARNING: Final = "W_REGISTRY_VERSION"
DISTRUSTED_STATUSES: Final = frozenset({"unknown_version", "unreadable"})
SKIP_NOTE: Final = "registry_unreadable:"


def _is_native_claude_remove(op: PlannedOp) -> bool:
    return op.op == "remove" and op.agent == AGENT and op.mode == "native"


def _subject(read: RegistryRead) -> str:
    text = read.status if read.version is None else f"{read.status} version {read.version}"
    return scrub_text(text)


def guard_destructive(
    ops: Sequence[PlannedOp], read: RegistryRead
) -> tuple[tuple[PlannedOp, ...], tuple[PlanWarning, ...]]:
    """`ops` with each native Claude remove skipped when `read` is not trusted, and the warnings.

    One warning per replaced op, named by its `plugin@marketplace` item, without duplicates (the
    same plugin removed in two scopes warns once). The input is never changed.
    """
    if read.status not in DISTRUSTED_STATUSES:
        return tuple(ops), ()
    subject = _subject(read)
    guarded: list[PlannedOp] = []
    warnings: list[PlanWarning] = []
    for op in ops:
        if not _is_native_claude_remove(op):
            guarded.append(op)
            continue
        guarded.append(replace(op, op="skip", notes=(*op.notes, f"{SKIP_NOTE}{read.status}")))
        item = scrub_text(f"{op.plugin or op.name}@{op.marketplace}")
        warning = PlanWarning(REGISTRY_VERSION_WARNING, AGENT, item, subject)
        if warning not in warnings:
            warnings.append(warning)
    return tuple(guarded), tuple(warnings)
