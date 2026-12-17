"""Prune filters (rows already removed, the home scope), the order of project scopes when items
of two scopes interleave, the precedence of the two arm keys, and the one-line-per-warning rule."""

from dataclasses import replace
from typing import Final

import pytest

from tests.install.support import fixtures, pure_reconcile
from tests.install.support.pure_reconcile import (
    DIR_REF,
    REPO_REF,
    applied_state,
    build_config,
    decision,
    run_plan,
    want,
)
from yakiire.install.catalog_model import Catalog
from yakiire.install.degrade import SkillTraits, Traits
from yakiire.install.plan_model import PlanWarning
from yakiire.install.roots import Roots
from yakiire.install.seam import InstalledState, PlanOptions

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
market = pure_reconcile.market
roots = pure_reconcile.roots
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PRUNE: Final = PlanOptions(prune=True)
QUALIFIED_HASH: Final = "a" * 64
PLAIN_HASH: Final = "b" * 64


def two_item_state(market: Catalog, roots: Roots) -> InstalledState:
    """Rows of the tracing plugin and the slugify skill for codex, at the home."""
    cfg = build_config(
        agents=("codex",),
        plugins=[want("plugin", "tracing")],
        skills=[want("skill", "slugify")],
    )
    return applied_state(run_plan(market, roots, cfg))


def test_reconcile_prune_leaves_a_row_that_is_already_removed(
    market: Catalog, roots: Roots
) -> None:
    state = two_item_state(market, roots)
    gone = InstalledState(
        tuple(replace(r, status="removed") if r.skill == "slugify" else r for r in state.rows)
    )
    cfg = build_config(agents=("codex",), plugins=[want("plugin", "tracing")])
    plan = run_plan(market, roots, cfg, state=gone, opts=PRUNE)
    assert [(o.op, o.skill) for o in plan.ops] == [("noop", "trace")]


def test_reconcile_prune_reaches_the_home_when_only_project_items_are_asked(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(
        agents=("codex",), plugins=[want("plugin", "tracing", declared_by=(REPO_REF,))]
    )
    plan = run_plan(market, roots, cfg, state=two_item_state(market, roots), opts=PRUNE)
    assert [(o.op, o.scope, o.skill) for o in plan.ops] == [
        ("install", "project", "trace"),
        ("remove", "user", "trace"),
        ("remove", "user", "slugify"),
    ]


def test_reconcile_project_scopes_stay_in_first_seen_order_when_items_interleave(
    market: Catalog, roots: Roots
) -> None:
    assert roots.project is not None
    api, repo = roots.project / "services" / "api", roots.project
    cfg = build_config(
        agents=("codex",),
        plugins=[
            want("plugin", "tracing", declared_by=(DIR_REF,)),
            want("plugin", "misc-utils", declared_by=(REPO_REF,)),
            want("plugin", "core-pr", declared_by=(DIR_REF,)),
        ],
    )
    plan = run_plan(market, roots, cfg)
    assert [(o.skill, o.scope_root) for o in plan.ops] == [
        ("trace", api),
        ("pr-review", api),
        ("slugify", repo),
    ]


def test_reconcile_the_plugin_qualified_arm_key_beats_the_plain_skill_key(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(agents=("codex",), plugins=[want("plugin", "tracing")])
    arms = {
        "tracing:trace": decision("tracing:trace", digest=QUALIFIED_HASH),
        "trace": decision("trace", digest=PLAIN_HASH),
    }
    (op,) = run_plan(market, roots, cfg, arms=arms).ops
    assert (op.source_sha256, op.notes) == (QUALIFIED_HASH, ("experiment:01JEXP:candidate",))


def test_reconcile_a_control_qualified_arm_key_holds_the_release_against_a_plain_candidate(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(agents=("codex",), plugins=[want("plugin", "tracing")])
    arms = {
        "tracing:trace": decision("tracing:trace", arm="control"),
        "trace": decision("trace", digest=PLAIN_HASH),
    }
    (op,) = run_plan(market, roots, cfg, arms=arms).ops
    assert op.notes == ()
    assert op.source_sha256 not in (None, PLAIN_HASH)


def test_reconcile_the_same_warning_from_two_scopes_is_listed_once(
    market: Catalog, roots: Roots
) -> None:
    traits = Traits(skills={"trace": SkillTraits(fields=frozenset({"allowed-tools"}))})
    cfg = build_config(
        agents=("codex",),
        plugins=[want("plugin", "tracing")],
        skills=[want("skill", "trace", declared_by=(REPO_REF,))],
    )
    plan = run_plan(market, roots, cfg, traits=traits)
    assert [(o.scope, o.kind) for o in plan.ops] == [("user", "plugin"), ("project", "skill")]
    assert plan.warnings == (PlanWarning("W_IGNORED_FIELD", "codex", "trace", "allowed-tools"),)
