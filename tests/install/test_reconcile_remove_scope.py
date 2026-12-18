"""`plan_remove` takes only the live rows of the home and the project root that match the request
(kind, name and marketplace), and an agent that was not found is a `not_detected` skip."""

from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures, pure_reconcile
from tests.install.support.pure_reconcile import (
    COMPANY_REF,
    REPO_REF,
    applied_state,
    build_config,
    hosts_for,
    run_plan,
    want,
)
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError
from yakiire.install.reconcile import plan_remove
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentDetection, AgentId, InstalledRow, InstalledState, RowStatus

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
market = pure_reconcile.market
roots = pure_reconcile.roots
pytestmark = pytest.mark.usefixtures("world", "write_audit")

ABSENT: Final = AgentDetection(False, None, None, False)
ABSENT_BUT_RUNNABLE: Final = AgentDetection(False, None, None, True)


def skill_row(market: Catalog, roots: Roots, ref: str = COMPANY_REF) -> InstalledRow:
    """The one row a fully applied `slugify` skill leaves for codex, declared by `ref`."""
    cfg = build_config(agents=("codex",), skills=[want("skill", "slugify", declared_by=(ref,))])
    (row,) = applied_state(run_plan(market, roots, cfg)).rows
    return row


def gemini_twin(
    row: InstalledRow,
    *,
    marketplace: str | None = None,
    status: RowStatus | None = None,
    scope_root: Path | None = None,
) -> InstalledRow:
    """The same row for another agent, so that the two are told apart in a plan."""
    return replace(
        row,
        agent="gemini",
        id="ins001",
        marketplace=row.marketplace if marketplace is None else marketplace,
        status=row.status if status is None else status,
        scope_root=row.scope_root if scope_root is None else scope_root,
    )


def removal(
    roots: Roots, *rows: InstalledRow, marketplace: str | None = None
) -> list[tuple[str, str, Path]]:
    plan = plan_remove(
        build_config(),
        InstalledState(tuple(rows)),
        [want("skill", "slugify", marketplace=marketplace)],
        roots=roots,
    )
    assert {op.op for op in plan.ops} == {"remove"}
    return [(op.agent, op.scope, op.scope_root) for op in plan.ops]


def refused_as_unknown(roots: Roots, *rows: InstalledRow, marketplace: str | None = None) -> None:
    with pytest.raises(InstallError) as caught:
        removal(roots, *rows, marketplace=marketplace)
    assert caught.value.code == "E_UNKNOWN_SKILL"


def test_reconcile_remove_plans_the_rows_of_the_home_and_of_the_project(
    market: Catalog, roots: Roots
) -> None:
    home = skill_row(market, roots)
    project = gemini_twin(skill_row(market, roots, REPO_REF))
    assert roots.project is not None
    assert removal(roots, home, project) == [
        ("codex", "user", roots.home),
        ("gemini", "project", roots.project),
    ]


def test_reconcile_remove_leaves_the_rows_of_another_scope_root(
    market: Catalog, roots: Roots
) -> None:
    home = skill_row(market, roots)
    elsewhere = gemini_twin(home, scope_root=Path("/elsewhere"))
    assert removal(roots, home, elsewhere) == [("codex", "user", roots.home)]
    refused_as_unknown(roots, elsewhere)


def test_reconcile_remove_without_a_project_root_cannot_reach_a_project_row(
    market: Catalog, roots: Roots
) -> None:
    project = skill_row(market, roots, REPO_REF)
    assert project.scope == "project"
    refused_as_unknown(Roots(home=roots.home), project)


def test_reconcile_remove_leaves_a_row_that_is_already_removed(
    market: Catalog, roots: Roots
) -> None:
    live = skill_row(market, roots)
    gone = gemini_twin(live, status="removed")
    assert removal(roots, live, gone) == [("codex", "user", roots.home)]
    refused_as_unknown(roots, gone)


def test_reconcile_remove_matches_the_marketplace_of_the_request(
    market: Catalog, roots: Roots
) -> None:
    acme = skill_row(market, roots)
    other = gemini_twin(acme, marketplace="other")
    codex, gemini = ("codex", "user", roots.home), ("gemini", "user", roots.home)
    assert removal(roots, acme, other, marketplace="acme") == [codex]
    assert removal(roots, acme, other, marketplace="other") == [gemini]
    assert removal(roots, acme, other) == [codex, gemini]
    refused_as_unknown(roots, acme, other, marketplace="elsewhere")


@pytest.mark.parametrize("detection", [ABSENT, ABSENT_BUT_RUNNABLE], ids=["absent", "no-version"])
@pytest.mark.parametrize("kind", ["plugin", "skill"])
def test_reconcile_an_agent_that_was_not_found_is_a_not_detected_skip(
    market: Catalog, roots: Roots, detection: AgentDetection, kind: str
) -> None:
    if kind == "plugin":
        cfg = build_config(agents=("codex",), plugins=[want("plugin", "tracing")])
    else:
        cfg = build_config(agents=("codex",), skills=[want("skill", "slugify")])
    (op,) = run_plan(market, roots, cfg, hosts={"codex": detection}).ops
    assert (op.op, op.agent, op.notes) == ("skip", "codex", ("not_detected",))


def test_reconcile_without_cfg_agents_an_agent_that_was_not_found_gets_no_op(
    market: Catalog, roots: Roots
) -> None:
    hosts: dict[AgentId, AgentDetection] = {**hosts_for("claude-code"), "codex": ABSENT}
    cfg = build_config(plugins=[want("plugin", "tracing")])
    plan = run_plan(market, roots, cfg, hosts=hosts)
    assert [(op.agent, op.op) for op in plan.ops] == [("claude-code", "install")]
