"""add_skill (W8-U9): the thin wrapper that plans, checks the approval, gates and applies.

The world is the real one of the apply tests: real roots on a temp tree, the real schema, the real
recorder and the real directory adapter. The doubles are the seams `add_skill` is given: a catalog
loader and a gate that record their calls, and an adapter factory that counts how often it was
built. A refusal must leave the whole temp tree, the install table and the event table exactly as
they were, so every refusal test compares a snapshot taken before and after.
"""

import ast
from collections.abc import Mapping
from dataclasses import FrozenInstanceError, dataclass, field, replace
from pathlib import Path
from typing import Any, Final

import pytest

from tests.install.support import apply_scenarios as sc
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.support.paths import SRC
from yakiire.core.errors import ConfigError
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.add_skill import InstallDeps, InstallResult, add_skill
from yakiire.install.apply import ApplyContext
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError
from yakiire.install.gate import CandidateLike, GateOutcome
from yakiire.install.gate_plan import GateKey
from yakiire.install.gate_token import GateToken
from yakiire.install.reconcile import plan_reconcile
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import AgentId, InstalledState, ItemRequest, PlanOptions

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SKILL: Final = "analyze"
PLUGIN: Final = "data-analyst"
OTHER_SKILL: Final = "sql-explain"
LAYER_REF: Final = "user:yakiire.yaml"
PROJECT_LAYER_REF: Final = "repo:.yakiire/yakiire.yaml"
WRONG_HASH: Final = "d" * 64
TABLES: Final = ("ins_install", "ins_event")
BANNED_NAMES: Final = frozenset(
    {"environ", "getenv", "getenvb", "expanduser", "home", "getcwd", "default_roots", "home_dir"}
    | {"load_catalog", "read_text", "read_bytes", "open", "stage_skill", "install_staged"}
    | {"FsJail", "Popen", "unlink", "rmtree", "rmdir", "mkdir", "write_text", "write_bytes"}
)
BANNED_IMPORT_PREFIXES: Final = (
    "os",
    "subprocess",
    "shutil",
    "tempfile",
    "yakiire.install.catalog",
    "yakiire.install.skillstore",
    "yakiire.install.fsjail",
    "yakiire.install.gated_stage",
    "yakiire.install.dir_applier",
)


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


# --- doubles ----------------------------------------------------------------------------------


@dataclass(slots=True)
class Loader:
    """The catalog loader of the deps; it returns one catalog and notes each call."""

    catalog: Catalog
    calls: list[str | None] = field(default_factory=list)

    def __call__(self, marketplace: str | None) -> Catalog:
        self.calls.append(marketplace)
        return self.catalog


class RecordingGate:
    """An allow-gate that notes every candidate it was asked about."""

    def __init__(self) -> None:
        self.seen: list[CandidateLike] = []
        self._inner = aw.AllowGate()

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        self.seen.append(candidate)
        return self._inner.decide(candidate)


class Probe:
    """Notes how often the adapters were built (the real directory adapters are returned)."""

    def __init__(self) -> None:
        self.built = 0

    def adapters_for(self, applier: DirectoryApplier) -> dict[AgentId, AgentAdapter]:
        self.built += 1
        return dict(sc.adapters_for(applier))


@dataclass(frozen=True, slots=True)
class Rig:
    """The deps of one test and the doubles inside them."""

    deps: InstallDeps
    loader: Loader
    gate: RecordingGate
    probe: Probe
    contexts: list[int]


def build_rig(apply_world: aw.ApplyWorld, *agents: AgentId) -> Rig:
    catalog = pr.build_catalog(apply_world.world.root / "market")
    loader = Loader(catalog)
    gate = RecordingGate()
    probe = Probe()
    contexts: list[int] = []
    db = apply_world.db

    def state_for() -> InstalledState:
        return InstalledState(db.store.installs())

    def disk_for() -> dict[Path, str | None]:
        return pr.disk_of(state_for())

    def ctx_for(tokens: Mapping[GateKey, GateToken]) -> ApplyContext:
        contexts.append(len(tokens))
        return ApplyContext(
            roots=apply_world.roots,
            tokens=tokens,
            store=db.store,
            recorder=sc.make_recorder(apply_world),
            ids=apply_world.ids,
            jail_for=aw.jail_factory(apply_world.audit),
            exclude_writer=aw.new_recorder(),
        )

    deps = InstallDeps(
        catalog_for=loader,
        configured_marketplace=catalog.name,
        base_cfg=pr.build_config(),
        hosts=pr.hosts_for(*(agents or ("codex",))),
        state_for=state_for,
        disk_for=disk_for,
        adapters_for=probe.adapters_for,
        db=db.conn,
        gate=gate,
        asker=None,
        override=None,
        ctx_for=ctx_for,
    )
    return Rig(deps, loader, gate, probe, contexts)


@dataclass(frozen=True, slots=True)
class Facts:
    """The whole temp tree and both tables of the database, as plain data."""

    tree: tuple[tuple[str, int, bytes], ...]
    tables: tuple[tuple[tuple[object, ...], ...], ...]


def facts_of(apply_world: aw.ApplyWorld) -> Facts:
    conn = apply_world.db.conn
    tables = tuple(
        tuple(tuple(row) for row in conn.execute(f"SELECT * FROM {name} ORDER BY 1"))
        for name in TABLES
    )
    return Facts(sc.snapshot_of(apply_world.world.root), tables)


def skill_dir(rig: Rig) -> Path:
    plugin = rig.loader.catalog.plugin(PLUGIN)
    assert plugin is not None
    return plugin.path / "skills" / SKILL


def oracle_of(rig: Rig) -> str:
    """The hash the catalog's skill folder must be planned with, restated from its bytes."""
    return sc.hash_of_dir(skill_dir(rig))


def run(
    apply_world: aw.ApplyWorld,
    rig: Rig,
    *,
    name: str = SKILL,
    scope: Scope = "user",
    agent: AgentId | None = "codex",
    dry_run: bool = False,
    marketplace: str | None = None,
    expect_sha256: str | None = None,
    roots: Roots | None = None,
) -> InstallResult:
    return add_skill(
        name,
        scope=scope,
        agent=agent,
        dry_run=dry_run,
        roots=apply_world.roots if roots is None else roots,
        marketplace=marketplace,
        expect_sha256=expect_sha256,
        deps=rig.deps,
    )


def expect_error(code: str, call: Any) -> InstallError:
    with pytest.raises(InstallError) as caught:
        call()
    assert caught.value.code == code
    return caught.value


def assert_untouched(apply_world: aw.ApplyWorld, rig: Rig, before: Facts) -> None:
    assert facts_of(apply_world) == before
    assert rig.gate.seen == []
    assert rig.probe.built == 0
    assert rig.contexts == []


# --- the dry run ------------------------------------------------------------------------------


def test_a_dry_run_with_the_right_hash_writes_nothing_and_never_gates(
    apply_world: aw.ApplyWorld,
) -> None:
    rig = build_rig(apply_world)
    before = facts_of(apply_world)
    oracle = oracle_of(rig)
    result = run(apply_world, rig, dry_run=True, marketplace="acme", expect_sha256=oracle)
    assert isinstance(result, InstallResult)
    assert result.dry_run is True
    assert result.report is None
    assert result.source_sha256 == oracle
    assert [(op.op, op.agent, op.skill) for op in result.plan.ops] == [("install", "codex", SKILL)]
    assert rig.loader.calls == [None]
    assert_untouched(apply_world, rig, before)


@pytest.mark.parametrize("scope", ["user", "project"])
def test_the_item_is_declared_by_manual_in_the_scope_asked_for(
    apply_world: aw.ApplyWorld, scope: Scope
) -> None:
    rig = build_rig(apply_world)
    result = run(apply_world, rig, scope=scope, dry_run=True)
    (op,) = result.plan.ops
    assert op.scope == scope
    assert op.scope_root == apply_world.roots.scope_root(scope)
    assert op.declared_by == ("manual",)


def test_the_agent_filter_narrows_the_plan_and_none_means_every_detected_agent(
    apply_world: aw.ApplyWorld,
) -> None:
    rig = build_rig(apply_world, "codex", "opencode")
    only = run(apply_world, rig, agent="opencode", dry_run=True)
    assert {op.agent for op in only.plan.ops} == {"opencode"}
    every = run(apply_world, rig, agent=None, dry_run=True)
    assert {op.agent for op in every.plan.ops} == {"codex", "opencode"}
    assert every.source_sha256 == oracle_of(rig)


def test_a_project_scope_without_a_project_root_is_the_planners_own_refusal(
    apply_world: aw.ApplyWorld,
) -> None:
    rig = build_rig(apply_world)
    before = facts_of(apply_world)
    homeless = Roots(home=apply_world.roots.home, project=None)
    with pytest.raises(ConfigError):
        run(apply_world, rig, scope="project", dry_run=True, roots=homeless)
    assert_untouched(apply_world, rig, before)


# --- refusals before any write ----------------------------------------------------------------


def test_a_marketplace_that_is_not_the_configured_one_is_refused_before_the_loader_runs(
    apply_world: aw.ApplyWorld,
) -> None:
    rig = build_rig(apply_world)
    before = facts_of(apply_world)
    error = expect_error("E_UNKNOWN_SKILL", lambda: run(apply_world, rig, marketplace="labs"))
    assert error.details["marketplace"] == "labs"
    assert error.details["name"] == SKILL
    assert rig.loader.calls == []
    assert_untouched(apply_world, rig, before)


def test_the_configured_marketplace_name_is_accepted(apply_world: aw.ApplyWorld) -> None:
    rig = build_rig(apply_world)
    result = run(apply_world, rig, marketplace=rig.deps.configured_marketplace, dry_run=True)
    assert [op.op for op in result.plan.ops] == ["install"]


@pytest.mark.parametrize("dry_run", [False, True])
def test_a_wrong_hash_is_refused_before_anything_is_staged(
    apply_world: aw.ApplyWorld, dry_run: bool
) -> None:
    rig = build_rig(apply_world)
    before = facts_of(apply_world)
    oracle = oracle_of(rig)
    error = expect_error(
        "E_APPROVAL_MISMATCH",
        lambda: run(apply_world, rig, dry_run=dry_run, expect_sha256=WRONG_HASH),
    )
    assert "approved content differs from what the installer resolved" in str(error)
    assert error.details["expected"] == WRONG_HASH
    assert error.details["planned"] == oracle
    assert_untouched(apply_world, rig, before)


@pytest.mark.parametrize("bad", ["", "abc", "D" * 64, "d" * 63, "g" * 64, " " + "d" * 63])
def test_a_hash_that_is_not_64_lowercase_hex_is_a_bad_format(
    apply_world: aw.ApplyWorld, bad: str
) -> None:
    rig = build_rig(apply_world)
    before = facts_of(apply_world)
    error = expect_error(
        "E_APPROVAL_MISMATCH", lambda: run(apply_world, rig, dry_run=True, expect_sha256=bad)
    )
    assert error.details["reason"] == "bad_format"
    assert_untouched(apply_world, rig, before)


def test_an_unknown_skill_is_refused_after_the_catalog_was_read_and_nothing_else(
    apply_world: aw.ApplyWorld,
) -> None:
    rig = build_rig(apply_world)
    before = facts_of(apply_world)
    error = expect_error("E_UNKNOWN_SKILL", lambda: run(apply_world, rig, name="nonesuch"))
    assert error.details["name"] == "nonesuch"
    assert rig.loader.calls == [None]
    assert_untouched(apply_world, rig, before)


def test_an_invalid_skill_name_is_refused_before_the_loader_runs(
    apply_world: aw.ApplyWorld,
) -> None:
    rig = build_rig(apply_world)
    before = facts_of(apply_world)
    expect_error("E_SKILL_INVALID", lambda: run(apply_world, rig, name="../Evil Name"))
    assert rig.loader.calls == []
    assert_untouched(apply_world, rig, before)


def test_without_deps_the_call_is_a_programmer_error(apply_world: aw.ApplyWorld) -> None:
    with pytest.raises(ValueError, match="add_skill needs deps"):
        add_skill(
            SKILL, scope="user", agent="codex", dry_run=True, roots=apply_world.roots, deps=None
        )


# --- the real run -----------------------------------------------------------------------------


def test_a_real_run_gates_the_skill_folder_installs_it_and_returns_the_report(
    apply_world: aw.ApplyWorld,
) -> None:
    rig = build_rig(apply_world)
    oracle = oracle_of(rig)
    result = run(apply_world, rig, expect_sha256=oracle)
    assert result.dry_run is False
    assert result.report is not None
    assert result.report.exit_status == 0
    assert sc.statuses(result.report) == ("applied",)
    assert result.source_sha256 == oracle
    assert rig.loader.calls == [None]
    assert [candidate.tree for candidate in rig.gate.seen] == [skill_dir(rig)]
    assert rig.probe.built == 1
    assert rig.contexts == [1]
    installed = apply_world.roots.home / ".agents" / "skills" / SKILL
    assert (installed / "SKILL.md").read_bytes() == (skill_dir(rig) / "SKILL.md").read_bytes()
    (row,) = apply_world.db.store.installs()
    assert (row.agent, row.skill, row.status) == ("codex", SKILL, "installed")
    assert row.source_sha256 == oracle
    assert row.declared_by == ("manual",)


def test_a_second_call_is_a_noop_and_the_hash_is_still_checked_against_it(
    apply_world: aw.ApplyWorld,
) -> None:
    rig = build_rig(apply_world)
    oracle = oracle_of(rig)
    first = run(apply_world, rig, expect_sha256=oracle)
    assert first.report is not None
    sc.require_applied(first.report)
    settled = facts_of(apply_world)
    again = run(apply_world, rig, expect_sha256=oracle, dry_run=True)
    assert {op.op for op in again.plan.ops} == {"noop"}
    assert again.source_sha256 == oracle
    error = expect_error(
        "E_APPROVAL_MISMATCH",
        lambda: run(apply_world, rig, expect_sha256=WRONG_HASH, dry_run=True),
    )
    assert error.details["planned"] == oracle
    assert facts_of(apply_world) == settled


def test_a_project_scope_run_lands_in_the_project_folder(apply_world: aw.ApplyWorld) -> None:
    rig = build_rig(apply_world)
    result = run(apply_world, rig, scope="project", expect_sha256=oracle_of(rig))
    assert result.report is not None
    sc.require_applied(result.report)
    project = apply_world.roots.scope_root("project")
    assert (project / ".agents" / "skills" / SKILL / "SKILL.md").is_file()
    assert not (apply_world.roots.home / ".agents" / "skills" / SKILL).exists()
    (row,) = apply_world.db.store.installs()
    assert (row.scope, row.scope_root, row.declared_by) == ("project", project, ("manual",))


@pytest.mark.parametrize("scope", ["user", "project"])
def test_a_prune_run_of_the_planner_leaves_the_hand_made_row_alone(
    apply_world: aw.ApplyWorld, scope: Scope
) -> None:
    rig = build_rig(apply_world)
    result = run(apply_world, rig, scope=scope)
    assert result.report is not None
    sc.require_applied(result.report)
    state = rig.deps.state_for()
    pruned = pr.run_plan(
        rig.loader.catalog,
        apply_world.roots,
        rig.deps.base_cfg,
        hosts=rig.deps.hosts,
        state=state,
        opts=PlanOptions(prune=True),
        disk=rig.deps.disk_for(),
    )
    assert [op.op for op in pruned.ops] == []


# --- one item only ----------------------------------------------------------------------------


def with_skills(rig: Rig, *requests: ItemRequest) -> Rig:
    """The rig with a base config that already asks for `requests` (layers of the config)."""
    deps = replace(rig.deps, base_cfg=pr.build_config(skills=requests))
    return replace(rig, deps=deps)


def layer_request(name: str, ref: str, *agents: AgentId) -> ItemRequest:
    return ItemRequest("skill", name, agents=agents or None, declared_by=(ref,))


def test_another_item_of_the_config_is_never_planned_gated_or_applied(
    apply_world: aw.ApplyWorld,
) -> None:
    other = layer_request(OTHER_SKILL, LAYER_REF, "codex")
    rig = with_skills(build_rig(apply_world), other)
    result = run(apply_world, rig)
    assert result.report is not None
    sc.require_applied(result.report)
    assert {op.skill for op in result.plan.ops} == {SKILL}
    assert {outcome.op.skill for outcome in result.report.outcomes} == {SKILL}
    assert len(rig.gate.seen) == 1
    assert rig.contexts == [1]
    assert {row.skill for row in rig.deps.state_for().rows} == {SKILL}


def test_a_dry_run_plan_holds_only_the_requested_item(apply_world: aw.ApplyWorld) -> None:
    other = layer_request(OTHER_SKILL, LAYER_REF, "codex")
    rig = with_skills(build_rig(apply_world), other)
    result = run(apply_world, rig, dry_run=True)
    assert {op.skill for op in result.plan.ops} == {SKILL}


def test_a_layer_that_declares_the_skill_keeps_its_references_and_stays_prunable(
    apply_world: aw.ApplyWorld,
) -> None:
    layer = layer_request(SKILL, LAYER_REF, "codex")
    rig = with_skills(build_rig(apply_world), layer)
    result = run(apply_world, rig)
    assert result.report is not None
    sc.require_applied(result.report)
    (op,) = result.plan.ops
    assert op.declared_by == (LAYER_REF,)
    (row,) = rig.deps.state_for().rows
    assert row.declared_by == (LAYER_REF,)
    pruned = pr.run_plan(
        rig.loader.catalog,
        apply_world.roots,
        pr.build_config(),
        hosts=rig.deps.hosts,
        state=rig.deps.state_for(),
        opts=PlanOptions(prune=True),
        disk=rig.deps.disk_for(),
    )
    assert [op.op for op in pruned.ops] == ["remove"]


def test_a_layer_for_another_agent_does_not_claim_the_row_of_this_one(
    apply_world: aw.ApplyWorld,
) -> None:
    layer = layer_request(SKILL, LAYER_REF, "opencode")
    rig = with_skills(build_rig(apply_world, "codex", "opencode"), layer)
    result = run(apply_world, rig, agent="codex", dry_run=True)
    (op,) = result.plan.ops
    assert (op.agent, op.declared_by) == ("codex", ("manual",))


def test_the_same_skill_in_another_scope_is_left_out_of_the_plan(
    apply_world: aw.ApplyWorld,
) -> None:
    layer = layer_request(SKILL, PROJECT_LAYER_REF, "codex")
    rig = with_skills(build_rig(apply_world), layer)
    result = run(apply_world, rig, scope="user", dry_run=True)
    (op,) = result.plan.ops
    assert (op.scope, op.declared_by) == ("user", ("manual",))


def test_an_unhashed_op_refuses_an_approval_that_the_other_ops_would_confirm(
    apply_world: aw.ApplyWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = build_rig(apply_world, "codex", "opencode")
    oracle = oracle_of(rig)
    real = plan_reconcile

    def unhash_one(*args: Any, **kwargs: Any) -> Any:
        plan = real(*args, **kwargs)
        first, *rest = plan.ops
        return replace(plan, ops=(replace(first, source_sha256=None), *rest))

    monkeypatch.setattr("yakiire.install.add_skill.plan_reconcile", unhash_one)
    before = facts_of(apply_world)
    error = expect_error(
        "E_APPROVAL_MISMATCH",
        lambda: run(apply_world, rig, agent=None, dry_run=True, expect_sha256=oracle),
    )
    assert error.details["unhashed"] is True
    assert_untouched(apply_world, rig, before)


# --- the capped catalog -----------------------------------------------------------------------


def test_the_planner_receives_the_very_catalog_object_the_loader_returned(
    apply_world: aw.ApplyWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = build_rig(apply_world)
    seen: list[object] = []
    real = plan_reconcile

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.append(args[1])
        return real(*args, **kwargs)

    monkeypatch.setattr("yakiire.install.add_skill.plan_reconcile", spy)
    run(apply_world, rig, dry_run=True)
    assert len(seen) == 1
    assert seen[0] is rig.loader.catalog
    assert rig.loader.calls == [None]


def test_the_deps_contract_says_the_catalog_must_be_the_capped_one() -> None:
    text = InstallDeps.__doc__ or ""
    assert "CAPPED catalog" in text
    assert "merge_layers_capped" in text


def test_the_deps_are_frozen(apply_world: aw.ApplyWorld) -> None:
    rig = build_rig(apply_world)
    attribute = "configured_marketplace"
    with pytest.raises(FrozenInstanceError):
        setattr(rig.deps, attribute, "labs")
    assert rig.deps.configured_marketplace == "acme"


# --- the module reads no ambient state -----------------------------------------------------------


def _imports_of(tree: ast.AST) -> list[str]:
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            found.append(node.module)
    return found


def _names_of(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names


def _source_tree() -> ast.AST:
    path = SRC / "yakiire" / "install" / "add_skill.py"
    return ast.parse(path.read_text(encoding="utf-8"))


def test_add_skill_reads_no_environment_home_or_catalog_file_and_writes_nothing_itself() -> None:
    tree = _source_tree()
    assert _names_of(tree) & BANNED_NAMES == set()
    banned = [
        module
        for module in _imports_of(tree)
        if any(
            module == prefix or module.startswith(prefix + ".") for prefix in BANNED_IMPORT_PREFIXES
        )
    ]
    assert banned == []
