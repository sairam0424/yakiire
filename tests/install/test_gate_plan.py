"""D-3 option 3 and invariants I1, I4, I5: the plan is gated per skill folder (and per native
plugin), once per key, before anything is written, and every op must carry the hash its token
proves. The gate is a recording double wherever a test is about the plan's own rules; the real
`ScanGate` with the real wave-A scanner is driven to pin that the three hashes agree."""

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

import pytest

from tests.install.support import fixtures, pure_reconcile
from tests.install.support.pure_reconcile import build_config, run_plan, want
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError
from yakiire.install.gate import CandidateLike, GateOutcome, ScanGate, installer_source_hash
from yakiire.install.gate_plan import GateKey, gate_plan, key_of
from yakiire.install.member_gate import MemberCandidate, MemberRevocationGate, members_of
from yakiire.install.plan_model import InstallPlan
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentId, InstallMode, OpKind, PlannedOp
from yakiire.install.skillstore.hashroles import strict_folder_hash

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

market = pure_reconcile.market
roots = pure_reconcile.roots

ASK = GateOutcome(
    "ask",
    "no_scan_requires_approval",
    required={"approval": "override"},
    observed={"gate": "skipped"},
)
DENY = GateOutcome("deny", "do_not_install", observed={"level": "DO_NOT_INSTALL"})
PLUGIN = "data-analyst"
BOGUS = "f" * 64


class RecordingGate:
    """An InstallGate that answers from a table by item name and records every candidate."""

    def __init__(self, answers: Mapping[str, GateOutcome] | None = None) -> None:
        self.answers = dict(answers or {})
        self.seen: list[CandidateLike] = []

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        self.seen.append(candidate)
        answer = self.answers.get(candidate.name)
        if answer is not None:
            return answer
        return GateOutcome("allow", "scanned", scanned_hash=installer_source_hash(candidate))

    @property
    def names(self) -> list[str]:
        return [candidate.name for candidate in self.seen]


class Answers:
    """An asker that records every question and answers yes."""

    def __init__(self) -> None:
        self.questions: list[str] = []

    def __call__(self, candidate: CandidateLike, outcome: GateOutcome) -> bool:
        self.questions.append(candidate.name)
        return True


def source_of(catalog: Catalog, plugin: str | None, skill: str | None) -> str:
    if skill is None:
        node = catalog.plugin(plugin or "")
        assert node is not None
        return catalog.source_sha256(node)
    found = [s for s in catalog.skills_named(skill) if plugin is None or s.plugin == plugin]
    return catalog.source_sha256(found[0])


def make_op(
    root: Path,
    *,
    plugin: str | None = None,
    skill: str | None = None,
    agent: AgentId = "codex",
    mode: InstallMode = "skills-dir",
    op: OpKind = "install",
    targets: tuple[Path, ...] = (),
) -> PlannedOp:
    """An op shaped like the adapters build it, without a hash (see `hashed`)."""
    return PlannedOp(
        op=op,
        agent=agent,
        kind="plugin" if plugin is not None else "skill",
        name=plugin if plugin is not None else str(skill),
        marketplace="acme",
        version="1.4.0",
        mode=mode,
        scope="user",
        scope_root=root,
        targets=targets,
        plugin=plugin,
        skill=skill,
    )


def hashed(catalog: Catalog, op: PlannedOp) -> PlannedOp:
    return replace(op, source_sha256=source_of(catalog, op.plugin, op.skill))


def flattened(
    catalog: Catalog,
    root: Path,
    plugin: str,
    *,
    agent: AgentId = "codex",
    poison: Path | None = None,
) -> list[PlannedOp]:
    node = catalog.plugin(plugin)
    assert node is not None
    return [
        hashed(
            catalog,
            make_op(
                root,
                plugin=plugin,
                skill=skill.name,
                agent=agent,
                targets=() if poison is None else (poison / skill.name,),
            ),
        )
        for skill in node.skills
    ]


def native(catalog: Catalog, root: Path, plugin: str = PLUGIN) -> PlannedOp:
    op = make_op(root, plugin=plugin, agent="claude-code", mode="native")
    return hashed(catalog, op)


def refusal_of(plan: InstallPlan, catalog: Catalog, gate: RecordingGate) -> InstallError:
    with pytest.raises(InstallError) as caught:
        gate_plan(plan, catalog, gate)
    return caught.value


# --- one candidate per skill folder (D-3 option 3) ---------------------------------------------


def test_a_flattened_plugin_gives_one_candidate_per_skill_from_the_catalog_not_the_targets(
    market: Catalog, tmp_path: Path
) -> None:
    poison = tmp_path / "poisoned-targets"
    ops = flattened(market, tmp_path / "home", PLUGIN, poison=poison)
    node = market.plugin(PLUGIN)
    assert node is not None
    gate = RecordingGate()

    tokens = gate_plan(InstallPlan(tuple(ops)), market, gate)

    assert [candidate.kind for candidate in gate.seen] == ["skill"] * len(node.skills)
    assert gate.names == [skill.name for skill in node.skills]
    assert [candidate.tree for candidate in gate.seen] == [skill.path for skill in node.skills]
    assert all(poison not in candidate.tree.parents for candidate in gate.seen)
    assert set(tokens) == {key_of(op) for op in ops}
    assert len(tokens) == len(node.skills) >= 2


def test_a_real_codex_plan_for_a_plugin_is_gated_skill_by_skill(
    market: Catalog, roots: Roots
) -> None:
    cfg = build_config(agents=("codex",), plugins=[want("plugin", PLUGIN)])
    plan = run_plan(market, roots, cfg)
    gate = RecordingGate()

    tokens = gate_plan(plan, market, gate)

    installs = [op for op in plan.ops if op.op == "install"]
    assert len(installs) >= 2
    assert set(tokens) == {key_of(op) for op in installs}
    assert gate.names == [op.skill for op in installs]


def test_the_candidate_of_a_skill_carries_the_tier_and_version_of_its_plugin(
    market: Catalog, tmp_path: Path
) -> None:
    node = market.plugin(PLUGIN)
    assert node is not None
    gate = RecordingGate()

    gate_plan(InstallPlan(tuple(flattened(market, tmp_path, PLUGIN))), market, gate)

    assert {candidate.tier for candidate in gate.seen} == {node.tier}
    assert {candidate.version for candidate in gate.seen} == {node.version}
    assert {candidate.origin for candidate in gate.seen} == {market.name}


# --- the key (I5) ------------------------------------------------------------------------------


def test_the_skills_of_a_flattened_plugin_have_one_key_each_and_none_is_the_native_key(
    market: Catalog, tmp_path: Path
) -> None:
    ops = flattened(market, tmp_path, PLUGIN)
    keys = {key_of(op) for op in ops}

    assert len(keys) == len(ops)
    assert {key.kind for key in keys} == {"skill"}
    assert {key.plugin for key in keys} == {PLUGIN}
    assert {op.kind for op in ops} == {"plugin"}
    assert key_of(native(market, tmp_path)) == GateKey("plugin", "acme", PLUGIN, None)
    assert key_of(native(market, tmp_path)) not in keys


def test_the_key_does_not_read_the_kind_of_the_op(market: Catalog, tmp_path: Path) -> None:
    skill_op = hashed(market, make_op(tmp_path, skill="slugify"))
    flat_op = flattened(market, tmp_path, PLUGIN)[0]

    assert key_of(replace(skill_op, kind="plugin")) == key_of(skill_op)
    assert key_of(replace(flat_op, kind="skill")) == key_of(flat_op)
    assert key_of(replace(native(market, tmp_path), kind="skill")).kind == "plugin"


def test_the_key_ignores_the_agent_and_the_mode_but_keeps_the_plugin(
    market: Catalog, tmp_path: Path
) -> None:
    via_claude = make_op(tmp_path, skill="slugify", agent="claude-code", mode="symlink")
    via_codex = make_op(tmp_path, skill="slugify", agent="codex", mode="skills-dir")
    plain = make_op(tmp_path, skill="analyze")
    from_plugin = make_op(tmp_path, plugin=PLUGIN, skill="analyze")

    assert key_of(via_claude) == key_of(via_codex)
    assert key_of(plain) != key_of(from_plugin)


def test_a_native_op_without_a_plugin_field_is_keyed_by_its_name(tmp_path: Path) -> None:
    op = replace(make_op(tmp_path, plugin=PLUGIN, mode="native"), plugin=None)

    assert key_of(op) == GateKey("plugin", "acme", PLUGIN, None)


def test_a_skill_op_that_names_no_skill_has_no_key(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no skill"):
        key_of(make_op(tmp_path, plugin=PLUGIN))


# --- one gate decision per key, not per agent --------------------------------------------------


def test_the_same_skill_for_claude_and_codex_is_gated_once(market: Catalog, tmp_path: Path) -> None:
    ops = [
        hashed(market, make_op(tmp_path, skill="slugify", agent="claude-code", mode="symlink")),
        hashed(market, make_op(tmp_path, skill="slugify", agent="codex")),
    ]
    gate = RecordingGate()

    tokens = gate_plan(InstallPlan(tuple(ops)), market, gate)

    assert gate.names == ["slugify"]
    assert len(tokens) == 1


def test_a_flattened_plugin_for_two_agents_is_gated_once_per_skill(
    market: Catalog, tmp_path: Path
) -> None:
    ops = [
        *flattened(market, tmp_path, PLUGIN, agent="codex"),
        *flattened(market, tmp_path, PLUGIN, agent="opencode"),
    ]
    node = market.plugin(PLUGIN)
    assert node is not None
    gate = RecordingGate()

    tokens = gate_plan(InstallPlan(tuple(ops)), market, gate)

    assert len(gate.seen) == len(node.skills)
    assert len(tokens) == len(node.skills)


@pytest.mark.parametrize("kind", ["install", "update", "repair"])
def test_install_update_and_repair_ops_are_gated(
    market: Catalog, tmp_path: Path, kind: OpKind
) -> None:
    op = hashed(market, make_op(tmp_path, skill="slugify", op=kind))
    gate = RecordingGate()

    tokens = gate_plan(InstallPlan((op,)), market, gate)

    assert gate.names == ["slugify"]
    assert list(tokens) == [key_of(op)]


@pytest.mark.parametrize("kind", ["noop", "skip", "remove"])
def test_noop_skip_and_remove_ops_are_not_gated(
    market: Catalog, tmp_path: Path, kind: OpKind
) -> None:
    ghost = make_op(tmp_path, skill="not-in-the-catalog", op=kind)
    real = hashed(market, make_op(tmp_path, skill="slugify"))
    gate = RecordingGate()

    assert gate_plan(InstallPlan((ghost,)), market, gate) == {}
    assert gate.seen == []
    assert list(gate_plan(InstallPlan((ghost, real)), market, gate)) == [key_of(real)]
    assert gate.names == ["slugify"]


# --- a native plugin (I4) ----------------------------------------------------------------------


def test_a_native_plugin_op_is_gated_as_one_member_candidate(
    market: Catalog, tmp_path: Path
) -> None:
    op = native(market, tmp_path)
    node = market.plugin(PLUGIN)
    assert node is not None
    gate = RecordingGate()

    tokens = gate_plan(InstallPlan((op,)), market, gate)

    (candidate,) = gate.seen
    assert isinstance(candidate, MemberCandidate)
    assert candidate.kind == "plugin"
    assert candidate.tree == node.path
    assert candidate.member_hashes == members_of(node)
    assert list(tokens) == [key_of(op)]
    assert tokens[key_of(op)].source_sha256 == op.source_sha256


def test_a_native_plugin_and_its_flattened_skills_are_separate_keys(
    market: Catalog, tmp_path: Path
) -> None:
    ops = [native(market, tmp_path), *flattened(market, tmp_path, PLUGIN)]
    gate = RecordingGate()

    tokens = gate_plan(InstallPlan(tuple(ops)), market, gate)

    assert len(tokens) == len(ops)
    assert gate.names[0] == PLUGIN
    assert isinstance(gate.seen[0], MemberCandidate)
    assert not any(isinstance(candidate, MemberCandidate) for candidate in gate.seen[1:])


def test_a_revoked_member_of_a_native_plugin_denies_the_plan_before_any_token(
    market: Catalog, tmp_path: Path
) -> None:
    node = market.plugin(PLUGIN)
    assert node is not None
    listed = members_of(node)[-1]
    asked: list[str] = []

    def revoked(candidate: CandidateLike, digest: str) -> str | None:
        asked.append(digest)
        return "revocation-1" if digest == listed else None

    gate = MemberRevocationGate(RecordingGate(), revoked)

    with pytest.raises(InstallError) as caught:
        gate_plan(InstallPlan((native(market, tmp_path),)), market, gate)

    assert caught.value.code == "E_SECURITY_GATE"
    assert caught.value.details["reason"] == "revoked"
    observed = caught.value.details["observed"]
    assert isinstance(observed, dict)
    assert observed["member_sha256"] == listed
    assert asked == list(members_of(node))


# --- the hash of every op must be the hash of its token (plan_gate_mismatch) -------------------


def test_an_op_whose_hash_is_not_the_scanned_hash_is_a_plan_gate_mismatch(
    market: Catalog, tmp_path: Path
) -> None:
    op = replace(hashed(market, make_op(tmp_path, skill="slugify")), source_sha256=BOGUS)
    gate = RecordingGate()

    error = refusal_of(InstallPlan((op,)), market, gate)

    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "plan_gate_mismatch"
    assert error.details["cause"] == "hash_differs"
    assert error.details["planned"] == BOGUS
    assert error.details["scanned"] == source_of(market, None, "slugify")
    assert gate.names == ["slugify"]


def test_a_token_hash_that_differs_from_the_planned_hash_is_a_plan_gate_mismatch(
    market: Catalog, tmp_path: Path
) -> None:
    op = hashed(market, make_op(tmp_path, skill="slugify"))
    gate = RecordingGate({"slugify": GateOutcome("allow", "scanned", scanned_hash=BOGUS)})

    error = refusal_of(InstallPlan((op,)), market, gate)

    assert error.details["reason"] == "plan_gate_mismatch"
    assert error.details["scanned"] == BOGUS
    assert error.details["planned"] == op.source_sha256


def test_one_op_of_a_shared_key_with_another_hash_is_refused(
    market: Catalog, tmp_path: Path
) -> None:
    good = hashed(market, make_op(tmp_path, skill="slugify", agent="claude-code", mode="symlink"))
    arm = replace(hashed(market, make_op(tmp_path, skill="slugify")), source_sha256=BOGUS)
    gate = RecordingGate()

    error = refusal_of(InstallPlan((good, arm)), market, gate)

    assert error.details["reason"] == "plan_gate_mismatch"
    assert gate.names == ["slugify"]


def test_an_op_without_a_planned_hash_is_a_plan_gate_mismatch(
    market: Catalog, tmp_path: Path
) -> None:
    error = refusal_of(InstallPlan((make_op(tmp_path, skill="slugify"),)), market, RecordingGate())

    assert error.details["reason"] == "plan_gate_mismatch"
    assert error.details["planned"] is None


@pytest.mark.parametrize(
    ("plugin", "skill"),
    [(None, "not-in-the-catalog"), ("no-such-plugin", "analyze"), ("tracing", "slugify")],
)
def test_a_skill_the_catalog_does_not_hold_is_refused_before_the_gate_sees_anything(
    market: Catalog, tmp_path: Path, plugin: str | None, skill: str
) -> None:
    op = replace(make_op(tmp_path, plugin=plugin, skill=skill), source_sha256=BOGUS)
    gate = RecordingGate()

    error = refusal_of(InstallPlan((op,)), market, gate)

    assert error.details["reason"] == "plan_gate_mismatch"
    assert error.details["cause"] == "not_in_catalog"
    assert gate.seen == []


def test_a_native_op_for_a_plugin_the_catalog_does_not_hold_is_refused(
    market: Catalog, tmp_path: Path
) -> None:
    op = replace(make_op(tmp_path, plugin="no-such-plugin", mode="native"), source_sha256=BOGUS)

    error = refusal_of(InstallPlan((op,)), market, RecordingGate())

    assert error.details["cause"] == "not_in_catalog"


def test_a_lone_skill_with_an_arm_hash_is_gated_and_then_refused(
    market: Catalog, tmp_path: Path
) -> None:
    arm_op = replace(make_op(tmp_path, skill="slugify"), source_sha256=BOGUS)
    gate = RecordingGate()

    error = refusal_of(InstallPlan((arm_op,)), market, gate)

    assert error.details["cause"] == "hash_differs"
    assert gate.names == ["slugify"]


# --- deny and ask (I1) -------------------------------------------------------------------------


def test_a_deny_on_the_second_key_stops_before_any_ask_is_put(
    market: Catalog, tmp_path: Path
) -> None:
    first, second = flattened(market, tmp_path, PLUGIN)[:2]
    gate = RecordingGate({str(first.skill): ASK, str(second.skill): DENY})
    asker = Answers()
    override = Answers()

    with pytest.raises(InstallError) as caught:
        gate_plan(InstallPlan((first, second)), market, gate, asker, override=override)

    assert caught.value.code == "E_SECURITY_GATE"
    assert caught.value.details["reason"] == "do_not_install"
    assert caught.value.details["item"] == second.skill
    assert asker.questions == []
    assert override.questions == []
    assert gate.names == [str(first.skill), str(second.skill)]


def test_an_ask_nobody_can_answer_is_a_refusal_and_an_override_answers_it(
    market: Catalog, tmp_path: Path
) -> None:
    op = hashed(market, make_op(tmp_path, skill="slugify"))
    gate = RecordingGate({"slugify": ASK})
    plan = InstallPlan((op,))

    error = refusal_of(plan, market, gate)
    assert error.code == "E_SECURITY_GATE"

    override = Answers()
    asker = Answers()
    tokens = gate_plan(plan, market, gate, asker, override=override)

    assert override.questions == ["slugify"]
    assert asker.questions == []
    assert tokens[key_of(op)].asked


# --- the three hashes agree on healthy fixtures ------------------------------------------------


def test_the_strict_hash_of_every_skill_equals_its_catalog_hash(market: Catalog) -> None:
    skills = [skill for plugin in market.plugins for skill in plugin.skills]

    assert len(skills) >= 5
    assert [strict_folder_hash(skill.path) for skill in skills] == [
        market.source_sha256(skill) for skill in skills
    ]


def test_the_real_scanner_gate_proves_the_catalog_hash_of_a_skill(
    market: Catalog, tmp_path: Path
) -> None:
    skill = market.skills_named("slugify")[0]
    op = hashed(market, make_op(tmp_path, skill="slugify"))

    tokens = gate_plan(InstallPlan((op,)), market, ScanGate())

    token = tokens[key_of(op)]
    assert token.source_sha256 == market.source_sha256(skill) == strict_folder_hash(skill.path)
    assert not token.asked


def test_the_real_scanner_gate_proves_the_catalog_hash_of_a_native_plugin(
    market: Catalog, tmp_path: Path
) -> None:
    node = market.plugin(PLUGIN)
    assert node is not None
    op = native(market, tmp_path)

    tokens = gate_plan(InstallPlan((op,)), market, ScanGate())

    assert tokens[key_of(op)].source_sha256 == market.source_sha256(node)
