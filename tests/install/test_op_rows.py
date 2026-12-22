"""The row of an applied op (S03 W8-U4b): hashes from the proofs, targets by mode, ids and versions.

The source hash is the gate's, the installed hash is the one measured after the copy; a plan hash
never reaches a row.
"""

import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from tests.install.support import fixtures
from tests.install.support.skills import write_tree
from yakiire.install.native_gate import NativeVerdict
from yakiire.install.op_rows import require_sha256, row_for, row_id_for, target_of
from yakiire.install.plan_model import op_key
from yakiire.install.seam import (
    AgentId,
    InstalledRow,
    InstallMode,
    ItemKind,
    OpKind,
    OpResult,
    PlannedOp,
)
from yakiire.install.skillstore.hashroles import strict_folder_hash

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

ROOT = Path("/golden/scope")
CANONICAL = ROOT / ".agents" / "skills" / "slugify"
LINK = ROOT / ".claude" / "skills" / "slugify"
REGISTERED = Path("/golden/claude/plugins/cache/acme/acme-tools/2.0.0")
SOURCE = "a" * 64
INSTALLED = "b" * 64
PLANNED_INSTALLED = "c" * 64
PLANNED_SOURCE = "d" * 64
ROW_ID = "01JROWFRESH000000000000000"


def make_op(
    *,
    op: OpKind = "install",
    agent: AgentId = "codex",
    kind: ItemKind = "skill",
    mode: InstallMode = "skills-dir",
    targets: tuple[Path, ...] = (CANONICAL,),
    version: str | None = "1.2.0",
    plugin: str | None = None,
    skill: str | None = "slugify",
    declared_by: tuple[str, ...] = ("manual",),
) -> PlannedOp:
    return PlannedOp(
        op,
        agent,
        kind,
        "slugify",
        "acme",
        version,
        mode,
        "user",
        ROOT,
        targets=targets,
        plugin=plugin,
        skill=skill,
        source_sha256=PLANNED_SOURCE,
        installed_sha256=PLANNED_INSTALLED,
        declared_by=declared_by,
    )


def applied(op: PlannedOp, installed: str | None = INSTALLED) -> OpResult:
    return OpResult(op, True, installed)


def native_op(*, op: OpKind = "install") -> PlannedOp:
    return PlannedOp(
        op,
        "claude-code",
        "plugin",
        "acme-tools",
        "acme",
        "2.0.0",
        "native",
        "user",
        ROOT,
        plugin="acme-tools",
        declared_by=("layer:team",),
    )


STORED = InstalledRow(
    id="01JSTORED0000000000000000",
    scope="user",
    scope_root=ROOT,
    agent="codex",
    kind="skill",
    marketplace="acme",
    version="1.0.0",
    source_sha256="e" * 64,
    installed_sha256="f" * 64,
    mode="skills-dir",
    target_path=CANONICAL,
    status="installed",
    declared_by=("layer:old",),
    skill="slugify",
    installed_at="2026-11-10T00:00:00.000Z",
    updated_at="2026-11-10T00:00:00.000Z",
)


def test_a_skills_dir_row_has_the_canonical_target_and_the_proved_hashes() -> None:
    op = make_op()
    row = row_for(
        op,
        applied(op),
        source_sha256=SOURCE,
        installed_sha256=INSTALLED,
        target_path=target_of(op),
        row_id=ROW_ID,
    )
    assert row.target_path == CANONICAL
    assert (row.source_sha256, row.installed_sha256) == (SOURCE, INSTALLED)
    assert (row.id, row.status, row.version, row.mode) == (
        ROW_ID,
        "installed",
        "1.2.0",
        "skills-dir",
    )
    assert (row.scope, row.scope_root, row.agent) == ("user", ROOT, "codex")
    assert (row.kind, row.marketplace, row.plugin, row.skill) == ("skill", "acme", None, "slugify")
    assert row.declared_by == ("manual",)
    assert row.key == op_key(op)


def test_a_symlink_row_has_the_link_as_its_target() -> None:
    op = make_op(agent="claude-code", mode="symlink", targets=(LINK,))
    row = row_for(
        op,
        applied(op),
        source_sha256=SOURCE,
        installed_sha256=INSTALLED,
        target_path=target_of(op),
        row_id=ROW_ID,
    )
    assert row.target_path == LINK
    assert row.mode == "symlink"
    assert row.key == op_key(op)


def test_a_native_row_has_the_registry_install_path_and_the_verified_hash() -> None:
    op = native_op()
    verdict = NativeVerdict(REGISTERED, INSTALLED)
    row = row_for(
        op,
        applied(op, None),
        source_sha256=SOURCE,
        installed_sha256=verdict.installed_sha256,
        target_path=target_of(op, verdict),
        row_id=ROW_ID,
    )
    assert row.target_path == REGISTERED
    assert (row.kind, row.plugin, row.skill, row.mode) == ("plugin", "acme-tools", None, "native")
    assert row.declared_by == ("layer:team",)
    assert row.key == op_key(op)


def test_a_flattened_plugin_skill_follows_its_mode_not_its_kind() -> None:
    op = make_op(kind="plugin", plugin="acme-tools", skill="slugify")
    assert op.kind == "plugin"
    assert target_of(op) == CANONICAL


def test_target_of_refuses_the_calls_that_cannot_name_a_target() -> None:
    with pytest.raises(ValueError, match="verified registry entry"):
        target_of(native_op())
    with pytest.raises(ValueError, match="does not take a native verdict"):
        target_of(make_op(), NativeVerdict(REGISTERED, INSTALLED))
    with pytest.raises(ValueError, match="has no target"):
        target_of(make_op(targets=()))


def test_the_hashes_come_from_the_proofs_never_from_the_plan() -> None:
    op = make_op()
    row = row_for(
        op,
        applied(op),
        source_sha256=SOURCE,
        installed_sha256=INSTALLED,
        target_path=CANONICAL,
        row_id=ROW_ID,
    )
    assert op.installed_sha256 == PLANNED_INSTALLED
    assert row.installed_sha256 != op.installed_sha256
    assert row.source_sha256 != op.source_sha256


def test_the_source_and_installed_hashes_differ_for_a_skill_with_evals(tmp_path: Path) -> None:
    source = tmp_path / "source" / "slugify"
    write_tree(
        source,
        {"SKILL.md": "---\nname: slugify\n---\nbody\n", "yakiire-evals/case.md": "an eval\n"},
    )
    copy = tmp_path / "copy" / "slugify"
    shutil.copytree(source, copy, ignore=shutil.ignore_patterns("yakiire-evals"))
    source_hash, installed_hash = strict_folder_hash(source), strict_folder_hash(copy)
    assert source_hash != installed_hash
    op = make_op()
    row = row_for(
        op,
        applied(op, installed_hash),
        source_sha256=source_hash,
        installed_sha256=installed_hash,
        target_path=copy,
        row_id=ROW_ID,
    )
    assert (row.source_sha256, row.installed_sha256) == (source_hash, installed_hash)


@pytest.mark.parametrize("missing", [None, "", "B" * 64, "b" * 63, "g" * 64])
def test_a_missing_or_malformed_installed_hash_is_refused(missing: str | None) -> None:
    op = make_op()
    with pytest.raises(ValueError, match="installed_sha256"):
        row_for(
            op,
            applied(op, None),
            source_sha256=SOURCE,
            installed_sha256=missing,
            target_path=CANONICAL,
            row_id=ROW_ID,
        )


def test_a_malformed_source_hash_is_refused() -> None:
    op = make_op()
    with pytest.raises(ValueError, match="source_sha256"):
        row_for(
            op,
            applied(op),
            source_sha256="not-a-hash",
            installed_sha256=INSTALLED,
            target_path=CANONICAL,
            row_id=ROW_ID,
        )


def test_an_installed_hash_that_differs_from_the_adapters_is_refused() -> None:
    op = make_op()
    with pytest.raises(ValueError, match="differs from the hash the adapter reported"):
        row_for(
            op,
            applied(op, "9" * 64),
            source_sha256=SOURCE,
            installed_sha256=INSTALLED,
            target_path=CANONICAL,
            row_id=ROW_ID,
        )


def test_a_failed_op_has_no_row() -> None:
    op = make_op()
    with pytest.raises(ValueError, match="no row to record"):
        row_for(
            op,
            OpResult(op, False, None, "E_LOCAL_MODIFICATION"),
            source_sha256=SOURCE,
            installed_sha256=INSTALLED,
            target_path=CANONICAL,
            row_id=ROW_ID,
        )


def test_an_update_reuses_the_stored_row_id_and_a_new_install_takes_the_fresh_one() -> None:
    stored = STORED
    assert row_id_for(stored, ROW_ID) == stored.id
    assert row_id_for(None, ROW_ID) == ROW_ID
    with pytest.raises(ValueError, match="fresh id"):
        row_id_for(None, "")


def test_an_update_without_a_version_takes_the_stored_one() -> None:
    op = make_op(op="update", version=None, declared_by=())
    stored = STORED
    row = row_for(
        op,
        applied(op),
        source_sha256=SOURCE,
        installed_sha256=INSTALLED,
        target_path=CANONICAL,
        row_id=row_id_for(stored, ROW_ID),
        existing=stored,
    )
    assert (row.id, row.version, row.declared_by) == (stored.id, "1.0.0", ("layer:old",))


def test_a_version_is_never_invented() -> None:
    op = make_op(version=None)
    with pytest.raises(ValueError, match="no version"):
        row_for(
            op,
            applied(op),
            source_sha256=SOURCE,
            installed_sha256=INSTALLED,
            target_path=CANONICAL,
            row_id=ROW_ID,
        )


def test_a_stored_row_of_another_install_is_refused() -> None:
    op = make_op()
    other = replace(STORED, agent="opencode")
    with pytest.raises(ValueError, match="key of another install"):
        row_for(
            op,
            applied(op),
            source_sha256=SOURCE,
            installed_sha256=INSTALLED,
            target_path=CANONICAL,
            row_id=ROW_ID,
            existing=other,
        )


def test_a_removed_status_is_passed_through() -> None:
    op = make_op(op="remove")
    row = row_for(
        op,
        applied(op),
        source_sha256=SOURCE,
        installed_sha256=INSTALLED,
        target_path=CANONICAL,
        row_id=ROW_ID,
        status="removed",
    )
    assert row.status == "removed"


def test_require_sha256_accepts_only_lowercase_hex() -> None:
    assert require_sha256(SOURCE, "x") == SOURCE
    for bad in (None, "", "A" * 64, "a" * 65):
        with pytest.raises(ValueError, match="64 lowercase hex"):
            require_sha256(bad, "x")
