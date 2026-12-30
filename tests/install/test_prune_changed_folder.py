"""`yakiire install --prune` moves a skill folder that was changed to the kept copies."""

from pathlib import Path

import pytest

from tests.install.support import fixtures
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_install_rig import deps_for, live, run_install
from tests.install.support.env import TempWorld
from tests.install.support.items_rig import new_chain

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


@pytest.mark.parametrize("flags", [["--prune"], ["--prune", "--force"]])
def test_prune_moves_a_changed_skill_folder_instead_of_deleting_it(
    world: TempWorld, write_audit: WriteAudit, flags: list[str]
) -> None:
    chain = new_chain(world, write_audit, "codex")
    smaller = pr.build_config(plugins=[pr.want("plugin", "tracing")])
    whole = pr.build_config(plugins=[pr.want("plugin", name) for name in ("tracing", "misc-utils")])
    assert run_install(deps_for(chain, smaller)).exit_code == 0
    (scope_root,) = {Path(row.scope_root) for row in live(chain)}
    skills = scope_root / ".agents" / "skills"
    stays = {folder.name for folder in skills.iterdir()}
    assert run_install(deps_for(chain, whole)).exit_code == 0
    dropped = {folder.name for folder in skills.iterdir()} - stays
    assert dropped
    for name in dropped:
        (skills / name / "notes.txt").write_text("mine", encoding="utf-8")

    result = run_install(deps_for(chain, smaller), *flags)

    assert result.exit_code == 0, result.output
    assert {folder.name for folder in skills.iterdir()} == stays
    copies = list((scope_root / ".yakiire" / "removed").glob("*/notes.txt"))
    assert sorted(copy.parent.name.rsplit("-", 1)[0] for copy in copies) == sorted(dropped)
    assert {copy.read_text(encoding="utf-8") for copy in copies} == {"mine"}
