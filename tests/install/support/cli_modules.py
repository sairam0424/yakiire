"""The closed, named file sets of the W9 installer apps, shared by the cold-import and static tests.

Names are listed, never globbed: W10 builds `cli_sync.py` in a parallel worktree and it must stay
out of the rules of this wave, and a glob would also let a renamed module slip out of the scan
unseen. `tests/install/test_cli_static_rules.py` asserts that every listed file exists. A W9 module
added later must be added here by name.
"""

from collections.abc import Iterable
from pathlib import Path
from typing import Final

REPO_ROOT: Final = Path(__file__).resolve().parents[3]
INSTALL_DIR: Final = REPO_ROOT / "src" / "yakiire" / "install"
TESTS_DIR: Final = REPO_ROOT / "tests" / "install"

# The W9 source modules, by file name.
W9_SOURCE_FILES: Final = (
    "cli.py",
    "cli_args.py",
    "cli_ask.py",
    "cli_deps.py",
    "cli_exit.py",
    "cli_help.py",
    "cli_out.py",
    "cli_install.py",
    "cli_report.py",
    "cli_items.py",
    "cli_agent.py",
    "cli_persona.py",
    "cli_config.py",
    "auto_sync.py",
    "run_items.py",
    "persona_edit.py",
    "doctor_checks.py",
)

# The W9 test and support modules, by path under tests/install.
W9_TEST_FILES: Final = (
    "support/agent_cli.py",
    "support/cli_env.py",
    "support/cli_install_rig.py",
    "support/cli_modules.py",
    "support/cli_world.py",
    "support/doctor_state.py",
    "support/items_cli.py",
    "support/items_rig.py",
    "support/persona_rig.py",
    "test_auto_sync_callers_static.py",
    "test_auto_sync_policy.py",
    "test_cli_agent_list_detect.py",
    "test_cli_agent_run.py",
    "test_cli_apps_shape.py",
    "test_cli_args.py",
    "test_cli_ask_binding.py",
    "test_cli_cold_import.py",
    "test_cli_config.py",
    "test_cli_deps_inert.py",
    "test_cli_exit.py",
    "test_cli_help_wording.py",
    "test_cli_install_gate_flags.py",
    "test_cli_install_noscan_yes.py",
    "test_cli_install_output_boundary.py",
    "test_cli_install_pins.py",
    "test_cli_install.py",
    "test_cli_items_noscan_yes.py",
    "test_cli_items.py",
    "test_cli_out_scrub.py",
    "test_cli_persona.py",
    "test_cli_same_rules_both_paths.py",
    "test_cli_static_rules.py",
    "test_doctor_checks_file_only.py",
    "test_doctor_checks.py",
    "test_persona_edit.py",
    "test_run_items_only_the_item.py",
    "test_run_items_reconcile.py",
)

# The install engine, by module name; a name here covers the module and everything below it.
ENGINE_MODULES: Final = (
    "yakiire.install.apply",
    "yakiire.install.gate",
    "yakiire.install.adapters",
    "yakiire.install.store",
    "yakiire.install.reconcile",
    "yakiire.install.layers",
    "yakiire.install.fsjail",
    "yakiire.install.skillstore",
    "yakiire.install.catalog",
    "yakiire.install.lockfile",
    "yakiire.install.events",
    "yakiire.install.runner",
    "yakiire.install.detect",
    "sqlite3",
    "ruamel",
    "yakiire.security.scanner",
)

W9_MODULES: Final = tuple(f"yakiire.install.{Path(name).stem}" for name in W9_SOURCE_FILES)


def is_named(module: str, roots: Iterable[str]) -> bool:
    """True when `module` is one of `roots` or lives below one of them."""
    return any(module == root or module.startswith(f"{root}.") for root in roots)
