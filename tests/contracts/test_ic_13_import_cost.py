"""IC-13, import cost (priority not marked High in the plan; pinned as strictly as the others).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-13 `import yakiire.cli` imports none of ruamel, yakiire.core.lint.engine,
    yakiire.core.skillfmt.parser, yakiire.security.scanner (do NOT assert on markdown_it:
    typer/rich may import it).

What is pinned: a fresh interpreter (`python -I`, a subprocess, so nothing a test imported can
hide a module and nothing of the environment reaches it) that runs `import yakiire.cli` holds none
of those four in `sys.modules`: not the YAML library (the package `ruamel` and anything below it),
not the lint engine, not the skill parser, not the scanner. `markdown_it` is not looked at.

Three things keep that from being an empty check. The probe sees the import it is asked about
(`yakiire.cli` and `typer` are loaded). Each of the four names is a real module: imported on
purpose in the same kind of interpreter, it shows up in `sys.modules` under that name, so a module
that was renamed or moved cannot leave the ban pointing at nothing. And the commands that only
print help or the version, which a user runs most, load none of the four either: the Typer
declarations of the two groups import their engines inside the command, which is why the contract
holds.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a_ast import matching_import
from tests.contracts.helpers_a_probe import loaded_modules

FORBIDDEN: Final = (
    "ruamel",
    "yakiire.core.lint.engine",
    "yakiire.core.skillfmt.parser",
    "yakiire.security.scanner",
)
# Commands that only print help or the version: the program built, no command run.
HELP_ONLY: Final = {
    "version": ["--version"],
    "root-help": ["--help"],
    "lint-help": ["lint", "-h"],
    "scan-help": ["scan", "-h"],
    "lint-check-help": ["lint", "check", "-h"],
    "lint-stages-help": ["lint", "stages", "-h"],
    "scan-skill-help": ["scan", "skill", "-h"],
    "scan-text-help": ["scan", "text", "-h"],
    "scan-hash-help": ["scan", "hash", "-h"],
}
# Typer ends a help or version request by raising SystemExit; the probe goes on to list modules.
RUN_APP: Final = (
    "import contextlib\n"
    "import yakiire.cli\n"
    "with contextlib.suppress(SystemExit):\n"
    "    yakiire.cli.app({args!r}, prog_name='yakiire')\n"
)


def _heavy(loaded: frozenset[str]) -> list[str]:
    return sorted(name for name in loaded if matching_import(name, FORBIDDEN) is not None)


def test_a_bare_import_of_the_command_line_loads_none_of_the_heavy_modules(tmp_path: Path) -> None:
    loaded = loaded_modules("import yakiire.cli", cwd=tmp_path)
    assert _heavy(loaded) == []


def test_the_probe_sees_the_import_it_is_asked_about(tmp_path: Path) -> None:
    loaded = loaded_modules("import yakiire.cli", cwd=tmp_path)
    assert {"yakiire", "yakiire.cli", "typer", "json", "sys"} <= loaded


@pytest.mark.parametrize(
    ("statement", "present"),
    [
        ("import ruamel.yaml", "ruamel"),
        ("import yakiire.core.lint.engine", "yakiire.core.lint.engine"),
        ("import yakiire.core.skillfmt.parser", "yakiire.core.skillfmt.parser"),
        ("import yakiire.security.scanner", "yakiire.security.scanner"),
    ],
    ids=["ruamel", "lint-engine", "skill-parser", "scanner"],
)
def test_each_forbidden_name_is_a_module_that_shows_when_it_is_imported(
    tmp_path: Path, statement: str, present: str
) -> None:
    loaded = loaded_modules(statement, cwd=tmp_path)
    assert present in loaded
    assert present in _heavy(loaded)


@pytest.mark.parametrize("command", HELP_ONLY)
def test_a_command_that_only_prints_help_loads_none_of_the_heavy_modules(
    tmp_path: Path, command: str
) -> None:
    loaded = loaded_modules(RUN_APP.format(args=HELP_ONLY[command]), cwd=tmp_path)
    assert "yakiire.cli" in loaded
    assert _heavy(loaded) == []
