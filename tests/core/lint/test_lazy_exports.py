"""The lazy export module of `yakiire.core.lint` (PEP 562), and what each submodule imports.

The package promises nine names of the plan (`lint_paths`, `lint_skill`, `list_rules`,
`register_rule`, `LintContext`, `LintReport`, `SkillResult`, `Finding`, `RuleSpec`) and two more
that the in-process registry needs (`Rule`, `PluginRule`). Importing the package loads no submodule;
a name imports its own module the first time it is used and is the very object that module
defines. Neither the YAML library nor the Markdown parser is loaded by any module of the engine core
at import time (they are imported inside the functions that use them), and the command line root
never loads the engine. Each probe runs in a fresh interpreter, because `sys.modules` of the test
run is not clean.
"""

import importlib
import subprocess
import sys

import pytest

import yakiire.core.lint as lint
from tests.support.paths import SRC

PACKAGE = "yakiire.core.lint"
HOLDERS = {
    "lint_paths": "engine",
    "lint_skill": "engine",
    "list_rules": "registry",
    "register_rule": "registry",
    "LintContext": "models",
    "LintReport": "models",
    "SkillResult": "models",
    "Finding": "models",
    "RuleSpec": "models",
    "Rule": "models",
    "PluginRule": "models",
}
SUBMODULES = ["models", "catalog", "gate", "registry", "suppress", "runner", "engine"]
LIBRARIES = ("ruamel", "markdown_it", "typer")


def _probe(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, cwd=SRC, check=False
    )


def _loaded(prefixes: tuple[str, ...]) -> str:
    return (
        f"print(','.join(sorted(k for k in sys.modules if any(k == p or k.startswith(p + '.') "
        f"for p in {prefixes!r}))))"
    )


def test_the_export_map_is_exactly_the_one_of_the_plan() -> None:
    assert dict(lint._HOLDERS) == HOLDERS


def test_the_exports_are_the_eleven_names_in_alphabetical_order() -> None:
    assert list(lint.__all__) == sorted(HOLDERS)
    assert len(lint.__all__) == 11


def test_the_directory_lists_every_export() -> None:
    assert set(HOLDERS) <= set(dir(lint))


@pytest.mark.parametrize("name", sorted(HOLDERS))
def test_a_name_is_the_object_its_own_module_defines(name: str) -> None:
    module = importlib.import_module(f"{PACKAGE}.{HOLDERS[name]}")
    assert getattr(lint, name) is getattr(module, name)


def test_a_star_import_resolves_every_name() -> None:
    code = (
        f"from {PACKAGE} import *\n"
        f"print(','.join(sorted(n for n in {sorted(HOLDERS)!r} if n in globals())))"
    )
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().split(",") == sorted(HOLDERS)


def test_a_name_that_is_not_exported_is_an_attribute_error_naming_the_package() -> None:
    missing = "nope"
    with pytest.raises(AttributeError, match="yakiire.core.lint.*no attribute 'nope'"):
        getattr(lint, missing)


def test_importing_the_package_loads_none_of_its_submodules() -> None:
    code = "import sys\nimport yakiire.core.lint\n" + _loaded(("yakiire.core.lint.",))
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


@pytest.mark.parametrize("name", sorted(HOLDERS))
def test_looking_a_name_up_loads_its_module(name: str) -> None:
    code = (
        f"import sys\nimport yakiire.core.lint as m\nm.{name}\n"
        f"print(f'{PACKAGE}.{HOLDERS[name]}' in sys.modules)"
    )
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "True"


@pytest.mark.parametrize("module", SUBMODULES)
def test_a_submodule_loads_no_yaml_or_markdown_library_when_it_is_imported(module: str) -> None:
    code = f"import sys\nimport {PACKAGE}.{module}\n" + _loaded(("ruamel", "markdown_it"))
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_the_command_line_root_does_not_load_the_engine() -> None:
    code = "import sys\nimport yakiire.cli\n" + _loaded(
        ("yakiire.core.lint.engine", "yakiire.core.lint.models", "yakiire.core.lint.registry")
    )
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""
