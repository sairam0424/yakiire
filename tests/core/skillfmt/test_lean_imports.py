"""The first four modules of the skill-format package, and the package itself, import light.

`constants`, `errors`, `models` and `tokens` use the standard library only, and the package
`__init__` is a lazy (PEP 562) export module: importing `yakiire.core.skillfmt` loads none of its
submodules, so `import yakiire.cli` and the stdlib-only leaves (`split`, `allowed_tools`,
`ignore_grammar`) never pay for the YAML library or the Markdown parser. Each probe runs in a fresh
interpreter; `-S` hides site-packages so a third-party import fails the import.

The test that every exported name resolves to the right callable lands with the last of those
modules (test_lazy_exports.py); this file pins what already holds: the names, the laziness, and
the error for a name that is not exported.
"""

import subprocess
import sys

import pytest

import yakiire.core.skillfmt as skillfmt
from tests.support.paths import SRC

LIGHT_MODULES = ["constants", "errors", "models", "tokens"]
EXPORTED_NAMES = {
    "parse_skill",
    "parse_text",
    "read_stage1",
    "read_stage2",
    "list_stage3",
    "stage_report",
    "estimate_tokens",
    "discover_skills",
    "spec_errors",
    "split_frontmatter",
}
HEAVY_LIBRARIES = ("typer", "ruamel", "markdown_it", "pydantic", "yakiire.cli")


def _probe(code: str, *flags: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *flags, "-c", code],
        capture_output=True,
        text=True,
        cwd=SRC,
        check=False,
    )


@pytest.mark.parametrize("module", LIGHT_MODULES)
def test_the_module_imports_with_only_the_standard_library(module: str) -> None:
    result = _probe(f"import yakiire.core.skillfmt.{module}", "-S")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("module", LIGHT_MODULES)
def test_importing_the_module_loads_no_parser_or_command_line_library(module: str) -> None:
    code = (
        "import sys\n"
        f"import yakiire.core.skillfmt.{module}\n"
        f"heavy = [m for m in {HEAVY_LIBRARIES!r} if m in sys.modules]\n"
        "print(','.join(heavy))\n"
    )
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_the_package_imports_with_only_the_standard_library() -> None:
    result = _probe("import yakiire.core.skillfmt", "-S")
    assert result.returncode == 0, result.stderr


def test_importing_the_package_loads_none_of_its_submodules() -> None:
    code = (
        "import sys\n"
        "import yakiire.core.skillfmt\n"
        "loaded = sorted(m for m in sys.modules if m.startswith('yakiire.core.skillfmt.'))\n"
        "print(','.join(loaded))\n"
    )
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_asking_for_a_name_loads_only_the_module_that_holds_it() -> None:
    code = (
        "import sys\n"
        "import yakiire.core.skillfmt as pkg\n"
        "pkg.estimate_tokens\n"
        "loaded = sorted(m for m in sys.modules if m.startswith('yakiire.core.skillfmt.'))\n"
        "print(','.join(loaded))\n"
        f"heavy = [m for m in {HEAVY_LIBRARIES!r} if m in sys.modules]\n"
        "print(','.join(heavy))\n"
    )
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    loaded, heavy = result.stdout.split("\n")[:2]
    # tokens reads its divisor from constants, which re-exports the base leaves: nothing more.
    assert set(loaded.split(",")) == {
        "yakiire.core.skillfmt.constants",
        "yakiire.core.skillfmt.ignore_grammar",
        "yakiire.core.skillfmt.split",
        "yakiire.core.skillfmt.tokens",
    }
    assert heavy == ""


def test_the_exported_names_are_the_ten_of_the_plan() -> None:
    assert set(skillfmt.__all__) == EXPORTED_NAMES
    assert len(skillfmt.__all__) == len(EXPORTED_NAMES)


def test_dir_lists_every_exported_name_without_importing_it() -> None:
    assert set(dir(skillfmt)) >= EXPORTED_NAMES


def test_the_names_that_already_exist_resolve_to_their_functions() -> None:
    from yakiire.core.skillfmt import split, tokens

    assert skillfmt.split_frontmatter is split.split_frontmatter
    assert skillfmt.estimate_tokens is tokens.estimate_tokens


@pytest.mark.parametrize("name", ["nope", "Estimate_Tokens", "lint_skill", "parse"])
def test_a_name_that_is_not_exported_raises_attribute_error(name: str) -> None:
    with pytest.raises(AttributeError, match=name):
        getattr(skillfmt, name)
    assert not hasattr(skillfmt, name)
