"""Every name the lazy export module of `yakiire.core.skillfmt` promises is the real thing.

`test_lean_imports.py` pins the list of names, that importing the package loads no submodule, and
the error for a name that is not exported. This file pins the rest of the promise: each name is the
very object its own module defines, in the module the export map names; resolving every name needs
no third-party package (the YAML library is imported inside the function that loads a frontmatter
block, and the Markdown parser belongs to the lint rules, never to a skillfmt name); and neither
library is loaded by the package import or by looking a name up. Each probe runs in a fresh
interpreter, because `sys.modules` of the test run is not clean.

One name is promised and not built yet: `spec_errors` runs the `@spec` rules through the lint
engine, which a later step of the lane adds (the parser commit says so). It is the only name allowed
to be missing, and only while its module does not define it: a test that finds it skips with the
printed reason, and the moment it exists every test here checks it like the others.
"""

import importlib
import subprocess
import sys
from types import ModuleType

import pytest

import yakiire.core.skillfmt as skillfmt
from tests.support.paths import SRC

PACKAGE = "yakiire.core.skillfmt"
HOLDERS = {
    "parse_skill": "parser",
    "parse_text": "parser",
    "read_stage1": "parser",
    "read_stage2": "parser",
    "list_stage3": "stages",
    "stage_report": "stages",
    "estimate_tokens": "tokens",
    "discover_skills": "discovery",
    "spec_errors": "parser",
    "split_frontmatter": "split",
}
NOT_BUILT = {
    "spec_errors": (
        "spec_errors runs the @spec rules through the lint engine, which a later step of the lane "
        "builds; it is promised by the export map and the plan, and not defined yet"
    ),
}
LIBRARIES = ("ruamel", "markdown_it")


def _module(name: str) -> ModuleType:
    return importlib.import_module(f"{PACKAGE}.{HOLDERS[name]}")


def _missing() -> set[str]:
    """Every name of the export map that its own module does not define, listed or not."""
    return {name for name in HOLDERS if not hasattr(_module(name), name)}


def _unbuilt() -> list[str]:
    """The names that are missing and that this file allows to be missing."""
    missing = _missing()
    return [name for name in NOT_BUILT if name in missing]


def _built() -> list[str]:
    missing = set(_unbuilt())
    return sorted(name for name in HOLDERS if name not in missing)


def _run(code: str, *flags: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *flags, "-c", code],
        capture_output=True,
        text=True,
        cwd=SRC,
        check=False,
    )


def _loaded(*libraries: str) -> str:
    """Python text that prints which of `libraries` are in sys.modules, comma separated."""
    return (
        f"print(','.join(m for m in {libraries!r} "
        "if any(k == m or k.startswith(m + '.') for k in sys.modules)))"
    )


# --- the map and the names ---------------------------------------------------------------------


def test_the_export_map_is_exactly_the_one_of_the_plan() -> None:
    assert dict(skillfmt._HOLDERS) == HOLDERS


def test_the_exports_are_the_ten_names_in_alphabetical_order() -> None:
    assert list(skillfmt.__all__) == sorted(HOLDERS)


@pytest.mark.parametrize("name", sorted(HOLDERS))
def test_a_name_is_the_object_its_own_module_defines(name: str) -> None:
    module = _module(name)
    if name in _unbuilt():
        pytest.skip(NOT_BUILT[name])
    resolved = getattr(skillfmt, name)
    assert resolved is getattr(module, name)
    assert callable(resolved)
    assert resolved.__module__ == f"{PACKAGE}.{HOLDERS[name]}"
    assert resolved.__name__ == name


def test_only_a_name_that_is_listed_as_not_built_can_be_missing() -> None:
    unlisted = _missing() - set(NOT_BUILT)
    assert not unlisted, f"promised by the export map, defined nowhere, and not listed: {unlisted}"


def test_a_name_that_is_built_resolves_the_same_object_every_time() -> None:
    for name in _built():
        assert getattr(skillfmt, name) is getattr(skillfmt, name)


# --- nothing third party until a block is loaded -----------------------------------------------


def test_every_built_name_resolves_with_no_third_party_package_installed() -> None:
    names = _built()
    code = (
        "import yakiire.core.skillfmt as p\n"
        f"for name in {names!r}:\n"
        "    print(name + '=' + getattr(p, name).__module__)\n"
    )
    result = _run(code, "-S")
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == [f"{name}={PACKAGE}.{HOLDERS[name]}" for name in names]


def test_importing_the_package_loads_neither_the_yaml_library_nor_the_markdown_parser() -> None:
    result = _run(f"import sys, yakiire.core.skillfmt\n{_loaded(*LIBRARIES)}")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_looking_every_name_up_loads_no_parser_library_and_no_command_line_framework() -> None:
    code = (
        "import sys, yakiire.core.skillfmt as p\n"
        f"for name in {_built()!r}:\n"
        "    getattr(p, name)\n"
        f"{_loaded(*LIBRARIES, 'typer', 'pydantic', 'yakiire.cli')}"
    )
    result = _run(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_the_yaml_library_loads_when_a_block_is_parsed_and_the_markdown_parser_never() -> None:
    code = (
        "import sys, yakiire.core.skillfmt as p\n"
        f"{_loaded('ruamel')}\n"
        "p.parse_text('---\\nname: a\\ndescription: d\\n---\\n', dir_name='a')\n"
        f"{_loaded('ruamel')}\n"
        f"{_loaded('markdown_it')}\n"
    )
    result = _run(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split("\n")[:3] == ["", "ruamel", ""]


def test_a_text_without_a_frontmatter_block_never_needs_the_yaml_library() -> None:
    code = (
        "import sys, yakiire.core.skillfmt as p\n"
        "p.parse_text('no frontmatter here\\n', dir_name='a')\n"
        f"{_loaded(*LIBRARIES)}"
    )
    result = _run(code, "-S")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


# --- the star import ---------------------------------------------------------------------------


def test_a_star_import_binds_every_name_it_promises() -> None:
    if _unbuilt():
        pytest.skip(
            "a star import resolves every name in __all__ and so needs all of them: "
            + "; ".join(NOT_BUILT[name] for name in _unbuilt())
        )
    code = (
        "from yakiire.core.skillfmt import *\n"
        f"print(','.join(name for name in {sorted(HOLDERS)!r} if name in globals()))"
    )
    result = _run(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().split(",") == sorted(HOLDERS)
