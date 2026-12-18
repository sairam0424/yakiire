"""S12 step 2 (D-S12-29): `yakiire.security.redact` is the one public path to the S05 redactor.

What is pinned:

- identity: `yakiire.security.redact.redact_text` is the function object of `yakiire.core.redact`,
  not a copy and not a wrapper, and `__all__` is exactly `["redact_text"]`;
- no second pattern set: the body of the module is its docstring, one
  `from yakiire.core.redact import redact_text` and the `__all__` assignment, nothing else;
- import cost (IC-13 style): in a fresh interpreter, importing the shim loads neither the scanner
  nor the YAML library;
- the IC-18 spy: it replaces `redact_text` in every module that holds the original. The shim is one
  of them, and SCAN-SECRET-001 still hands the redactor windows of at most 20,000 characters.

The modules under test are imported inside the test bodies, so that each test fails on its own
while the module is absent.
"""

import ast
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import import_every_module, patch_everywhere, write_skill
from tests.contracts.helpers_a_ast import matching_import
from tests.contracts.helpers_a_probe import loaded_modules
from tests.core.redact_helpers import github_token

SHIM: Final = "yakiire.security.redact"
S05_MODULE: Final = "yakiire.core.redact"
FORBIDDEN: Final = ("ruamel", "yakiire.security.scanner")
WINDOW: Final = 20_000
LONG_LINE: Final = 65_000
SECRET_RULE: Final = "SCAN-SECRET-001"


def test_the_shim_exports_the_function_of_the_s05_module_itself() -> None:
    from yakiire.core import redact as s05
    from yakiire.security import redact as shim

    assert shim.redact_text is s05.redact_text
    assert shim.redact_text.__module__ == S05_MODULE


def test_the_shim_has_exactly_one_public_name() -> None:
    from yakiire.security import redact as shim

    assert shim.__all__ == ["redact_text"]


def test_the_body_of_the_shim_is_one_import_and_the_all_list() -> None:
    from yakiire.security import redact as shim

    assert shim.__file__ is not None
    body = ast.parse(Path(shim.__file__).read_text(encoding="utf-8")).body
    assert [type(node) for node in body] == [ast.Expr, ast.ImportFrom, ast.Assign]
    imported = body[1]
    assert isinstance(imported, ast.ImportFrom)
    assert (imported.module, imported.level) == (S05_MODULE, 0)
    assert [(alias.name, alias.asname) for alias in imported.names] == [("redact_text", None)]


def test_importing_the_shim_loads_neither_the_scanner_nor_the_yaml_library(tmp_path: Path) -> None:
    loaded = loaded_modules(f"import {SHIM}", cwd=tmp_path)
    assert {SHIM, S05_MODULE} <= loaded
    assert sorted(name for name in loaded if matching_import(name, FORBIDDEN)) == []


def _long_line_skill(parent: Path, token: str) -> Path:
    line = "word " * ((LONG_LINE - len(token) - 20) // 5) + token + " tail tail tail"
    return write_skill(parent, "demo", files={"references/long.md": (line + "\n").encode()})


def test_the_ic18_spy_replaces_the_shim_and_still_sees_every_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.core import redact as s05
    from yakiire.security import redact as shim
    from yakiire.security.scanner import scan_skill

    import_every_module()
    original = s05.redact_text
    sizes: list[int] = []

    def spy(text: str, max_chars: int | None = None) -> str:
        sizes.append(len(text))
        return original(text, max_chars)

    patch_everywhere(monkeypatch, original, spy, "redact_text")
    assert vars(shim)["redact_text"] is spy
    result = scan_skill(_long_line_skill(tmp_path / "tree", github_token()))
    assert any(finding.rule_id == SECRET_RULE for finding in result.findings)
    assert sizes != []
    assert max(sizes) <= WINDOW
    assert WINDOW in sizes
