"""The plugin module imports only the standard library and the stdlib-only core, loads nothing the
scanner may not use, compiles no regex at import and states the rules of the enumeration.

Same contract as `test_stdlib_only_scanner.py` for the module that decides which folders of a
plugin are skills and how the results of a plugin add up: it is imported in a fresh interpreter
started with -S (which hides site-packages, so a third-party import fails the import), a second
interpreter lists what got loaded, a third counts the regexes compiled during the import. The
rules themselves are in the docstring of the module (the contract tests of the lint check read
them), so the numbers and names that code and text share are held together here.
"""

import subprocess
import sys
from typing import Final

from tests.support.paths import SRC
from yakiire.security import plugin
from yakiire.security.models import MAX_SKILLS_PER_DIR

MODULE: Final = "security.plugin"
FORBIDDEN_PREFIXES: Final = (
    "typer",
    "ruamel",
    "markdown_it",
    "pydantic",
    "yakiire.cli",
    "yakiire.core.lint",
)
ALLOWED_SKILLFMT: Final = {
    "yakiire.core.skillfmt",
    "yakiire.core.skillfmt.split",
    "yakiire.core.skillfmt.allowed_tools",
    "yakiire.core.skillfmt.ignore_grammar",
}
PRELOADED: Final = (
    "dataclasses",
    "json",
    "os",
    "collections.abc",
    "typing",
    "yakiire.core.canonical_json",
    "yakiire.core.mcpsurfaces",
    "yakiire.core.safeio",
    "yakiire.security.models",
    "yakiire.security.names",
    "yakiire.security.score",
    "yakiire.security.tree",
)


def run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, cwd=SRC, check=False)


def test_the_module_imports_with_only_the_standard_library() -> None:
    result = run([sys.executable, "-S", "-c", f"import yakiire.{MODULE}"])
    assert result.returncode == 0, result.stderr


def test_importing_the_module_loads_nothing_the_scanner_may_not_use() -> None:
    probe = f"import sys\nimport yakiire.{MODULE}\nprint('\\n'.join(sorted(sys.modules)))\n"
    result = run([sys.executable, "-c", probe])
    assert result.returncode == 0, result.stderr
    loaded = set(result.stdout.split())
    forbidden = sorted(
        name
        for name in loaded
        if any(name == prefix or name.startswith(prefix + ".") for prefix in FORBIDDEN_PREFIXES)
    )
    assert forbidden == []
    skillfmt = {name for name in loaded if name.startswith("yakiire.core.skillfmt")}
    assert skillfmt <= ALLOWED_SKILLFMT, sorted(skillfmt - ALLOWED_SKILLFMT)
    assert "yakiire.security.scanner" not in loaded


def test_importing_the_module_compiles_no_regex() -> None:
    probe = (
        f"import {', '.join(PRELOADED)}\n"
        "import re\n"
        "calls = []\n"
        "real = re._compile\n"
        "def counting(pattern, flags):\n"
        "    calls.append(pattern)\n"
        "    return real(pattern, flags)\n"
        "re._compile = counting\n"
        f"import yakiire.{MODULE}\n"
        "print(len(calls))\n"
    )
    result = run([sys.executable, "-c", probe])
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "0"


def test_the_docstring_states_the_rules_and_the_numbers_of_the_code() -> None:
    text = plugin.__doc__
    assert text is not None
    assert plugin.SKILLS_FOLDER in text
    assert plugin.REASON_SKILLS_TRUNCATED in text
    assert str(MAX_SKILLS_PER_DIR) in text
    for phrase in ("SKILL.md", "dot", "letter case", "link", "plugin.json", "byte"):
        assert phrase in text, phrase
