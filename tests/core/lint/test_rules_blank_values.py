"""Values that are only blank: a `hooks` key and a plugin manifest (S01 5.4).

The key `hooks` is enough for SK-SEC-002 whatever it holds, a blank value included: one space, one
tab, one newline or nothing. A plugin manifest that holds nothing but blanks is not JSON, so
SK-PLG-001 gives it no verdict and the run has no internal error.
"""

from pathlib import Path

import pytest

from tests.core.lint.helpers import check_of, context, lint_text, shape, skill_text, write_files
from yakiire.core.lint.engine import lint_plugin
from yakiire.core.skillfmt.models import PluginRef

MANIFEST = ".claude-plugin/plugin.json"
FM = "name: demo\ndescription: Use when asked."
HOOKS_MESSAGE = "the frontmatter declares hooks, which run without asking"
HOOKS_HINT = "drop the hooks, or ship them in a plugin the user installs on purpose"


@pytest.mark.parametrize(
    "value", ['" "', '"\\t"', '"\\n"', '""', "''", "' '", "|\n  ", ">-\n  "], ids=str
)
def test_a_hooks_key_that_holds_only_a_blank_is_still_the_key(value: str) -> None:
    result = lint_text(skill_text(f"{FM}\nhooks: {value}"), "SK-SEC-002")
    (item,) = result.findings
    assert shape(item) == (
        "SK-SEC-002",
        "warn",
        HOOKS_MESSAGE,
        4,
        1,
        HOOKS_HINT,
        {"reason": "frontmatter_hooks"},
    )


@pytest.mark.parametrize("manifest", [" ", "\t", "\n", " \n\t ", "\n" * 50, " " * 500])
def test_a_manifest_of_blanks_gives_no_verdict_and_no_internal_error(
    tmp_path: Path, manifest: str
) -> None:
    root = write_files(tmp_path / "plug", {MANIFEST: manifest, "README.md": "x"})
    result = lint_plugin(PluginRef(path=root, display="plug"), context(select=("SK-PLG-001",)))
    assert check_of(result, "SK-PLG-001").status == "skipped"
    assert (result.findings, result.internal_errors) == ((), ())
