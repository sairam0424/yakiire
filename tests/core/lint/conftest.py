"""Fixtures of the lint tests.

`_engine_tests_see_an_empty_rule_registry` gives the engine test modules the registry they were
written for. They are the modules whose file name starts with `test_engine` (the engine of step 4:
`lint_skill`, `lint_plugin`, `lint_paths`), and each of them builds its run from invented
`SK-TST-nnn` rules and asserts the rows of `result.outcomes` as a whole. With the built-in rules
registered (rule batch 1, and the plugin and security rules after it) every one of those rows
would be followed by an `n/a` row per built-in rule, which is right for the engine (S01 5.6: a
rule that does not take part is an `n/a` row) and wrong for the premise of those tests.

So the registry the engine reads (`registry.ALL_RULES`, looked up at call time by `registry.rules()`
and so by every selection of a run) is empty for those modules, and `monkeypatch` puts it back
after each test. Nothing else is touched: a rule test, a test of the selection and a test of a whole
run on the real rules (every other module of this folder) see the built-in rules as they are, and
no test line of the engine modules changes. `test_engine_registry_isolation.py` and
`test_rules_registry_isolation.py` hold both halves of this.
"""

from typing import Final

import pytest

from yakiire.core.lint import registry

ENGINE_MODULE_PREFIX: Final = "test_engine"


@pytest.fixture(autouse=True)
def _engine_tests_see_an_empty_rule_registry(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not request.path.name.startswith(ENGINE_MODULE_PREFIX):
        return
    monkeypatch.setattr(registry, "ALL_RULES", ())
