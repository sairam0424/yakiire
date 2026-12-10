"""IC-16 judges every regex of wave B1: `discover_patterns` finds a pattern for each B1 constant.

The ReDoS contract (`test_ratio_slow`: four times the input under eight times the time) times only
the patterns that `ratio_b.discover_patterns` lists: the compiled patterns the modules of the lanes
hold, and the catalogue of `rules.patterns` by name. A B1 regex kept as a string in a module of its
own, with a `compiled` of its own, would escape it without a sound, and `test_ratio_tripwire`
could not notice what discovery never lists. The B1 constants are therefore merged into the
catalogue (`patterns._SOURCES`), and this file asserts that each one is found there, so that the
ratio matrix times it like the spec's own constants.
"""

import importlib
import re
from typing import Final

from tests.contracts.ratio_b import discover_patterns

CATALOGUE: Final = "yakiire.security.rules.patterns.compiled"
B1_MODULE: Final = "yakiire.security.rules.patterns_b1"


def test_discover_patterns_lists_each_regex_of_each_b1_constant_under_the_catalogue() -> None:
    from yakiire.security.rules.patterns_b1 import B1_SOURCES

    found = {target.label: target.pattern.pattern for target in discover_patterns()}
    assert B1_SOURCES
    for name, sources in B1_SOURCES.items():
        for index, source in enumerate(sources):
            assert found.get(f"{CATALOGUE}({name!r})[{index}]") == source, (name, index)


def test_the_b1_module_holds_no_compiled_pattern_for_the_discovery_to_miss() -> None:
    module = importlib.import_module(B1_MODULE)
    assert not [name for name, value in vars(module).items() if isinstance(value, re.Pattern)]
    assert [target.label for target in discover_patterns() if target.module == B1_MODULE] == []
