"""The flags each constant of `rules.patterns` is compiled with.

The spec sets `re.M` on three constants and on no other (S12 5.3); the case folding is written
into the pattern as `(?i)` where it applies. Nothing else may be set: a stray flag bit changes what
every rule that reads the constant matches. `test_patterns_golden.py` holds the text of the
patterns, this holds how they are compiled.
"""

import re

import pytest

from yakiire.security.rules.patterns import PATTERN_NAMES, compiled, sources

MULTILINE = frozenset({"ENV_001", "EXEC_002_JS_SH", "DYN_INLINE"})
KNOWN_BITS = re.UNICODE | re.IGNORECASE | re.MULTILINE


@pytest.mark.parametrize("name", PATTERN_NAMES)
def test_a_constant_is_compiled_with_re_m_only_when_the_spec_says_so(name: str) -> None:
    patterns = compiled(name)
    assert len(patterns) == len(sources(name))
    for pattern in patterns:
        assert bool(pattern.flags & re.MULTILINE) is (name in MULTILINE)


@pytest.mark.parametrize("name", PATTERN_NAMES)
def test_a_constant_is_compiled_with_no_flag_but_unicode_multiline_and_its_own_case_folding(
    name: str,
) -> None:
    for source, pattern in zip(sources(name), compiled(name), strict=True):
        assert pattern.flags & ~KNOWN_BITS == 0, f"{name} has a stray flag bit"
        assert bool(pattern.flags & re.IGNORECASE) is source.startswith("(?i)")
        assert pattern.flags & re.UNICODE
