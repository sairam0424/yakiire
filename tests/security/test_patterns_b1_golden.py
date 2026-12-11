"""The regexes that wave B1 adds to the catalogue of `rules.patterns`, held the way the spec's are.

`test_patterns_golden.py` holds the 25 constants of S12 5.3 as the spec has them (decision D9).
Wave B1 adds constants of its own. They live in `rules.patterns_b1` as strings (nothing is compiled
at import) and `patterns._SOURCES` merges them after the spec's, so that `compiled`, `sources`,
`scan explain` and the ReDoS contract (`tests/contracts/ratio_b.discover_patterns`) see them like
any other and the ratio tripwire fails until each has a row. Each digest below is the first 12 hex
characters of the sha256 of one pattern string, as in the golden of the spec's constants, so a
slip in a regex, a lost escape or a changed bound changes a digest and fails here. A new B1
constant adds its row here.
"""

import hashlib
import subprocess
import sys

import pytest

from tests.security.test_patterns_golden import DIGESTS as SPEC_DIGESTS
from tests.support.paths import SRC
from yakiire.security.rules import patterns

B1_DIGESTS: dict[str, tuple[str, ...]] = {
    "CRED_001_BROWSER": ("d4d4841d5aa9",),
    "EXEC_001_DECODE": ("300284c7eb56", "4b02d56208b7", "3a9aaa863af2"),
}

# The shell pieces that `patterns_b1` copies from the private names of `rules.patterns` for the
# decoded payloads of EXEC_001_DECODE: `patterns` imports `patterns_b1`, so it cannot be the other
# way round.
COPIED_PIECES = (
    "_NAME_START",
    "_RUNNER",
    "_PATH",
    "_LAUNCHER",
    "_OPTIONS",
    "_TEE_HOPS",
    "_NOT_JSON_TOOL",
)

PARTS = [
    pytest.param(name, index, digest, id=f"{name}[{index}]")
    for name, digests in B1_DIGESTS.items()
    for index, digest in enumerate(digests)
]


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


@pytest.mark.parametrize(("name", "index", "digest"), PARTS)
def test_each_b1_pattern_string_has_the_digest_that_was_pinned(
    name: str, index: int, digest: str
) -> None:
    assert _digest(patterns.sources(name)[index]) == digest


def test_the_catalogue_is_the_spec_constants_followed_by_the_b1_constants() -> None:
    assert (*SPEC_DIGESTS, *B1_DIGESTS) == patterns.PATTERN_NAMES


def test_every_b1_constant_has_the_element_count_that_was_pinned() -> None:
    for name, digests in B1_DIGESTS.items():
        assert len(patterns.sources(name)) == len(digests), name


def test_the_b1_module_holds_exactly_the_pinned_constants_and_the_catalogue_serves_them() -> None:
    from yakiire.security.rules import patterns_b1

    assert tuple(patterns_b1.B1_SOURCES) == tuple(B1_DIGESTS)
    for name, held in patterns_b1.B1_SOURCES.items():
        assert patterns.sources(name) == held, name
        assert isinstance(held, tuple) and all(isinstance(item, str) for item in held), name


def test_a_b1_constant_never_takes_the_name_of_a_spec_constant() -> None:
    """The merge puts the B1 names last, so a shared name would silently replace a spec regex."""
    assert not set(B1_DIGESTS) & set(SPEC_DIGESTS)


def test_the_b1_constants_are_strings_in_the_module_and_the_catalogue_compiles_them_lazily() -> (
    None
):
    from yakiire.security.rules import patterns_b1

    for name, held in patterns_b1.B1_SOURCES.items():
        # a constant of one pattern is that string, one of several is the tuple of its strings
        expected = held[0] if len(held) == 1 else held
        assert getattr(patterns_b1, name) == expected, name
        parts = (expected,) if isinstance(expected, str) else expected
        assert all(isinstance(part, str) for part in parts), name
    patterns.compiled.cache_clear()
    for name in B1_DIGESTS:
        compiled = patterns.compiled(name)
        assert tuple(item.pattern for item in compiled) == patterns.sources(name), name


@pytest.mark.parametrize("name", COPIED_PIECES)
def test_a_shell_piece_that_the_b1_module_copies_is_the_one_of_the_download_patterns(
    name: str,
) -> None:
    """A program that the download rule reads is read by the decode rule too: the copies cannot
    drift apart from the originals."""
    from yakiire.security.rules import patterns_b1

    assert getattr(patterns_b1, name) == getattr(patterns, name)


def test_the_decode_patterns_end_in_the_program_part_of_the_fourth_download_pattern() -> None:
    from yakiire.security.rules import patterns_b1

    pipe = r"\|\s*+"
    download = patterns.sources("EXEC_001")[3].split(pipe, 1)[1]
    assert patterns_b1.EXEC_001_DECODE[0].split(pipe, 1)[1] == download


def test_importing_the_b1_module_compiles_no_regex() -> None:
    """Strings only: `compiled(name)` of the catalogue is the one place a pattern is built."""
    probe = (
        "import dataclasses, enum, functools, hashlib, json, pathlib, time, types, typing\n"
        "import yakiire.core.canonical_json, yakiire.core.errors, yakiire.core.folderhash\n"
        "import yakiire.core.terminal\n"
        "import yakiire.core.skillfmt.ignore_grammar\n"
        "import re\n"
        "calls = []\n"
        "real = re._compile\n"
        "def counting(pattern, flags):\n"
        "    calls.append(pattern)\n"
        "    return real(pattern, flags)\n"
        "re._compile = counting\n"
        "import yakiire.security.rules.patterns_b1\n"
        "print(len(calls))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        cwd=SRC,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "0"
