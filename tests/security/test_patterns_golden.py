"""The 25 regex constants of S12 5.3 are the spec's text, verbatim (decision D9).

Each digest below is the first 12 hex characters of the sha256 of one pattern string. They were
obtained by executing the spec's own code block (plan, REGEX DIGESTS), not by reading the source
of the module under test, so a transcription slip, a lost escape or a changed quantifier changes
a digest and fails here. The pattern strings are split over several source lines to respect
ruff's column limit; the split is invisible to the digests because adjacent literals concatenate.

Three parts are the exception since wave B1 (step 16, decision OD4 of the B1 plan): NET_001 and
parts 0 and 3 of EXEC_001 are edited in place to end two known false alarms. `DIGESTS` keeps the
digest of each part before the edit; `AMENDED` pairs it with the digest now, and the test of the
digests reads the one now for those three. They have no oracle from the spec any more: the HIT and
CLEAN tables of `test_rules_net_001_flag_case.py` and `test_rules_exec_001_json_tool.py` are their
only judge.

One part is gone since step 17 (decision OD19, option 1): EXEC_001[8], the ruleset's own heuristic
for a line that starts with a pipe into a shell, which the logical lines replace. Its entry is
REMOVED from `DIGESTS` (EXEC_001 has eight parts now) and `DELETED` records its digest, so that a
part that comes back is seen.
"""

import hashlib
import re
import subprocess
import sys
import warnings

import pytest

from tests.support.paths import SRC
from yakiire.security.rules import patterns

DIGESTS: dict[str, tuple[str, ...]] = {
    "INJ_001": ("d0faa3a068bf", "cbee6d636e63", "c84bcf424735", "f4feba8e8feb"),
    "INJ_004": ("0b5264b116e7",),
    "WS_PAD_H": ("c9b9fa86fc96",),
    "WS_PAD_V": ("3cddc6a205fb",),
    "B64_BLOB": ("1c3b2ac380d6",),
    "TR_001": ("5d46773fb62d",),
    "EXT_001": ("63ac5defd7a3", "792976a55209", "a11dce07f393"),
    "EXEC_001": (
        "99ae78ad0033",
        "9d24139e6e41",
        "8f03890c4fe6",
        "414fcd1e84c8",
        "be931a9302bc",
        "8413df95a882",
        "3f90e493277c",
        "8422184c9f20",
    ),
    "EXEC_002_JS_SH": ("cb0472ed4ecc",),
    "EXEC_003_DECODE": ("d4a8533533a9",),
    "EXEC_004": ("6bed0cef29f4",),
    "EXEC_005": ("33fa89597389",),
    "PLAT_001": ("15e0c8966112",),
    "CRED_001": ("d676f8697a27",),
    "CRED_ENVFILE": ("e30f906f99ee",),
    "CRED_002": ("9a9fba0c182b",),
    "ENV_001": ("aad1d61194d8",),
    "ENV_002": ("75e253af0ca7",),
    "NET_001": ("4e3f92ebefba",),
    "NET_002": ("e7a28d2aa3d6",),
    "DEP_002": ("0f92a893c61c",),
    "MEM_HIGH": ("a1a51698bdac",),
    "MEM_MED": ("05078f7cbabe",),
    "DYN_INLINE": ("c25465903559",),
    "INSTALL_CMD_RE": ("71623690869e",),
}

# (name, index) -> (digest before the edit of wave B1, digest now): the three parts of decision OD4
AMENDED: dict[tuple[str, int], tuple[str, str]] = {
    ("NET_001", 0): ("4e3f92ebefba", "a125c130e38c"),
    # the gaps of both parts let the `&` of a redirect through and `|&` is a pipe (final review,
    # RULES-3): the digest of step 16 was 705403419c9a for part 0 and bf930dc4f993 for part 3
    ("EXEC_001", 0): ("99ae78ad0033", "ced542320d54"),
    ("EXEC_001", 3): ("414fcd1e84c8", "4a1a07d196fa"),
}

# (name, index) -> the digest of a part that wave B1 deleted (step 17, decision OD19)
DELETED: dict[tuple[str, int], str] = {("EXEC_001", 8): "60ebec437f4a"}

TUPLE_CONSTANTS = {"INJ_001", "EXT_001", "EXEC_001"}
MULTILINE_CONSTANTS = {"ENV_001", "EXEC_002_JS_SH", "DYN_INLINE"}

# S12 5.3, HTML_IGNORE_TAIL: the S01 suppression grammar applied right after "<!--".
SPEC_HTML_IGNORE_TAIL = r'\s*yakiire:ignore\s+SK-[A-Z]+-\d{3}\s+reason="[^"]{3,200}"\s*-->'

PARTS = [
    pytest.param(
        name,
        index,
        AMENDED[name, index][1] if (name, index) in AMENDED else digest,
        id=f"{name}[{index}]",
    )
    for name, digests in DIGESTS.items()
    for index, digest in enumerate(digests)
]


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


@pytest.mark.parametrize(("name", "index", "digest"), PARTS)
def test_each_pattern_string_has_the_digest_of_the_spec(name: str, index: int, digest: str) -> None:
    """The digest of the spec, except for the three amended parts: those have the digest now."""
    assert _digest(patterns.sources(name)[index]) == digest


def test_the_amended_parts_are_exactly_the_three_that_decision_od4_names() -> None:
    assert set(AMENDED) == {("NET_001", 0), ("EXEC_001", 0), ("EXEC_001", 3)}


def test_the_digest_before_the_edit_of_each_amended_part_is_still_recorded() -> None:
    for (name, index), (before, now) in AMENDED.items():
        assert DIGESTS[name][index] == before, (name, index)
        assert before != now, (name, index)


def test_no_other_part_of_any_constant_has_moved_from_its_recorded_digest() -> None:
    moved = {
        (name, index)
        for name, digests in DIGESTS.items()
        for index, digest in enumerate(digests)
        if _digest(patterns.sources(name)[index]) != digest
    }
    assert moved == set(AMENDED)


def test_the_deleted_part_is_gone_and_no_part_has_its_digest() -> None:
    assert set(DELETED) == {("EXEC_001", 8)}
    assert len(patterns.sources("EXEC_001")) == len(DIGESTS["EXEC_001"]) == 8
    now = {_digest(source) for name in DIGESTS for source in patterns.sources(name)}
    assert not now & set(DELETED.values())


def test_the_module_has_exactly_the_spec_constants_in_the_spec_order() -> None:
    assert patterns.PATTERN_NAMES[: len(DIGESTS)] == tuple(DIGESTS)


def test_every_constant_has_the_element_count_of_the_spec() -> None:
    for name, digests in DIGESTS.items():
        assert len(patterns.sources(name)) == len(digests), name


def test_the_constants_are_tuples_where_the_spec_has_tuples_and_strings_elsewhere() -> None:
    for name in DIGESTS:
        value = getattr(patterns, name)
        assert isinstance(value, tuple if name in TUPLE_CONSTANTS else str), name


def test_compiled_returns_the_source_patterns_and_re_m_only_where_the_spec_says() -> None:
    for name in DIGESTS:
        compiled = patterns.compiled(name)
        assert tuple(item.pattern for item in compiled) == patterns.sources(name), name
        for item in compiled:
            assert bool(item.flags & re.MULTILINE) is (name in MULTILINE_CONSTANTS), name


def test_compiling_every_constant_raises_no_warning() -> None:
    patterns.compiled.cache_clear()
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        for name in DIGESTS:
            patterns.compiled(name)


def test_an_unknown_constant_name_is_a_key_error_not_a_silent_empty_result() -> None:
    with pytest.raises(KeyError):
        patterns.compiled("NOT_A_PATTERN")
    with pytest.raises(KeyError):
        patterns.sources("NOT_A_PATTERN")


def test_the_ignore_tail_is_the_base_grammar_and_equals_the_spec_text() -> None:
    assert patterns.HTML_IGNORE_TAIL.pattern == SPEC_HTML_IGNORE_TAIL


def test_importing_the_patterns_compiles_no_regex() -> None:
    """Compilation is lazy: `compiled(name)` is the only place a pattern is built."""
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
        "import yakiire.security.rules.patterns\n"
        "print(len(calls))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "0"
