"""A constant that is called a new way trips this test, so its ratio is measured anew (IC-16).

Contract text (plan, IC-16) and the lead's reading of it:

    "IC-16 ... ratio tests (4x input under 8x time) for every regex constant of both lanes ..."

    "(3) a TRIPWIRE test pins the table constant to methods and fails when a constant gains a new
    way of being called (for example match changed to search), so the contract is re-measured the
    way the constant is then used."

The ratio contract (test_ratio_slow) reads the way each constant is called from the source, so a
change of a call is measured at once. This file pins the same reading to a table written by hand
from the call sites, so that the change is also seen, and a person looks at it: `DIRECT_CALLS` holds
each constant the source calls by name (a key is the method, and `@offset` when the call passes a
start offset; `indirect` is any other mention: an alias in a function, an argument, an attribute
read, a table that is iterated). `NEVER_CALLED_DIRECTLY` lists by name every constant the source
never calls itself: those are timed with `finditer`, the conservative default, and cannot be
forgotten. The six constants the first harness blamed (it timed them with `finditer`, which no line
of the source does) are held to the one anchored `match` the lead measured.

The patterns of the lanes are found by `ratio_b.discover_patterns` and the calls by an AST scan of
the source of the same modules (`usage_b`); nothing here is read from what the implementation
prints.
"""

import ast
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Final

from tests.contracts.ratio_b import LANE_PACKAGES, discover_patterns, lane_usage
from tests.contracts.usage_b import INDIRECT, usage_changes
from tests.support.paths import SRC

CATALOGUE: Final = "yakiire.security.rules.patterns.compiled"
FINDING_HINT: Final = (
    "read the call site, then change the table (and the way test_ratio_slow times it follows by "
    "itself): {changes}"
)


def catalogue(name: str, index: int = 0) -> str:
    """The label of pattern `index` of the constant `name` of the scanner's catalogue."""
    return f"{CATALOGUE}({name!r})[{index}]"


# Each constant the source calls by name, with the ways it is called (sorted).
DIRECT_CALLS: Final[Mapping[str, tuple[str, ...]]] = {
    "yakiire.core.skillfmt.allowed_tools._BARE_BASH_RE": ("fullmatch",),
    "yakiire.core.skillfmt.allowed_tools._PREFIX_RE": ("fullmatch",),
    "yakiire.core.skillfmt.constants.ABS_PATH_RE": ("finditer",),
    "yakiire.core.skillfmt.constants.BACKSLASH_RE": ("finditer",),
    "yakiire.core.skillfmt.constants.CMD_SPAN_RE": ("match",),
    "yakiire.core.skillfmt.constants.ERR_HEADING_RE": ("match",),
    "yakiire.core.skillfmt.constants.HOME_RE": ("finditer",),
    "yakiire.core.skillfmt.constants.IGNORE_RE": ("finditer", "fullmatch"),
    "yakiire.core.skillfmt.constants.INTERACTIVE_RE": ("finditer",),
    "yakiire.core.skillfmt.constants.NONPROC_RE": ("match",),
    "yakiire.core.skillfmt.constants.PATH_REF_RE": ("finditer",),
    "yakiire.core.skillfmt.constants.PRONOUN_RE": ("search",),
    "yakiire.core.skillfmt.constants.RETRY_ONLY_RE": ("match",),
    "yakiire.core.skillfmt.constants.STEP_HEAD_RE": ("match",),
    "yakiire.core.skillfmt.constants.TIME_RE": ("finditer",),
    "yakiire.core.skillfmt.constants.TRIGGER_RE": ("search",),
    "yakiire.core.skillfmt.constants.VAGUE_RE": ("match",),
    "yakiire.core.skillfmt.constants.VERIFY_RE": ("search",),
    "yakiire.core.skillfmt.frontmatter._LINE_BREAK_RE": ("finditer", "split"),
    "yakiire.core.skillfmt.frontmatter._PLAIN_KEY_RE": ("fullmatch",),
    "yakiire.core.skillfmt.frontmatter._SCANNER_BREAK_RE": ("split",),
    "yakiire.core.skillfmt.ignore_grammar.IGNORE_TAIL_RE": ("match@offset",),
    "yakiire.core.lint.claude_validate._VERSION_RE": ("match",),
    "yakiire.core.lint.models._RULE_ID_RE": ("fullmatch",),
    "yakiire.core.lint.rules.common._QUOTED_RE": ("sub",),
    "yakiire.core.lint.rules.links._DEFINITION_RE": ("match",),
    "yakiire.core.lint.rules.links._FRAGMENT_OR_QUERY_RE": ("search",),
    "yakiire.core.lint.rules.links._LINK_RE": ("finditer",),
    "yakiire.core.lint.rules.links._PERCENT_ESCAPE_RE": ("match@offset",),
    "yakiire.core.lint.rules.links._SCHEME_RE": ("match",),
    "yakiire.core.lint.rules.portability._HEADING_RE": ("match",),
    "yakiire.core.lint.rules.portability._OLD_PATTERNS_RE": ("match",),
    "yakiire.core.lint.rules.portability._OS_LINE_RE": ("match",),
    "yakiire.core.lint.rules.refs._CONTENTS_HEADING_RE": ("match",),
    "yakiire.core.lint.rules.refs._LIST_ITEM_RE": ("match",),
    "yakiire.core.lint.rules.spans._BACKTICK_RUN": ("finditer",),
    "yakiire.core.lint.rules.workflow_steps._CONNECTIVE_RE": ("match",),
    "yakiire.core.lint.rules.workflow_steps._FIRST_WORD_RE": ("match",),
    "yakiire.core.lint.rules.workflow_steps._GOTCHAS_RE": ("match",),
    "yakiire.core.lint.rules.workflow_steps._NOT_WORD_RE": ("sub",),
    "yakiire.core.lint.rules.workflow_steps._SENTENCE_END_RE": ("split",),
    "yakiire.core.lint.rules.workflow_steps._TASK_ITEM_RE": ("match",),
    "yakiire.security.frontmatter._BLOCK_HEADER_RE": ("fullmatch",),
    "yakiire.security.frontmatter._COMMENT_RE": ("search",),
    "yakiire.security.frontmatter._ESCAPED_RE": ("sub",),
    "yakiire.security.frontmatter._KEY_RE": ("match@offset",),
    "yakiire.security.frontmatter._LIST_ITEM_RE": ("match", "match@offset"),
    "yakiire.security.frontmatter._MAPPING_RE": ("match",),
    "yakiire.security.frontmatter._PROPERTIES_RE": ("match",),
    "yakiire.security.rules.deps._installer_pattern()": ("finditer",),
    "yakiire.security.rules.deps._separator_pattern()": ("search@offset",),
    "yakiire.security.rules.derived._word_pattern()": ("finditer",),
    "yakiire.security.rules.instruction._url_pattern()": ("finditer",),
    "yakiire.security.text._hidden_pattern()": ("finditer",),
    catalogue("B64_BLOB"): ("finditer", INDIRECT),
    catalogue("DYN_INLINE"): ("finditer",),
    catalogue("WS_PAD_V"): ("finditer",),
}

# Each constant the source never calls by name: it is only aliased in a function, passed on,
# iterated with others, read for its source, or not used. Timed with `finditer` (the default).
NEVER_CALLED_DIRECTLY: Final[tuple[str, ...]] = (
    "yakiire.core.skillfmt.constants.NAME_RE",
    "yakiire.core.skillfmt.constants.OS_CMD_RE",
    "yakiire.core.lint.rules.portability._DETAILS_CLOSE_RE",
    "yakiire.core.lint.rules.portability._DETAILS_OPEN_RE",
    "yakiire.security.rules.code._literal_pattern()",
    catalogue("INJ_001", 0),
    catalogue("INJ_001", 1),
    catalogue("INJ_001", 2),
    catalogue("INJ_001", 3),
    catalogue("INJ_004"),
    catalogue("WS_PAD_H"),
    catalogue("TR_001"),
    catalogue("EXT_001", 0),
    catalogue("EXT_001", 1),
    catalogue("EXT_001", 2),
    catalogue("EXEC_001", 0),
    catalogue("EXEC_001", 1),
    catalogue("EXEC_001", 2),
    catalogue("EXEC_001", 3),
    catalogue("EXEC_001", 4),
    catalogue("EXEC_001", 5),
    catalogue("EXEC_001", 6),
    catalogue("EXEC_001", 7),
    catalogue("EXEC_001_DECODE", 0),
    catalogue("EXEC_001_DECODE", 1),
    catalogue("EXEC_001_DECODE", 2),
    catalogue("EXEC_002_JS_SH"),
    catalogue("EXEC_003_DECODE"),
    catalogue("EXEC_004"),
    catalogue("EXEC_005"),
    catalogue("PLAT_001"),
    catalogue("CRED_001"),
    catalogue("CRED_001_BROWSER"),
    catalogue("CRED_ENVFILE"),
    catalogue("CRED_002"),
    catalogue("ENV_001"),
    catalogue("ENV_002"),
    catalogue("NET_001"),
    catalogue("NET_002"),
    catalogue("REVERSE_SHELL", 0),
    catalogue("REVERSE_SHELL", 1),
    catalogue("REVERSE_SHELL", 2),
    catalogue("REVERSE_SHELL", 3),
    catalogue("REVERSE_SHELL", 4),
    catalogue("REVERSE_SHELL", 5),
    catalogue("REVERSE_SHELL", 6),
    catalogue("REVERSE_SHELL", 7),
    catalogue("REVERSE_SHELL", 8),
    catalogue("DESTRUCTIVE_HOME"),
    catalogue("DEP_002"),
    catalogue("MEM_HIGH"),
    catalogue("MEM_MED"),
    catalogue("INSTALL_CMD_RE"),
)

# The six constants the first harness blamed with `finditer`: the source calls each with one
# anchored `match` (the lead timed them so: 3.7 to 4.4 times for four times the text).
ANCHORED_ONLY: Final[Mapping[str, str]] = {
    "yakiire.core.skillfmt.ignore_grammar.IGNORE_TAIL_RE": "match@offset",
    "yakiire.core.lint.rules.links._SCHEME_RE": "match",
    "yakiire.core.lint.rules.workflow_steps._FIRST_WORD_RE": "match",
    "yakiire.security.frontmatter._KEY_RE": "match@offset",
    "yakiire.security.frontmatter._MAPPING_RE": "match",
    "yakiire.security.frontmatter._PROPERTIES_RE": "match",
}

PINNED: Final[Mapping[str, tuple[str, ...]]] = {
    **DIRECT_CALLS,
    **{label: (INDIRECT,) for label in NEVER_CALLED_DIRECTLY},
}


# --- the table is the list of patterns, and the source says what the table says -------------------


def test_the_table_and_the_list_hold_every_pattern_of_the_lanes_once() -> None:
    labels = [target.label for target in discover_patterns()]
    assert len(NEVER_CALLED_DIRECTLY) == len(set(NEVER_CALLED_DIRECTLY))
    assert not set(DIRECT_CALLS) & set(NEVER_CALLED_DIRECTLY)
    assert sorted(PINNED) == sorted(labels)


def test_a_constant_in_the_table_has_a_call_the_source_makes_itself() -> None:
    for label, keys in DIRECT_CALLS.items():
        assert keys != (INDIRECT,), label
        assert list(keys) == sorted(set(keys)), label


def test_every_constant_is_called_the_way_the_table_says() -> None:
    changes = usage_changes(PINNED, lane_usage())
    assert changes == {}, FINDING_HINT.format(changes=changes)


def test_the_constants_never_called_directly_are_only_mentioned_in_other_ways() -> None:
    found = lane_usage()
    assert {label: found[label] for label in NEVER_CALLED_DIRECTLY} == {
        label: (INDIRECT,) for label in NEVER_CALLED_DIRECTLY
    }


def test_the_six_the_first_harness_blamed_are_called_with_one_anchored_match_only() -> None:
    found = lane_usage()
    assert {label: found[label] for label in ANCHORED_ONLY} == {
        label: (key,) for label, key in ANCHORED_ONLY.items()
    }


def test_the_six_are_among_the_patterns_the_ratio_contract_times() -> None:
    labels = {target.label for target in discover_patterns()}
    assert set(ANCHORED_ONLY) <= labels
    assert len(ANCHORED_ONLY) == 6


# --- the scan reads every module that could call a pattern of the lanes ---------------------------


def lane_directories() -> list[Path]:
    return [SRC / Path(*package.split(".")) for package in LANE_PACKAGES]


def other_sources() -> Iterator[Path]:
    """Every Python file of the package that is not in one of the folders of the two lanes."""
    lanes = lane_directories()
    for path in sorted((SRC / "yakiire").rglob("*.py")):
        if not any(folder in path.parents for folder in lanes):
            yield path


def names_in(path: Path) -> set[str]:
    """Every name `path` uses or imports or reads as an attribute."""
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.alias):
            names.add(node.name.rpartition(".")[2])
    return names


def constant_names() -> set[str]:
    """The names the constants of the lanes go by (not the catalogue and the cached builders)."""
    labels = (target.label for target in discover_patterns())
    return {label.rpartition(".")[2] for label in labels if "(" not in label}


def test_no_file_outside_the_lanes_names_a_regex_constant_of_the_lanes() -> None:
    names = constant_names()
    found = {path.name: sorted(names & names_in(path)) for path in other_sources()}
    assert {name: used for name, used in found.items() if used} == {}


def test_the_files_outside_the_lanes_are_the_rest_of_the_package() -> None:
    relative = {path.relative_to(SRC / "yakiire").as_posix() for path in other_sources()}
    assert {"cli.py", "cli_common.py", "core/events.py", "core/safeio.py"} <= relative
    lanes = ("core/skillfmt/", "core/lint/", "security/")
    assert not {name for name in relative if name.startswith(lanes)}
