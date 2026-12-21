"""Every compiled regex of the market package has an `MK_` name (contract C4).

The whole-src `test_ratio_tripwire` fails on any identifier, attribute or import alias that is
equal to the name of a regex constant of the two lanes it pins, so a market constant called
`NAME_RE` would break it. Two rules keep the package out of that trap:

- every assignment of `re.compile(...)` has a target named `MK_*` or `_MK_*`;
- no identifier of any market file is equal to one of the lane constants, which are copied here
  as a literal (this folder does not import `tests.contracts`).

The real whole-src check stays `test_ratio_tripwire` in the G_SRC bundle; this file fails earlier
and names the file.

Mutation check: accepting a constant named `NAME_RE`, or losing a name from the literal, turns
the planted controls red.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, scan

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

ALLOWED_PREFIXES: Final = ("MK_", "_MK_")

# The names the contract spells out, written a second time so that a name lost from the table
# below is seen by the controls.
NAMED_IN_CONTRACT: Final = (
    "NAME_RE",
    "TIME_RE",
    "HOME_RE",
    "IGNORE_RE",
    "IGNORE_TAIL_RE",
    "ABS_PATH_RE",
    "BACKSLASH_RE",
    "CMD_SPAN_RE",
    "ERR_HEADING_RE",
    "INTERACTIVE_RE",
    "NONPROC_RE",
    "OS_CMD_RE",
    "PATH_REF_RE",
    "PRONOUN_RE",
    "RETRY_ONLY_RE",
    "STEP_HEAD_RE",
    "TRIGGER_RE",
    "VAGUE_RE",
    "_VERSION_RE",
    "_KEY_RE",
    "_SCHEME_RE",
    "_QUOTED_RE",
    "_LINK_RE",
    "_HEADING_RE",
    "_RULE_ID_RE",
    "_PREFIX_RE",
    "_MAPPING_RE",
    "_COMMENT_RE",
    "_PLAIN_KEY_RE",
    "_LIST_ITEM_RE",
)
# The table the check uses: the names above plus the rest of the regex constants of
# `core.skillfmt`, `core.lint` and `security`.
LANE_CONSTANTS: Final = frozenset(
    {
        "NAME_RE",
        "TIME_RE",
        "HOME_RE",
        "IGNORE_RE",
        "IGNORE_TAIL_RE",
        "ABS_PATH_RE",
        "BACKSLASH_RE",
        "CMD_SPAN_RE",
        "ERR_HEADING_RE",
        "INTERACTIVE_RE",
        "NONPROC_RE",
        "OS_CMD_RE",
        "PATH_REF_RE",
        "PRONOUN_RE",
        "RETRY_ONLY_RE",
        "STEP_HEAD_RE",
        "TRIGGER_RE",
        "VAGUE_RE",
        "_VERSION_RE",
        "_KEY_RE",
        "_SCHEME_RE",
        "_QUOTED_RE",
        "_LINK_RE",
        "_HEADING_RE",
        "_RULE_ID_RE",
        "_PREFIX_RE",
        "_MAPPING_RE",
        "_COMMENT_RE",
        "_PLAIN_KEY_RE",
        "_LIST_ITEM_RE",
        "VERIFY_RE",
        "INSTALL_CMD_RE",
        "_BARE_BASH_RE",
        "_LINE_BREAK_RE",
        "_SCANNER_BREAK_RE",
        "_DEFINITION_RE",
        "_FRAGMENT_OR_QUERY_RE",
        "_PERCENT_ESCAPE_RE",
        "_OLD_PATTERNS_RE",
        "_OS_LINE_RE",
        "_DETAILS_CLOSE_RE",
        "_DETAILS_OPEN_RE",
        "_CONTENTS_HEADING_RE",
        "_BACKTICK_RUN",
        "_CONNECTIVE_RE",
        "_FIRST_WORD_RE",
        "_GOTCHAS_RE",
        "_NOT_WORD_RE",
        "_SENTENCE_END_RE",
        "_TASK_ITEM_RE",
        "_BLOCK_HEADER_RE",
        "_ESCAPED_RE",
        "_PROPERTIES_RE",
    }
)
LANE_COUNT: Final = 53


def bad_regex_names(path: Path) -> list[str]:
    """The targets of `re.compile` assignments that do not start with an allowed prefix."""
    return [name for name in scan.regex_assignments(path) if not name.startswith(ALLOWED_PREFIXES)]


def lane_clashes(path: Path) -> list[str]:
    """The identifiers of the file that are equal to a regex constant of the lanes."""
    return sorted(scan.identifiers(path) & LANE_CONSTANTS)


def _plant(folder: Path, source: str, name: str = "planted.py") -> Path:
    path = folder / name
    path.write_text(source, encoding="utf-8")
    return path


# --- the real package ------------------------------------------------------------------------


def test_every_compiled_regex_of_the_market_package_has_an_mk_name() -> None:
    sources = scan.market_sources()
    assert sources != []
    assert {path.name: bad_regex_names(path) for path in sources if bad_regex_names(path)} == {}


def test_no_identifier_of_the_market_package_is_the_name_of_a_lane_regex_constant() -> None:
    assert {
        path.name: lane_clashes(path) for path in scan.market_sources() if lane_clashes(path)
    } == {}


# --- controls --------------------------------------------------------------------------------


def test_the_table_holds_each_name_of_the_contract() -> None:
    assert len(set(NAMED_IN_CONTRACT)) == len(NAMED_IN_CONTRACT)
    assert set(NAMED_IN_CONTRACT) <= LANE_CONSTANTS
    assert len(LANE_CONSTANTS) == LANE_COUNT


ACCEPTED_NAMES: Final = ("MK_NAME", "MK_NAME_RE", "_MK_NAME", "_MK_TIME_RE", "MK_X")
REFUSED_NAMES: Final = (
    "NAME_RE",
    "TIME_RE",
    "_VERSION_RE",
    "MK",
    "MKX_A",
    "_MKX",
    "__MK_A",
    "mk_a",
    "PATTERN",
    "_pattern",
)


@pytest.mark.parametrize("name", ACCEPTED_NAMES)
def test_a_name_with_the_mk_prefix_is_accepted(tmp_path: Path, name: str) -> None:
    path = _plant(tmp_path, f"import re\n{name} = re.compile('a')\n")
    assert bad_regex_names(path) == []


@pytest.mark.parametrize("name", REFUSED_NAMES)
def test_a_name_without_the_mk_prefix_is_refused(tmp_path: Path, name: str) -> None:
    path = _plant(tmp_path, f"import re\n{name} = re.compile('a')\n")
    assert bad_regex_names(path) == [name]


def test_a_constant_named_name_re_is_refused_in_every_form(tmp_path: Path) -> None:
    sources = (
        "import re\nNAME_RE = re.compile('a')\n",
        "import re\nfrom typing import Final\nNAME_RE: Final = re.compile('a')\n",
        "import re as r\nNAME_RE = r.compile('a')\n",
        "from re import compile as c\nNAME_RE = c('a')\n",
        "import re\n\n\nclass C:\n    NAME_RE = re.compile('a')\n",
        "import re\n\n\ndef f() -> None:\n    NAME_RE = re.compile('a')\n",
    )
    for number, source in enumerate(sources):
        path = _plant(tmp_path, source, f"planted_{number}.py")
        assert bad_regex_names(path) == ["NAME_RE"], source


def test_an_mk_name_does_not_clash_with_the_lane_constant_it_ends_with(tmp_path: Path) -> None:
    path = _plant(tmp_path, "import re\nMK_NAME_RE = re.compile('a')\nvalue = MK_NAME_RE\n")
    assert lane_clashes(path) == []


@pytest.mark.parametrize("name", NAMED_IN_CONTRACT)
def test_each_name_of_the_contract_is_a_clash_in_every_position(tmp_path: Path, name: str) -> None:
    sources = (
        f"x = {name}\n",
        f"x = lib.{name}\n",
        f"from lib import {name}\n",
        f"import lib as {name}\n",
        f"{name} = 1\n",
    )
    for number, source in enumerate(sources):
        path = _plant(tmp_path, source, f"planted_{number}.py")
        assert lane_clashes(path) == [name], source


def test_a_lane_name_in_a_comment_or_a_string_is_not_a_clash(tmp_path: Path) -> None:
    source = '"""NAME_RE and TIME_RE."""\n# VAGUE_RE\nTEXT = "_KEY_RE"\n'
    assert lane_clashes(_plant(tmp_path, source)) == []
