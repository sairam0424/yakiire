"""No market file carries a suppression comment or a skipped test (contract C4, judge rules).

The rule is "no suppression comments and no skipped tests anywhere in tests/market". It was once
broken by a type-checker waiver in a test file and every other guard stayed green, so the rule gets
its own check, read from the tokens and the syntax tree of every `*.py` below
`src/yakiire/market` and `tests/market`:

- a comment that waives the type checker or the linter, or excludes code from coverage, is refused;
  only real comments count, so a docstring or a string that talks about the rule is fine;
- a skip (the pytest call, the two markers and the import-or-skip helper) is refused, however the
  file reaches it: through the module, an alias of it or a name imported from it.

The forbidden words are written in two parts, so a plain-text search of the folders finds real
offenders only and this file does not report itself.

Mutation check: dropping one pattern or one skip name from the tables turns the planted controls
red.
"""

import ast
import io
import re
import tokenize
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, scan

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

TESTS_DIR: Final = Path(__file__).resolve().parent
CHECKED_FOLDERS: Final = (scan.MARKET_DIR, TESTS_DIR)

_MK_SUPPRESSION: Final = re.compile(
    "|".join(
        (
            r"(?:type|pyright):\s*ignore",
            r"\bno" + r"qa\b",
            r"pragma:\s*no\s*cover",
        )
    ),
    re.IGNORECASE,
)
SKIP_NAMES: Final = frozenset({"skip", "skip" + "if", "importor" + "skip"})


def _text(*parts: str) -> str:
    return "".join(parts)


def suppression_lines(source: str) -> list[int]:
    """Line numbers of the comments that waive a checker; text inside strings never counts."""
    comments = (
        token
        for token in tokenize.generate_tokens(io.StringIO(source).readline)
        if token.type == tokenize.COMMENT
    )
    return [token.start[0] for token in comments if _MK_SUPPRESSION.search(token.string)]


def skip_lines(source: str) -> list[int]:
    """Line numbers that reach a skip name: as an attribute, or imported from pytest."""
    lines: list[int] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Attribute) and node.attr in SKIP_NAMES:
            lines.append(node.lineno)
        elif isinstance(node, ast.ImportFrom) and node.module == "pytest":
            lines.extend(node.lineno for alias in node.names if alias.name in SKIP_NAMES)
    return sorted(lines)


def offenders(folders: tuple[Path, ...]) -> dict[str, dict[str, list[int]]]:
    """File -> rule -> lines, for every `*.py` below the folders that breaks a rule."""
    found: dict[str, dict[str, list[int]]] = {}
    for folder in folders:
        for path in scan.python_files(folder):
            source = path.read_text(encoding="utf-8")
            hits = {"suppression": suppression_lines(source), "skip": skip_lines(source)}
            broken = {rule: lines for rule, lines in hits.items() if lines}
            if broken:
                found[str(path)] = broken
    return found


def test_no_market_file_has_a_suppression_comment_or_a_skip() -> None:
    assert scan.market_sources() != []
    assert len([path for path in scan.python_files(TESTS_DIR) if path.name.startswith("test_")]) > 5
    assert offenders(CHECKED_FOLDERS) == {}


@pytest.mark.parametrize(
    ("comment", "label"),
    [
        (_text("# type: ", "ignore[misc]"), "type-checker waiver with a code"),
        (_text("# type: ", "ignore"), "bare type-checker waiver"),
        (_text("#type:", "ignore"), "type-checker waiver without spaces"),
        (_text("# pyright: ", "ignore[reportGeneralTypeIssues]"), "pyright waiver"),
        (_text("# no", "qa: E501"), "linter waiver with a code"),
        (_text("# NO", "QA"), "linter waiver in capitals"),
        (_text("# ruff: no", "qa"), "file-wide linter waiver"),
        (_text("# pragma: no ", "cover"), "coverage exclusion"),
        (_text("# pragma:no", "cover"), "coverage exclusion without spaces"),
    ],
)
def test_each_waiver_comment_is_found_on_its_own_line(comment: str, label: str) -> None:
    source = f"value = 1\nother = 2  {comment}\nlast = 3\n"
    assert suppression_lines(source) == [2], label


def test_a_waiver_on_its_own_line_and_a_second_one_are_both_found() -> None:
    source = _text("# no", "qa\nx = 1\ny = 2  # type: ", "ignore[misc]\n")
    assert suppression_lines(source) == [1, 3]


def test_words_inside_strings_and_ordinary_comments_are_not_waivers() -> None:
    source = (
        f'"""A docstring that says {_text("no", "qa")} and {_text("type: ", "ignore")}."""\n'
        f'TEXT = "{_text("# type: ", "ignore")}"\n'
        "# a comment about a type that is not ignored and a quality gate\n"
        "# type annotations are used here\n"
        "value = 1  # explains the value\n"
    )
    assert suppression_lines(source) == []


@pytest.mark.parametrize(
    ("source", "label"),
    [
        (_text("import pytest\npytest.", "skip('why')\n"), "the call"),
        (_text("import pytest\n@pytest.mark.", "skip\ndef t() -> None: ...\n"), "the marker"),
        (
            _text("import pytest\n@pytest.mark.", "skip", "if(True)\ndef t() -> None: ...\n"),
            "the marker with a condition",
        ),
        (_text("import pytest\npytest.importor", "skip('x')\n"), "the import-or-skip helper"),
        (_text("import pytest as pt\npt.", "skip('why')\n"), "an alias of pytest"),
        (_text("from pytest import ", "skip\n"), "name imported from pytest"),
        (_text("from pytest import fixture, ", "skip", "if\n"), "second name imported from pytest"),
    ],
)
def test_each_way_to_skip_is_found(source: str, label: str) -> None:
    assert skip_lines(source) != [], label


def test_a_file_without_skips_is_clean() -> None:
    source = (
        "import pytest\n"
        "from pytest import fixture\n"
        "@pytest.mark.git\n"
        "def test_x() -> None:\n"
        "    assert 'skipped' in 'the word skip in a string'\n"
    )
    assert skip_lines(source) == []


def test_the_report_names_each_planted_offender_and_only_those(tmp_path: Path) -> None:
    files = {
        "clean.py": "import json\nvalue = json.dumps(1)  # fine\n",
        "waived.py": _text("value = 1  # type: ", "ignore\n"),
        "sub/deep.py": _text("import pytest\npytest.", "skip('x')\n"),
        "sub/text_only.py": _text('TEXT = "# no', 'qa"\n'),
    }
    for name, source in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    found = offenders((tmp_path,))
    assert found == {
        str(tmp_path / "sub" / "deep.py"): {"skip": [2]},
        str(tmp_path / "waived.py"): {"suppression": [1]},
    }
