"""What the documents say about `python3 -m json.tool` is no more than the rows of its tests show.

SECURITY.md ("Regular expressions see shapes") lists the pretty-printer as a pinned false alarm and
says when it is still read. The first wording of that sentence said that a call with "an option or
a redirect after it" is read. A real run showed the second half is wrong: a redirect to a file
(`> out.json`) is clean, and only the redirect of the error stream (`2>&1`) is read. The sentence
names the redirect of the error stream now, and every shape it names is a row of
`test_rules_exec_001_json_tool.py`, read here by the rule itself: a claim of the document has to be
a row, and a redirect to a file has to be a row of the clean ones.
"""

import re
from typing import Final

import pytest

from tests.contracts.test_docs_scoped import README, SECURITY, bullet
from tests.contracts.test_docs_support import read_doc, squash
from tests.security.rule_helpers import make_ctx, make_view, places
from tests.security.test_rules_exec_001_json_tool import CLEAN, REMAINING_FALSE_ALARMS
from yakiire.security.rules.code import exec_001

PIPE: Final = "|"
SECURITY_BULLET: Final = "- **Regular expressions see shapes.**"
README_BULLET: Final = "- **The pattern rules flag some harmless text.**"
PASSED_OVER: Final = "the pretty-printer is passed over only when it ends the command"
ERROR_STREAM: Final = "a redirect of the error stream"
# the clause of SECURITY.md that follows the example, up to the closing parenthesis
CLAUSE: Final = re.compile(
    re.escape(f"`curl URL {PIPE} python3 -m json.tool --sort-keys` read as running a download (")
    + r"(?P<note>[^)]*)\)"
)


def _note() -> str:
    line = squash(bullet(read_doc(SECURITY), SECURITY_BULLET))
    found = CLAUSE.search(line)
    assert found is not None, "the pretty-printer is no longer a pinned false alarm in SECURITY.md"
    return found.group("note")


def _is_read(line: str) -> bool:
    return places(exec_001(make_view(line), make_ctx())) != []


def test_the_sentence_of_security_md_says_when_the_pretty_printer_is_passed_over() -> None:
    assert PASSED_OVER in _note()


def test_the_sentence_names_no_redirect_but_that_of_the_error_stream() -> None:
    note = _note()
    assert ERROR_STREAM in note
    assert re.findall(r"redirect(?! of the error stream)", note) == [], note


@pytest.mark.parametrize("name", ["an-option-after-the-module", "a-redirect-of-the-error-stream"])
def test_each_shape_that_the_sentence_says_is_read_is_a_finding_of_the_rule(name: str) -> None:
    assert _is_read(dict(REMAINING_FALSE_ALARMS)[name])


@pytest.mark.parametrize("name", ["redirected-to-a-file", "redirect-glued-to-the-module"])
def test_a_redirect_to_a_file_is_not_read_so_the_sentence_must_not_claim_it(name: str) -> None:
    assert not _is_read(dict(CLEAN)[name])


def test_the_readme_says_the_same_about_where_the_pretty_printer_is_passed_over() -> None:
    assert PASSED_OVER in squash(bullet(read_doc(README), README_BULLET))
