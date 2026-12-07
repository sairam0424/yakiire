"""An HTML comment that is never closed ends the search for comments, wherever it opens.

`html_comment_spans` looks for `<!--` and then for `-->`; with no `-->` left, no later opener can
close either, so the search stops. Without that stop the next search would begin before the opener
it just found and never end: a line of prose and an opener without a closer would hang a scan. The
check runs in a child process with a limit, so the answer to such a bug is a failed test, not a
test run that never finishes.
"""

import subprocess
import sys

import pytest

from tests.support.paths import SRC

LIMIT_S = 10
PROBE = (
    "import sys\n"
    "from yakiire.security.rules.patterns import html_comment_spans\n"
    "print(html_comment_spans(sys.argv[1]))\n"
)
BODY = "a hidden instruction for the model " * 2  # 70 characters: over the minimum of a finding


def spans_of(text: str) -> str:
    try:
        result = subprocess.run(
            [sys.executable, "-c", PROBE, text],
            capture_output=True,
            text=True,
            cwd=SRC,
            timeout=LIMIT_S,
            check=False,
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"html_comment_spans did not return within {LIMIT_S} seconds")
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


@pytest.mark.parametrize(
    "text",
    [
        f"<!-- {BODY}",
        f"intro\n<!-- {BODY}",
        f"x <!-- {BODY}\nmore <!-- {BODY}",
        "a" * 40 + f" <!-- {BODY}",
    ],
    ids=["at the start", "after a line", "two openers", "after forty characters"],
)
def test_an_opener_with_no_closer_gives_no_comment_and_ends_the_search(text: str) -> None:
    assert spans_of(text) == "[]"


def test_a_closed_comment_before_an_unclosed_one_is_still_found() -> None:
    text = f"top\n<!-- {BODY} -->\nmiddle\n<!-- {BODY}"
    assert spans_of(text) == f"[(2, ' {BODY} ')]"
