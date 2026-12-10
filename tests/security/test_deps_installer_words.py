"""The words that name an installer in SCAN-DEP-001: a version suffix is allowed after `pip`, also
after `python -m pip`, and a longer word is not an installer."""

import pytest

from tests.security.rule_helpers import make_ctx, make_view
from yakiire.security.rules.deps import dep_001


def found_at(text: str) -> list[int]:
    """The column of each DEP-001 finding in `text`, as one line."""
    return [each.col for each in dep_001(make_view(text), make_ctx())]


@pytest.mark.parametrize(
    "text",
    [
        "pip3 install requests",
        "pip3.12 install requests",
        "python -m pip install requests",
        "python -m pip3 install requests",
        "python3.12 -m pip3.12 install requests",
        "PYTHON3 -M PIP3 INSTALL requests",
    ],
)
def test_a_version_after_pip_or_python_still_names_the_installer(text: str) -> None:
    assert found_at(text) == [1]


@pytest.mark.parametrize(
    "text",
    [
        "pipx install requests",
        "python -m pipx install requests",
        "python -m pip-tools install requests",
        "pip-compile install requests",
        "python -mpip install requests",
    ],
)
def test_a_longer_word_or_a_joined_option_is_no_installer(text: str) -> None:
    assert found_at(text) == []
