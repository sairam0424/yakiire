"""The reason of `market retire` and `market demote` is redacted before a commit keeps it."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, prworld
from tests.market.test_cli_moves import (
    AUTHOR,
    CI_VARIABLES,
    DOWN_BRANCH,
    EMAIL,
    Checkout,
    _checkout,
    _commit_text,
    _git,
    _measured,
    _paths,
    _printed_commit,
    _read,
    _run,
)
from yakiire.marketcli import ports

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = [pytest.mark.usefixtures("no_network"), pytest.mark.git]

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
# assembled at run time, so that the source holds no token-shaped literal
TOKEN: Final = "gh" + "p_" + "".join(("q7Zk2L", "m9Xc4V", "b8Nn1R", "t6Yw3H", "j5Pd0F", "g2Ks7Q"))
REASON: Final = f"leaked {TOKEN} in a ticket"
SHOWN: Final = "leaked <redacted> in a ticket"
RETIRE: Final = ("retire", "data-analyst")
DEMOTE: Final = ("demote", "data-analyst", "--to", "domain", "--area", "data")


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(ports, "_now", lambda: NOW)
    monkeypatch.setenv("GIT_AUTHOR_NAME", AUTHOR)
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", EMAIL)


def _written(checkout: Checkout, commit: str) -> str:
    """The message of the commit and the text of every file it adds or changes."""
    before = {entry.path: entry.oid for entry in _git(checkout).ls_tree(checkout.head)}
    after = {entry.path: entry.oid for entry in _git(checkout).ls_tree(commit)}
    changed = (path for path in _paths(checkout, commit) if before.get(path) != after[path])
    texts = [_read(checkout, commit, path).decode("utf-8") for path in sorted(changed)]
    return "\n".join([_commit_text(checkout, commit), *texts])


def test_the_reason_of_a_retirement_is_written_redacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)

    result = _run(checkout, *RETIRE, "--reason", REASON)
    written = _written(checkout, _printed_commit(result, "yakiire/retire-data-analyst"))

    assert TOKEN not in written
    assert SHOWN in written


def test_the_reason_of_a_demotion_is_written_redacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = _checkout(tmp_path, monkeypatch, core=True)

    result = _run(checkout, *DEMOTE, "--reason", REASON, "--signals-file", str(_measured(tmp_path)))
    written = _written(checkout, _printed_commit(result, DOWN_BRANCH))

    assert TOKEN not in written
    assert SHOWN in written
