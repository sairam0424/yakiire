"""S05 pipeline M3, unit U10a: `leaders`, the ranking of the stored measure windows.

The command runs through the unregistered `pipeline_app` against the T5 database of spec section 6
(its windows stored by the shipped rollup) on a temporary state folder; sockets are forbidden. The
expected values are the T5 oracle of the spec, typed next to each case: alpha has 5 invocations,
2 users, a mean cost of 300.0 micros, an error rate of 0.4 and a retention of 0.5; beta has 4, 2,
67.5, 0.0 and 0.5. The owner surface shows exact counts, so a user count of 2 is never `<3`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Final, NoReturn

import pytest

from tests.telemetry.pipeline import cli_db_support as dbs
from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from yakiire.telemetry import cli_pipeline

EXIT_OK: Final[int] = 0
EXIT_USAGE: Final[int] = 2
HEADER: Final[str] = "leaders by {by}  window {start}..2026-11-26 ({days}d)  agent {agent}"
NO_MEASURES: Final[str] = "no stored measures yet (run `yakiire telemetry rollup`)\n"
DAYS_REFUSED: Final[str] = "stored windows exist for 28 and 7 days; use measures SKILL --days N"
# (ranking, [(skill, value)] best first)
BY_CASES: Final[tuple[tuple[str, tuple[tuple[str, float], ...]], ...]] = (
    ("users", (("alpha", 2), ("beta", 2))),
    ("usage", (("alpha", 5), ("beta", 4))),
    ("cost", (("alpha", 300.0), ("beta", 67.5))),
    ("errors", (("alpha", 0.4), ("beta", 0.0))),
    ("retention", (("alpha", 0.5), ("beta", 0.5))),
)
ROW_KEYS: Final[frozenset[str]] = frozenset(
    {"rank", "skill_key", "quality", "value", "invocations", "users"}
)


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)


@pytest.fixture
def t5(tmp_path: Path) -> Path:
    return cs.t5_home(tmp_path)


def _leaders(home: Path, *args: str) -> Any:
    return cs.run("leaders", *args, "--home", str(home))


def _document(result: Any) -> dict[str, Any]:
    assert result.exit_code == EXIT_OK, result.stderr
    document = json.loads(result.stdout)
    assert isinstance(document, dict)
    return document


def _refused(result: Any) -> None:
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert result.stderr != ""


@pytest.mark.parametrize(("by", "expected"), BY_CASES)
def test_each_ranking_shows_the_exact_owner_values(
    t5: Path, by: str, expected: tuple[tuple[str, float], ...]
) -> None:
    document = _document(_leaders(t5, "--by", by, "--json"))
    rows = document["rows"]
    assert [(row["skill_key"], row["value"]) for row in rows] == list(expected)
    assert [row["rank"] for row in rows] == [1, 2]
    assert [row["invocations"] for row in rows] == [5, 4]
    assert [row["users"] for row in rows] == [2, 2]  # exact: the floor is not applied here
    assert {row["quality"] for row in rows} == {"full"}


def test_the_text_of_a_ranking_is_a_header_and_one_line_per_skill(t5: Path) -> None:
    usage = _leaders(t5, "--by", "usage")
    assert usage.exit_code == EXIT_OK, usage.stderr
    assert usage.stdout == (
        HEADER.format(by="usage", start="2026-10-30", days=28, agent="*")
        + "\n  1  alpha  value 5  invocations 5  users 2\n"
        "  2  beta  value 4  invocations 4  users 2\n"
    )
    cost = _leaders(t5, "--by", "cost").stdout.splitlines()
    assert cost[1:] == [
        "  1  alpha  value 300.00  invocations 5  users 2",
        "  2  beta  value 67.50  invocations 4  users 2",
    ]
    errors = _leaders(t5, "--by", "errors").stdout.splitlines()
    assert [line.split("  ")[3:4] for line in errors[1:]] == [["value 0.40"], ["value 0.00"]]


def test_the_default_ranking_is_by_users_and_ties_go_by_skill_key(t5: Path) -> None:
    result = _leaders(t5)
    assert result.stdout.splitlines()[0] == HEADER.format(
        by="users", start="2026-10-30", days=28, agent="*"
    )
    assert [line.split("  ")[2] for line in result.stdout.splitlines()[1:]] == ["alpha", "beta"]


def test_no_text_or_json_of_the_owner_surface_shows_the_floor_marker(t5: Path) -> None:
    for by, _expected in BY_CASES:
        assert "<3" not in _leaders(t5, "--by", by).stdout
        assert "<3" not in _leaders(t5, "--by", by, "--json").stdout


def test_limit_cuts_the_list_and_is_bounded(t5: Path) -> None:
    rows = _document(_leaders(t5, "--limit", "1", "--json"))["rows"]
    assert [row["skill_key"] for row in rows] == ["alpha"]
    assert len(_document(_leaders(t5, "--limit", "200", "--json"))["rows"]) == 2
    _refused(_leaders(t5, "--limit", "0"))
    _refused(_leaders(t5, "--limit", "201"))


def test_the_stored_windows_are_28_and_7_days(t5: Path) -> None:
    seven = _leaders(t5, "--days", "7")
    assert seven.exit_code == EXIT_OK, seven.stderr
    assert seven.stdout.splitlines()[0] == HEADER.format(
        by="users", start="2026-11-20", days=7, agent="*"
    )
    assert _document(_leaders(t5, "--days", "28", "--json"))["days"] == 28
    refused = _leaders(t5, "--days", "14")
    _refused(refused)
    assert DAYS_REFUSED in refused.stderr
    _refused(_leaders(t5, "--days", "0"))


def test_agent_narrows_to_the_stored_windows_of_that_agent(t5: Path) -> None:
    named = _leaders(t5, "--agent", "claude-code")
    assert named.stdout.splitlines()[0] == HEADER.format(
        by="users", start="2026-10-30", days=28, agent="claude-code"
    )
    unknown = _leaders(t5, "--agent", "codex")
    assert (unknown.exit_code, unknown.stdout) == (EXIT_OK, NO_MEASURES)


def test_json_has_the_documented_shape(t5: Path) -> None:
    document = _document(_leaders(t5, "--by", "retention", "--json"))
    assert set(document) == {"schema", "by", "days", "window_end", "rows"}
    assert (document["schema"], document["by"], document["days"]) == (1, "retention", 28)
    assert document["window_end"] == "2026-11-26"
    assert all(set(row) == ROW_KEYS for row in document["rows"])


def test_no_stored_windows_is_a_message_not_an_error(tmp_path: Path) -> None:
    home = dbs.home_with_batches(tmp_path)  # a database without a rollup
    text = _leaders(home)
    assert (text.exit_code, text.stdout, text.stderr) == (EXIT_OK, NO_MEASURES, "")
    document = _document(_leaders(home, "--json"))
    assert document == {
        "schema": 1,
        "by": "users",
        "days": 28,
        "window_end": None,
        "rows": [],
    }


def test_there_is_no_team_option(t5: Path) -> None:
    _refused(_leaders(t5, "--team", "platform"))
    help_text = cs.run("leaders", "--help")
    assert help_text.exit_code == EXIT_OK
    assert "--team" not in help_text.stdout


def test_an_unknown_ranking_exits_2(t5: Path) -> None:
    refused = _leaders(t5, "--by", "bogus")
    _refused(refused)
    assert "--by must be one of" in refused.stderr


def test_a_missing_database_exits_2_and_creates_nothing(tmp_path: Path) -> None:
    fresh = tmp_path / "fresh"
    result = _leaders(fresh)
    _refused(result)
    assert "no telemetry database at" in result.stderr
    assert "(nothing collected yet)" in result.stderr
    assert not fresh.exists()


def test_the_command_never_opens_the_database_for_writing(
    t5: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _refuse(*_args: Any, **_kwargs: Any) -> NoReturn:
        raise AssertionError("leaders opened the database for writing")

    monkeypatch.setattr(cli_pipeline, "open_store", _refuse)
    assert _leaders(t5).exit_code == EXIT_OK
