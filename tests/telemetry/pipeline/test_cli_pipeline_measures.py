"""S05 pipeline M3, unit U10a: `measures`, one skill over any window, computed live.

The command runs through the unregistered `pipeline_app` against the T5 database of spec section 6
(stored by the shipped rollup) on a temporary state folder; sockets are forbidden. The alpha text is
the 4.1 sample of the spec, typed byte for byte; the other expected values are the T5 oracle
(`measure_support`) or typed next to the case. Nothing the command computes is used as its own
oracle, and nothing is mocked: the one trip-wire replaces `open_store` so a read-write open fails
loudly.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Final, NoReturn

import pytest

from tests.telemetry.pipeline import cli_db_support as dbs
from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from tests.telemetry.pipeline.measure_support import ALPHA_EXPECTED, T5_WINDOW_END
from yakiire.core.config import db_path
from yakiire.core.terminal import printable
from yakiire.telemetry import cli_pipeline

EXIT_OK: Final[int] = 0
EXIT_USAGE: Final[int] = 2
GOLDEN: Final[str] = (
    "\n".join(
        (
            "alpha  window 2026-10-30..2026-11-26 (28d)  agent *  quality full",
            "usage      5 (agent 3, user 1, nested 1)  users 2",
            "retention  1 of 2 users on >=3 days  rate 0.50",
            "reach      0.50 (2 of 4 active users)",
            "co-use     beta: 3 sessions, jaccard 0.60",
            "cost       mean 300.0 micros  p50 300  p90 500",
            "context    added p50 2400  mean 2400.0",
            "latency    p50 3000 ms  p90 5000 ms",
            "errors     2 of 5 invocations (0.40), 3 total",
            "tools      Read 4, Bash 3        models  claude-haiku-5-5 4, claude-sonnet-5-5 1",
            "versions   bbbb 3 (60%, latest), aaaa 2   agent  claude-code 5 (hook)",
            "installs   active 2, new 3, removed 1, adoption 1.00",
        )
    )
    + "\n"
)
BETA_LINES: Final[tuple[str, ...]] = (
    "beta  window 2026-10-30..2026-11-26 (28d)  agent *  quality full",
    "retention  1 of 2 users on >=3 days  rate 0.50",
    "reach      0.50 (2 of 4 active users)",
    "co-use     alpha: 3 sessions, jaccard 0.60",
    "cost       mean 67.5 micros  p50 60  p90 90",
    "latency    p50 600 ms  p90 900 ms",
    "errors     0 of 4 invocations (0.00), 0 total",
)
HOSTILE: Final[str] = "al\x1b[31mpha"
SQL_SHAPED: Final[str] = "x'; DROP TABLE tel_invocation; --"
# (as-of day, days, invocations, users) of alpha: its rows are on 11-20, 11-22 and 3 on 11-25
WINDOW_CASES: Final[tuple[tuple[str, int, int, int], ...]] = (
    ("2026-11-26", 7, 5, 2),
    ("2026-11-26", 5, 4, 2),
    ("2026-11-22", 3, 2, 1),
    ("2026-11-26", 1, 0, 0),
    ("2026-11-19", 28, 0, 0),
    ("2026-12-26", 28, 0, 0),
)
REFUSED: Final[tuple[tuple[str, ...], ...]] = (
    ("alpha", "--as-of", "2026-02-30"),
    ("alpha", "--as-of", "2026-1-5"),
    ("alpha", "--as-of", "tomorrow"),
    ("alpha", "--days", "0"),
    ("alpha", "--days", "-3"),
    ("alpha", "--days", "99999999999999999999"),
    ("",),
)


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)


@pytest.fixture
def t5(tmp_path: Path) -> Path:
    return cs.t5_home(tmp_path)


def _measures(home: Path, *args: str) -> Any:
    return cs.run("measures", *args, "--home", str(home))


def _document(result: Any) -> dict[str, Any]:
    assert result.exit_code == EXIT_OK, result.stderr
    document = json.loads(result.stdout)
    assert isinstance(document, dict)
    return document


def _refused(result: Any) -> None:
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert result.stderr != ""


def test_alpha_text_equals_the_spec_sample_byte_for_byte(t5: Path) -> None:
    result = _measures(t5, "alpha", "--as-of", T5_WINDOW_END)
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == GOLDEN
    assert result.stderr == ""


def test_the_day_defaults_to_today(t5: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli_pipeline, "today_utc", lambda: T5_WINDOW_END)
    assert _measures(t5, "alpha").stdout == GOLDEN


def test_beta_lines_carry_the_t5_values(t5: Path) -> None:
    result = _measures(t5, "beta", "--as-of", T5_WINDOW_END)
    assert result.exit_code == EXIT_OK, result.stderr
    lines = result.stdout.splitlines()
    assert len(lines) == 12
    for expected in BETA_LINES:
        assert expected in lines


def test_json_is_the_owner_view_with_exact_counts(t5: Path) -> None:
    document = _document(_measures(t5, "alpha", "--as-of", T5_WINDOW_END, "--json"))
    assert document["schema"] == 1
    assert (document["skill_key"], document["window_end"], document["window_days"]) == (
        "alpha",
        T5_WINDOW_END,
        28,
    )
    assert (document["agent"], document["team"], document["quality"]) == ("*", "*", "full")
    for key, value in ALPHA_EXPECTED.items():
        assert document[key] == value, key
    assert document["users"] == 2  # the owner surface has no small-group floor


@pytest.mark.parametrize(("as_of", "days", "invocations", "users"), WINDOW_CASES)
def test_as_of_and_days_move_the_window(
    t5: Path, as_of: str, days: int, invocations: int, users: int
) -> None:
    document = _document(_measures(t5, "alpha", "--as-of", as_of, "--days", str(days), "--json"))
    assert (document["window_end"], document["window_days"]) == (as_of, days)
    assert (document["invocations"], document["users"]) == (invocations, users)


@pytest.mark.parametrize("args", REFUSED)
def test_a_bad_day_length_or_skill_exits_2_with_empty_stdout(
    t5: Path, args: tuple[str, ...]
) -> None:
    _refused(_measures(t5, *args))


def test_agent_and_team_filters_narrow_the_rows(t5: Path) -> None:
    def invocations(*args: str) -> tuple[int, str, str]:
        document = _document(_measures(t5, "alpha", "--as-of", T5_WINDOW_END, "--json", *args))
        return document["invocations"], document["agent"], document["team"]

    assert invocations() == (5, "*", "*")
    assert invocations("--agent", "claude-code") == (5, "claude-code", "*")
    assert invocations("--agent", "codex") == (0, "codex", "*")
    assert invocations("--team", "platform") == (0, "*", "platform")


def test_an_unknown_skill_prints_the_zero_layout_and_exits_0(t5: Path) -> None:
    text = _measures(t5, "nosuch", "--as-of", T5_WINDOW_END)
    assert text.exit_code == EXIT_OK, text.stderr
    lines = text.stdout.splitlines()
    assert len(lines) == 12
    assert lines[0].startswith("nosuch  window 2026-10-30..2026-11-26 (28d)  agent *  quality ")
    assert "n/a" in text.stdout  # no data is n/a, never a made-up 0
    document = _document(_measures(t5, "nosuch", "--as-of", T5_WINDOW_END, "--json"))
    assert (document["invocations"], document["users"]) == (0, 0)
    # no users and no invocations leave a ratio without a denominator None; reach is 0 of 4 active
    assert (document["retention_rate"], document["error_rate"], document["reach"]) == (
        None,
        None,
        0.0,
    )


def test_a_missing_database_exits_2_and_creates_nothing(tmp_path: Path) -> None:
    fresh = tmp_path / "fresh"
    result = _measures(fresh, "alpha")
    _refused(result)
    assert "no telemetry database at" in result.stderr
    assert "(nothing collected yet)" in result.stderr
    assert not fresh.exists()
    empty = tmp_path / "empty"
    empty.mkdir()
    _refused(_measures(empty, "alpha"))
    assert list(empty.iterdir()) == []


def test_a_hostile_skill_name_is_printed_escaped(t5: Path) -> None:
    result = _measures(t5, HOSTILE, "--as-of", T5_WINDOW_END)
    assert result.exit_code == EXIT_OK, result.stderr
    assert "\x1b" not in result.stdout
    assert result.stdout.splitlines()[0].startswith(printable(HOSTILE) + "  window ")
    document = _document(_measures(t5, HOSTILE, "--as-of", T5_WINDOW_END, "--json"))
    assert document["skill_key"] == HOSTILE
    assert "\x1b" not in _measures(t5, HOSTILE, "--json").stdout  # JSON escapes it as \u001b


def test_an_sql_shaped_skill_name_is_only_a_name(t5: Path) -> None:
    before = dbs.count(t5, "tel_invocation")
    document = _document(_measures(t5, SQL_SHAPED, "--as-of", T5_WINDOW_END, "--json"))
    assert (document["skill_key"], document["invocations"]) == (SQL_SHAPED, 0)
    assert dbs.count(t5, "tel_invocation") == before > 0


def test_the_command_reads_the_database_and_never_opens_it_for_writing(
    t5: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _refuse(*_args: Any, **_kwargs: Any) -> NoReturn:
        raise AssertionError("measures opened the database for writing")

    monkeypatch.setattr(cli_pipeline, "open_store", _refuse)
    before = dbs.digest(db_path(t5))
    assert _measures(t5, "alpha", "--as-of", T5_WINDOW_END).exit_code == EXIT_OK
    assert dbs.digest(db_path(t5)) == before
