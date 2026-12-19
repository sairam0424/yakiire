"""GOLDEN (S05 plan step 1): what `top` and `unused` print from a fixed hook spool.

The spool is made by the shipped emitter from the story in `support.write_scenario`: two users,
tied counts, a double fire, an attempt that never completed, a failed load, a tool call that is not
a skill, and eval traffic. Later steps of S05 (the drain, the store, `ingest`) must leave these
four outputs and the spool bytes exactly as they are, so each is pinned here as literal text.
Dates and the temporary folder are replaced by `<DATE>` and `<TMP>` (see `support.normalised`).
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.pipeline import support as s
from yakiire.telemetry import privacy

EMITTED = 27
EVENTS = {
    "session.started": 1,
    "skill.agent_chosen": 8,
    "skill.loaded": 6,
    "skill.load_failed": 1,
    "skill.user_typed": 9,
    "tool.called": 1,
    "session.ended": 1,
}

NOTE_COLLECTION = "note: collection started <DATE>: earlier days in the window were not collected"
NOTE_EVAL = (
    "note: 2 eval-tagged event(s) were left out of the numbers "
    "(YAKIIRE_EVAL=1 in the environment of the hook marks eval traffic)"
)

TOP_TEXT = [
    "skill                             usage  agent  user  attempts  users",
    "alpha                                 4      3     1         0      2",
    "beta                                  3      0     3         0      1",
    "bravo                                 3      1     2         0      1",
    "charlie                               3      0     3         0      2",
    "delta                                 1      1     0         0      1",
    "gamma                                 0      0     0         1      0",
]
TOP_NOTES = [NOTE_COLLECTION, NOTE_EVAL]

TOP_KEYS = [
    "source",
    "window_days",
    "unreadable_lines",
    "invalid_name_skills",
    "eval_excluded",
    "unreadable_files",
    "spool_capped",
    "skills_total",
    "truncated",
    "skills",
]
ROW_KEYS = ["skill", "usage", "agent", "user", "attempts", "users"]
TOP_ROWS = [
    ("alpha", 4, 3, 1, 0, 2),
    ("beta", 3, 0, 3, 0, 1),
    ("bravo", 3, 1, 2, 0, 1),
    ("charlie", 3, 0, 3, 0, 2),
    ("delta", 1, 1, 0, 0, 1),
    ("gamma", 0, 0, 0, 1, 0),
]

UNUSED_TEXT = [
    "available     8   (0 switched off and 0 from disabled plugins are not counted)",
    "used          6   in the last 28 days",
    "never used    2   (not seen in the last 28 days)",
    "",
    "skill                                    from",
    "omega                                    yours",
    "live:one                                 live",
]
UNUSED_NOTES = [
    NOTE_COLLECTION,
    "note: switched off: 0 (read from <TMP>/cfg/settings.json); plugins read: 1 (0 disabled)",
    "note: 1 skill(s) counted as used were only attempted "
    "(the model called them but no result came back): gamma",
    NOTE_EVAL,
]
UNUSED_JSON: dict[str, Any] = {
    "source": "spool",
    "window_days": 28,
    "available": 8,
    "used": 6,
    "never_used": 2,
    "switched_off": 0,
    "switched_off_skills": [],
    "plugins_read": 1,
    "plugins_disabled": 0,
    "disabled_plugin_skills": 0,
    "unreadable": 0,
    "settings_readable": True,
    "skills_dirs_without_skills": [],
    "not_in_available": [],
    "attempt_only": ["gamma"],
    "eval_excluded": 2,
    "unreadable_lines": 0,
    "unreadable_files": 0,
    "spool_capped": False,
    "truncated": False,
    "unused": [
        {"skill": "omega", "origin": "yours"},
        {"skill": "live:one", "origin": "live"},
    ],
}


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s.isolate(tmp_path, monkeypatch)


@pytest.fixture
def home(tmp_path: Path) -> Path:
    state = s.make_home(tmp_path)
    assert s.write_scenario(state, s.FixedClock()) == EMITTED
    return state


def top(home: Path, *extra: str) -> Any:
    result = s.invoke("top", "--source", "spool", "--home", str(home), *extra)
    assert result.exit_code == 0, result.output
    return result


def unused(home: Path, tmp_path: Path, *extra: str) -> Any:
    config = s.make_catalog(tmp_path)
    args = ["unused", "--source", "spool", "--home", str(home), "--config-dir", str(config), *extra]
    result = s.invoke(*args)
    assert result.exit_code == 0, result.output
    return result


def test_the_fixture_is_what_the_shipped_emitter_spooled(home: Path) -> None:
    rows = [json.loads(line) for line in s.spool_lines(home)]
    assert len(rows) == EMITTED
    assert dict(Counter(row["event"] for row in rows)) == EVENTS
    for row in rows:
        assert list(row) == [name for name in privacy.ENVELOPE_FIELDS if name in row]
        assert row["user_ref"] in (s.USER_ONE, s.USER_TWO)
    assert sum(1 for row in rows if row["is_eval"] is True) == 2


def test_top_text_from_the_spool_is_the_golden(home: Path, tmp_path: Path) -> None:
    result = top(home)
    assert s.normalised(result.stdout, tmp_path) == TOP_TEXT
    assert s.normalised(result.stderr, tmp_path) == TOP_NOTES


def test_top_json_from_the_spool_is_the_golden(home: Path) -> None:
    payload = json.loads(top(home, "--json").stdout)
    assert list(payload) == TOP_KEYS
    assert [list(row) for row in payload["skills"]] == [ROW_KEYS] * len(TOP_ROWS)
    assert [tuple(row.values()) for row in payload["skills"]] == TOP_ROWS
    assert {key: payload[key] for key in TOP_KEYS if key != "skills"} == {
        "source": "spool",
        "window_days": 28,
        "unreadable_lines": 0,
        "invalid_name_skills": 0,
        "eval_excluded": 2,
        "unreadable_files": 0,
        "spool_capped": False,
        "skills_total": 6,
        "truncated": False,
    }


def test_rows_with_the_same_count_are_ordered_by_name(home: Path) -> None:
    payload = json.loads(top(home, "--json").stdout)
    tied = [row["skill"] for row in payload["skills"] if row["usage"] == 3]
    assert tied == ["beta", "bravo", "charlie"]
    assert "evalonly" not in {row["skill"] for row in payload["skills"]}


def test_unused_text_from_the_spool_is_the_golden(home: Path, tmp_path: Path) -> None:
    result = unused(home, tmp_path)
    assert s.normalised(result.stdout, tmp_path) == UNUSED_TEXT
    assert s.normalised(result.stderr, tmp_path) == UNUSED_NOTES


def test_unused_json_from_the_spool_is_the_golden(home: Path, tmp_path: Path) -> None:
    payload = json.loads(unused(home, tmp_path, "--json").stdout)
    assert list(payload) == list(UNUSED_JSON)
    assert payload == UNUSED_JSON


def test_top_and_unused_leave_every_file_of_the_state_folder_as_it_was(
    home: Path, tmp_path: Path
) -> None:
    def snapshot() -> dict[str, bytes]:
        return {
            str(path.relative_to(home)): path.read_bytes()
            for path in sorted(home.rglob("*"))
            if path.is_file()
        }

    before = snapshot()
    assert any(name.startswith("telemetry/spool/") for name in before)
    for extra in ((), ("--json",)):
        top(home, *extra)
        unused(home, tmp_path, *extra)
    assert snapshot() == before
