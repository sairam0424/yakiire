"""S05 pipeline M3, unit U2: the shared T5 helpers (`make_t5_db`, `make_t5_home`, `T5_DAYS`).

The expected numbers are the hand-typed T5 oracle of `measure_support`; nothing is computed by the
code under test, and the shipped store, measures and rollup run for real on a temporary folder.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from tests.telemetry.pipeline.measure_support import ALPHA_EXPECTED, BETA_EXPECTED
from tests.telemetry.pipeline.support import isolate
from tests.telemetry.pipeline.t5_support import T5_DAYS, make_t5_db, make_t5_home
from yakiire.core.config import db_path
from yakiire.telemetry.measures import get_measures
from yakiire.telemetry.pseudonym import KEY_BYTES, key_path, load_key
from yakiire.telemetry.store import open_store_readonly

# the days of the T5 table of spec section 6, typed by hand
EXPECTED_T5_DAYS = frozenset({"2026-11-20", "2026-11-22", "2026-11-24", "2026-11-25"})


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    isolate(tmp_path, monkeypatch)


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def test_t5_days_are_the_days_of_the_table() -> None:
    assert T5_DAYS == EXPECTED_T5_DAYS


def test_make_t5_db_stores_alpha_and_beta(tmp_path: Path) -> None:
    conn = make_t5_db(tmp_path / "t5.db")
    try:
        alpha = get_measures(conn, "alpha")
        beta = get_measures(conn, "beta")
        assert alpha is not None and beta is not None
        assert alpha.data["invocations"] == ALPHA_EXPECTED["invocations"]
        assert beta.data["invocations"] == BETA_EXPECTED["invocations"]
        assert alpha.window_end == "2026-11-26"
        assert get_measures(conn, "alpha", 7) is not None
        assert get_measures(conn, "nobody") is None
    finally:
        conn.close()


def test_make_t5_db_writes_the_daily_rows(tmp_path: Path) -> None:
    conn = make_t5_db(tmp_path / "t5.db")
    try:
        days = {row[0] for row in conn.execute("SELECT DISTINCT day FROM tel_measure_daily")}
        assert days == EXPECTED_T5_DAYS
    finally:
        conn.close()


def test_make_t5_home_holds_the_database_and_the_key(tmp_path: Path) -> None:
    home = make_t5_home(tmp_path)
    assert home == tmp_path / "state"
    assert db_path(home).is_file()
    assert key_path(home / "telemetry").is_file()
    assert len(load_key(home / "telemetry")) == KEY_BYTES
    conn = open_store_readonly(db_path(home))
    try:
        assert get_measures(conn, "alpha") is not None
        assert get_measures(conn, "beta") is not None
    finally:
        conn.close()


def test_make_t5_home_modes(tmp_path: Path) -> None:
    home = make_t5_home(tmp_path)
    assert _mode(key_path(home / "telemetry")) == 0o600
    assert _mode(home / "telemetry") == 0o700
    assert _mode(db_path(home)) == 0o600


def test_two_homes_are_independent(tmp_path: Path) -> None:
    first = make_t5_home(tmp_path / "one")
    second = make_t5_home(tmp_path / "two")
    assert first != second
    assert load_key(first / "telemetry") != load_key(second / "telemetry")
    conn = open_store_readonly(db_path(first))
    try:
        before = conn.execute("SELECT count(*) FROM tel_invocation").fetchone()[0]
    finally:
        conn.close()
    other = make_t5_db(tmp_path / "extra.db")
    try:
        other.execute("DELETE FROM tel_invocation")
        other.commit()
    finally:
        other.close()
    conn = open_store_readonly(db_path(second))
    try:
        assert conn.execute("SELECT count(*) FROM tel_invocation").fetchone()[0] == before
    finally:
        conn.close()
