"""S05 pipeline M3, unit U12: the privacy canary over a whole home, after every command has run.

The flow of `flow_support.run_flow` runs on a home whose scenario envelopes carry a prompt sentinel
and whose OTLP replay body carries the sentinel of the T2 fixture and two raw ids; a collector token
is created first. One connection is held open from the first command on, so `-wal` and `-shm` are
on disk when the scan comes. After the last command, `canary.scan_tree` finds none of the needles in
the database files, the built site and every captured output: the prompt texts, the raw user
references (the spool and the replay body hold them by design and are not scanned for them), the
collector token, the pseudonym key (raw and as hex), and, outside the database, the pseudonymous
user keys. Controls prove that each needle is really on disk where it belongs and that the scan
reads what it is pointed at. The rest pins the file modes, a doctor without a failure and the floor
of the public pages.
"""

from __future__ import annotations

import os
import shutil
import stat
from collections.abc import Iterator
from contextlib import ExitStack
from pathlib import Path
from typing import Final

import pytest

from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import flow_support as fs
from tests.telemetry.pipeline import support
from tests.telemetry.pipeline.canary import scan_tree
from tests.telemetry.pipeline.otlp_fixtures import SENTINEL as OTLP_SENTINEL
from yakiire.core.config import db_path
from yakiire.dash.names import page_name
from yakiire.telemetry.pseudonym import KEY_FILE_NAME

PRIVATE_MODE: Final[int] = 0o600
SIDE_SUFFIXES: Final[tuple[str, ...]] = ("", "-wal", "-shm")
SMALL_COUNTS: Final[frozenset[str]] = frozenset({"1", "2"})
SMALL_GROUP: Final[int] = 3
RAW_REFERENCES: Final[tuple[str, ...]] = (
    support.USER_ONE,
    support.USER_TWO,
    fs.RESOURCE_ID,
    fs.RECORD_ID,
)


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)
    for name in [name for name in os.environ if name.startswith("OTEL_LOG_")]:
        monkeypatch.delenv(name)


@pytest.fixture
def flow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[fs.Flow]:
    sent = fs.taint_scenario(monkeypatch)
    body = fs.write_replay_body(tmp_path / "inputs")
    with ExitStack() as stack:
        built = fs.run_flow(tmp_path, replay=body, text_forms=True, stack=stack)
        assert sent
        assert all(fs.PROMPT_SENTINEL in str(envelope) for envelope in sent)
        yield built


# --- what is looked for, and where ---------------------------------------------------------------


def _key(flow: fs.Flow) -> bytes:
    return (flow.home / "telemetry" / KEY_FILE_NAME).read_bytes()


def _token_file(flow: fs.Flow) -> Path:
    return Path(flow.step("token").stdout.strip())


def _token(flow: fs.Flow) -> str:
    return _token_file(flow).read_text(encoding="utf-8").strip()


def _database_needles(flow: fs.Flow) -> list[bytes]:
    """Never in the database: prompt texts, raw references, the token and the key."""
    key = _key(flow)
    return [
        fs.PROMPT_SENTINEL.encode(),
        OTLP_SENTINEL.encode(),
        *(reference.encode() for reference in RAW_REFERENCES),
        _token(flow).encode(),
        key,
        key.hex().encode(),
    ]


def _output_needles(flow: fs.Flow) -> list[bytes]:
    """Never in a page or an output: the database needles and the pseudonymous user keys."""
    users = [key.encode() for key in fs.stored_user_keys(flow.home)]
    assert users
    return [*_database_needles(flow), *users]


def _database_copy(flow: fs.Flow) -> Path:
    """The database, its `-wal` and its `-shm` copied into a folder of their own."""
    target = flow.root / "database-copy"
    target.mkdir()
    main = db_path(flow.home)
    for suffix in SIDE_SUFFIXES:
        source = main.with_name(main.name + suffix)
        assert source.is_file(), f"{source.name} is not on disk"
        shutil.copyfile(source, target / source.name)
    return target


def _captured_outputs(flow: fs.Flow) -> Path:
    """Every stdout and stderr of the flow, one file each."""
    target = flow.root / "captured"
    target.mkdir()
    for index, step in enumerate(flow.steps):
        (target / f"{index:02d}-{step.name}.out").write_text(step.stdout, encoding="utf-8")
        (target / f"{index:02d}-{step.name}.err").write_text(step.stderr, encoding="utf-8")
    return target


# --- the flow and the controls -------------------------------------------------------------------


def test_every_step_of_the_flow_exits_zero(flow: fs.Flow) -> None:
    assert fs.failed_steps(flow.steps) == []
    assert flow.step("ingest-replay").document()["accepted"] > 0
    assert flow.step("ingest-spool").document()["accepted"] > 0


def test_the_needles_are_on_disk_where_they_belong(flow: fs.Flow) -> None:
    spool = flow.home / "telemetry" / "spool"
    held = {path.name for path in scan_tree(spool, [ref.encode() for ref in RAW_REFERENCES[:2]])}
    assert held  # the spool keeps the raw references of the two users, by design
    body = flow.root / "inputs"
    replay_needles = [OTLP_SENTINEL.encode(), fs.RESOURCE_ID.encode(), fs.RECORD_ID.encode()]
    assert [path.name for path in scan_tree(body, replay_needles)] == ["body.json"]
    telemetry = flow.home / "telemetry"
    assert scan_tree(telemetry, [_token(flow).encode()]) == [_token_file(flow)]
    assert scan_tree(telemetry, [_key(flow)]) == [telemetry / KEY_FILE_NAME]
    captured = _captured_outputs(flow)
    assert scan_tree(captured, [_token_file(flow).name.encode()])  # the scan reads the outputs


def test_the_emitter_never_spooled_the_prompt_the_token_or_the_key(flow: fs.Flow) -> None:
    spool = flow.home / "telemetry" / "spool"
    needles = [fs.PROMPT_SENTINEL.encode(), _token(flow).encode(), _key(flow)]
    assert scan_tree(spool, needles) == []


# --- the canary ----------------------------------------------------------------------------------


def test_the_database_files_hold_no_needle(flow: fs.Flow) -> None:
    copy = _database_copy(flow)
    names = {path.name for path in copy.iterdir()}
    assert names == {"yakiire.db", "yakiire.db-wal", "yakiire.db-shm"}
    assert scan_tree(copy, _database_needles(flow)) == []


def test_the_built_site_holds_no_needle(flow: fs.Flow) -> None:
    assert any(flow.out.rglob("*.html"))
    assert scan_tree(flow.out, _output_needles(flow)) == []


def test_no_captured_output_holds_a_needle(flow: fs.Flow) -> None:
    captured = _captured_outputs(flow)
    assert scan_tree(captured, _output_needles(flow)) == []


def test_the_token_command_prints_the_path_only(flow: fs.Flow) -> None:
    printed = flow.step("token").stdout
    assert printed.strip() == str(_token_file(flow))
    assert _token(flow) not in printed


# --- modes, doctor and the floor of the public pages ---------------------------------------------


def test_the_database_the_key_and_the_token_are_private_files(flow: fs.Flow) -> None:
    main = db_path(flow.home)
    paths = [main.with_name(main.name + suffix) for suffix in SIDE_SUFFIXES]
    paths += [flow.home / "telemetry" / KEY_FILE_NAME, _token_file(flow)]
    modes = {path.name: stat.S_IMODE(path.stat().st_mode) for path in paths}
    assert modes == dict.fromkeys(modes, PRIVATE_MODE)
    assert len(modes) == len(paths)


def test_doctor_reports_no_failure_on_this_home(flow: fs.Flow) -> None:
    for name in ("doctor", "doctor-text"):
        assert flow.step(name).exit_code == 0
    document = flow.step("doctor").document()
    statuses = {check["id"]: check["status"] for check in document["checks"]}
    assert document["ok"] is True
    assert "fail" not in statuses.values()
    assert statuses["db_modes"] == "pass" and statuses["pseudonym_key"] == "pass"


def test_the_public_pages_show_the_floor_and_never_a_small_count(flow: fs.Flow) -> None:
    pages = {
        path.relative_to(flow.out).as_posix(): path.read_text(encoding="utf-8")
        for path in flow.out.rglob("*.html")
    }
    owner = flow.step("leaders").document()["rows"]
    small = [
        str(row["skill_key"])
        for row in owner
        if isinstance(row["users"], int) and 0 < row["users"] < SMALL_GROUP
    ]
    assert small  # the owner view is exact: small groups exist in this story
    shown = [value for page in pages.values() for value in fs.floored_values(page)]
    assert fs.HIDDEN in shown
    assert not SMALL_COUNTS & set(shown)
    for skill in small:
        cells = fs.labelled_cells(pages[page_name(skill)])
        assert {value for label, value in cells if label == "Users"} == {fs.HIDDEN}
