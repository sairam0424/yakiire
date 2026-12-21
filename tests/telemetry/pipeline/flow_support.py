"""Shared steps of the M3 acceptance tests (S05 pipeline M3, unit U12).

The two acceptance modules (`test_cli_smoke_m3`, `test_pipeline_m3_privacy`) tell the same story:
the SHIPPED hook emitter spools a scenario, then the unregistered `pipeline_app` and `dash_app`
carry it from the spool to a static site. This module holds what both need: the steps in their
fixed order (each captured with its exit code, stdout and stderr), the scenario whose envelopes
carry a prompt sentinel, the spool splitter of the late-data test and a reader of the table cells
of a page. A plain support module: no conftest, no guard module, no value special-cased on the
input of a test.
"""

from __future__ import annotations

import json
import os
import time
from contextlib import ExitStack, closing
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Final

import pytest
from typer.testing import CliRunner, Result

from tests.telemetry.pipeline import cli_db_support as dbs
from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from tests.telemetry.pipeline.otlp_fixtures import t2_body
from yakiire.core.config import db_path
from yakiire.dash.cli import dash_app
from yakiire.telemetry.pseudonym import KEY_BYTES, KEY_FILE_NAME
from yakiire.telemetry.store import open_store

EXIT_OK: Final[int] = 0
SKILL: Final[str] = "alpha"
HIDDEN: Final[str] = "<3"
FLOORED_LABELS: Final[frozenset[str]] = frozenset({"Users", "Retained users", "Active installs"})
#: The prompt text injected into every scenario envelope: the emitter must never spool it.
PROMPT_SENTINEL: Final[str] = "m3-prompt-sentinel-4c8e1d07 summarise the private design file"
#: Raw ids of the OTLP replay body (unique and long, so a match cannot be by chance).
RESOURCE_ID: Final[str] = "ur-m3-canary-resource-5d27c1e8"
RECORD_ID: Final[str] = "u-m3-canary-record-91ab4e03"
#: A key chosen by the test, so two homes pseudonymize the same raw reference the same way.
FIXED_KEY: Final[bytes] = bytes(range(1, KEY_BYTES + 1))
SPOOL_FILE_MODE: Final[int] = 0o600
SPOOL_DIR_MODE: Final[int] = 0o700
NANOS_PER_MILLI: Final[int] = 1_000_000

_dash_runner = CliRunner()


@dataclass(frozen=True)
class Step:
    """One command run: its name in the flow, its exit code and what it wrote."""

    name: str
    exit_code: int
    stdout: str
    stderr: str

    def document(self) -> dict[str, Any]:
        """The `--json` document the command printed."""
        loaded: dict[str, Any] = json.loads(self.stdout)
        return loaded


@dataclass(frozen=True)
class Flow:
    """A home taken from the spool to a site: the scenario size and every step run."""

    root: Path
    home: Path
    out: Path
    emitted: int
    steps: tuple[Step, ...]

    def step(self, name: str) -> Step:
        [found] = [step for step in self.steps if step.name == name]
        return found


def _step(name: str, result: Result) -> Step:
    return Step(name, result.exit_code, result.stdout, result.stderr)


def pipeline(name: str, *args: str) -> Step:
    """Run `pipeline_app <args>` and keep what it printed under `name`."""
    return _step(name, cs.run(*args))


def dash_build(name: str, home: Path, out: Path) -> Step:
    """Run `dash_app build --out <out> --home <home>`."""
    args = ["build", "--out", str(out), "--home", str(home)]
    return _step(name, _dash_runner.invoke(dash_app, args))


def failed_steps(steps: tuple[Step, ...]) -> list[str]:
    """The names of the steps that did not exit 0 with an empty stderr."""
    return [step.name for step in steps if (step.exit_code, step.stderr) != (EXIT_OK, "")]


def hold_database(home: Path, stack: ExitStack) -> None:
    """Keep one connection open (so `-wal` and `-shm` stay on disk) until `stack` closes."""
    conn = stack.enter_context(closing(open_store(db_path(home))))
    conn.execute("SELECT count(*) FROM tel_batch").fetchone()


def run_steps(
    home: Path,
    out: Path,
    *,
    replay: Path | None = None,
    make_token: bool = True,
    text_forms: bool = False,
    stack: ExitStack | None = None,
) -> tuple[Step, ...]:
    """token create, ingest --spool, [ingest FILE], rollup, measures, leaders, doctor, dash build.

    `text_forms` adds the plain-text form of five commands (the output the canary must also scan);
    `stack` keeps a connection open once the first command has made the database.
    """
    where = ("--home", str(home))
    steps: list[Step] = []
    if make_token:
        steps.append(pipeline("token", "token", "create", *where))
    steps.append(pipeline("ingest-spool", "ingest", "--spool", *where, "--json"))
    if stack is not None:
        hold_database(home, stack)
    if replay is not None:
        steps.append(pipeline("ingest-replay", "ingest", str(replay), *where, "--json"))
    steps += [
        pipeline("rollup", "rollup", *where, "--json"),
        pipeline("measures", "measures", SKILL, *where, "--json"),
        pipeline("leaders", "leaders", "--by", "usage", *where, "--json"),
        pipeline("doctor", "doctor", *where, "--json"),
        dash_build("dash-build", home, out),
    ]
    if text_forms:
        steps += [
            pipeline("ingest-text", "ingest", "--spool", *where),
            pipeline("rollup-text", "rollup", *where),
            pipeline("measures-text", "measures", SKILL, *where),
            pipeline("leaders-text", "leaders", "--by", "users", *where),
            pipeline("doctor-text", "doctor", *where),
        ]
    return tuple(steps)


def run_flow(
    root: Path,
    *,
    replay: Path | None = None,
    text_forms: bool = False,
    stack: ExitStack | None = None,
) -> Flow:
    """A new home under `root`, the fixed scenario spooled by the emitter, every step run."""
    home = support.make_home(root)
    emitted = support.write_scenario(home, support.FixedClock())
    out = root / "site"
    steps = run_steps(home, out, replay=replay, text_forms=text_forms, stack=stack)
    return Flow(root, home, out, emitted, steps)


def write_replay_body(folder: Path) -> Path:
    """An OTLP/JSON body (it carries the prompt sentinel of the T2 fixture) with unique raw ids."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "body.json"
    body = t2_body(resource_user_id=RESOURCE_ID, record_user_id=RECORD_ID)
    path.write_text(json.dumps(body), encoding="utf-8")
    return path


# --- a scenario whose envelopes carry a prompt ----------------------------------------------------


def _carrying_prompt(payload: dict[str, Any]) -> dict[str, Any]:
    fields: dict[str, Any] = {**payload, "prompt": PROMPT_SENTINEL}
    fields["transcript_path"] = f"{PROMPT_SENTINEL}.jsonl"
    if "command_args" in payload:
        fields["command_args"] = PROMPT_SENTINEL
    tool_input = payload.get("tool_input")
    if isinstance(tool_input, dict):
        fields["tool_input"] = {**tool_input, "args": PROMPT_SENTINEL}
    return fields


def taint_scenario(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Make `support.write_scenario` add the prompt sentinel to every envelope it hands the emitter.

    The shipped emitter still does the spooling; only the input is changed. Returns the list that
    the envelopes sent are appended to, so a test can prove the sentinel really went in.
    """
    sent: list[dict[str, Any]] = []
    original = support.emit

    def emit_with_prompt(home: Path, payload: dict[str, Any], **kwargs: Any) -> None:
        envelope = _carrying_prompt(payload)
        sent.append(envelope)
        original(home, envelope, **kwargs)

    monkeypatch.setattr(support, "emit", emit_with_prompt)
    return sent


# --- the late-data helpers ------------------------------------------------------------------------


def spool_files(home: Path) -> dict[str, list[bytes]]:
    """The lines of every spool day file, by file name, in the order of the names."""
    folder = home / "telemetry" / "spool"
    return {path.name: path.read_bytes().splitlines() for path in sorted(folder.glob("*.jsonl"))}


def split_lines(
    files: dict[str, list[bytes]], first: int
) -> tuple[dict[str, list[bytes]], dict[str, list[bytes]]]:
    """The first `first` lines (files in name order) and the rest, each still by file name."""
    head: dict[str, list[bytes]] = {}
    tail: dict[str, list[bytes]] = {}
    seen = 0
    for name, lines in files.items():
        cut = max(0, min(len(lines), first - seen))
        if lines[:cut]:
            head[name] = lines[:cut]
        if lines[cut:]:
            tail[name] = lines[cut:]
        seen += len(lines)
    return head, tail


def put_spool(home: Path, files: dict[str, list[bytes]], *, append: bool = False) -> None:
    """Write `files` into the spool of `home` (mode 0600 as the emitter does); `append` adds."""
    folder = home / "telemetry" / "spool"
    folder.mkdir(mode=SPOOL_DIR_MODE, parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_EXCL)
    for name, lines in files.items():
        fd = os.open(folder / name, flags, SPOOL_FILE_MODE)
        with os.fdopen(fd, "wb") as handle:
            handle.write(b"".join(line + b"\n" for line in lines))


def seed_home(home: Path, identity: bytes) -> None:
    """Give a new home the identity bytes and the pseudonym key of the test (mode 0600)."""
    telemetry = home / "telemetry"
    (telemetry / "identity.json").write_bytes(identity)
    fd = os.open(telemetry / KEY_FILE_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL, SPOOL_FILE_MODE)
    with os.fdopen(fd, "wb") as handle:
        handle.write(FIXED_KEY)


def wait_for_next_millisecond() -> None:
    """Return once the wall clock has moved on by at least one millisecond tick."""
    start = time.time_ns() // NANOS_PER_MILLI
    while time.time_ns() // NANOS_PER_MILLI == start:
        continue


def stored_user_keys(home: Path) -> list[str]:
    """Every pseudonymous user key the database holds (sessions and invocations)."""
    found: set[str] = set()
    for table in ("tel_session", "tel_invocation"):
        for row in dbs.rows(home, f"SELECT DISTINCT user_key FROM {table}"):
            if row[0]:
                found.add(str(row[0]))
    return sorted(found)


# --- the cells of a page --------------------------------------------------------------------------


class _TableRows(HTMLParser):
    """The rows of every table: a list of (tag, scope, text) per cell."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.rows: list[list[tuple[str, str, str]]] = []
        self._row: list[tuple[str, str, str]] | None = None
        self._cell: tuple[str, str] | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "tr":
            self._row = []
        elif tag in ("th", "td") and self._row is not None:
            self._cell = (tag, dict(attrs).get("scope") or "")
            self._text = []

    def handle_data(self, data: str) -> None:
        if self._cell is not None:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("th", "td") and self._cell is not None and self._row is not None:
            self._row.append((self._cell[0], self._cell[1], "".join(self._text).strip()))
            self._cell = None
        elif tag == "tr" and self._row is not None:
            self.rows.append(self._row)
            self._row = None


def labelled_cells(page: str) -> list[tuple[str, str]]:
    """(label, value) of every cell of every table: the column header, or the row header."""
    parser = _TableRows()
    parser.feed(page)
    parser.close()
    pairs: list[tuple[str, str]] = []
    header: list[str] = []
    for row in parser.rows:
        if row and all(kind == "th" and scope == "col" for kind, scope, _text in row):
            header = [text for _kind, _scope, text in row]
        elif len(row) == 2 and row[0][0] == "th" and row[1][0] == "td":
            pairs.append((row[0][2], row[1][2]))
        elif header and all(kind == "td" for kind, _scope, _text in row):
            pairs.extend(zip(header, (text for _kind, _scope, text in row), strict=False))
    return pairs


def floored_values(page: str) -> list[str]:
    """The values of the Users, Retained users and Active installs cells of `page`."""
    return [value for label, value in labelled_cells(page) if label in FLOORED_LABELS]
