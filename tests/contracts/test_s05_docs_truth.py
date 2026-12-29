"""The documents say about the telemetry pipeline, its servers and its limits what the code does.

Each sentence wave 14 wrote is pinned in the bullet or the section that makes the promise, so
dropping or rewording one fails. The command words, the ports, the floor and the retention table
are built from the constants of the code, and the promise that the pipeline stores events without
`enable` is run, on a state folder under `tmp_path`. Nothing here listens or connects: the post to
`telemetry serve` is handed to its router.
"""

import io
import json
import re
import sqlite3
from contextlib import closing
from email.message import Message
from pathlib import Path
from typing import Final

import pytest
import typer.main
from typer.testing import CliRunner, Result

from tests.contracts.test_docs_scoped import bullet
from tests.contracts.test_docs_support import command_at, read_doc, section, squash
from tests.telemetry.pipeline.otlp_fixtures import t2_body
from yakiire.cli import app
from yakiire.telemetry import cli_dash_serve, cli_serve, otel_env
from yakiire.telemetry.cli_pipeline import PIPELINE_COMMAND_NAMES
from yakiire.telemetry.inv_write import RETENTION_DAYS
from yakiire.telemetry.measures import MIN_GROUP
from yakiire.telemetry.receiver_guard import BIND_ADDRESS
from yakiire.telemetry.receiver_routes import RouterConfig, handle
from yakiire.telemetry.receiver_writer import ReceiverWriter

DOCUMENTS: Final = ("README.md", "SECURITY.md", "CHANGELOG.md")
PIPELINE_SECTION: Final = "### The telemetry pipeline"
FIRST_PARAGRAPH: Final = "yakiire reads the session files"
STOP_BULLET: Final = "- A day's file is capped at 64 MiB."
EVAL_BULLET: Final = "- The hook also treats"
LISTENER_BULLET: Final = "- No yakiire source file imports a networking library"
SERVERS_BULLET: Final = "- **The telemetry and dash servers.**"
DISABLE_BULLET: Final = "- **What `disable` does not do.**"
COLLECTOR_BULLET: Final = "- **What the collector records.**"
SWITCHES_BULLET: Final = "- **What the opt-out switches do.**"
PIPELINE_BULLET: Final = "- The telemetry pipeline under"
DASH_BULLET: Final = "- The `yakiire dash` group:"
LOCAL_BULLET: Final = "- `telemetry serve` and `dash serve`"
PINNED: Final[tuple[tuple[str, str, str], ...]] = (
    (
        "README.md",
        FIRST_PARAGRAPH,
        "The telemetry pipeline and dash commands are also an exception to what is said above "
        "about commands that only read: some of them write when you run them, and telemetry serve "
        "and dash serve listen on this machine only.",
    ),
    (
        "README.md",
        FIRST_PARAGRAPH,
        "The telemetry group also lists those pipeline commands and serve, and telemetry serve "
        "and telemetry ingest store events even if you never ran enable.",
    ),
    (
        "README.md",
        STOP_BULLET,
        "yakiire never deletes the spool files, and the telemetry prune command removes old "
        "database rows only when you run it.",
    ),
    (
        "README.md",
        STOP_BULLET,
        "If you used the pipeline commands, stop a running telemetry serve before you delete the "
        "state directory, and remove the telemetry environment lines you added; a dashboard you "
        "built and a token file you placed yourself stay where you put them.",
    ),
    ("README.md", EVAL_BULLET, "The hook also treats `EVAL_YAKIIRE=1` as eval traffic"),
    (
        "README.md",
        PIPELINE_SECTION,
        "It stores hook events and the log events of Claude Code's OpenTelemetry export in a local "
        "database and computes measures.",
    ),
    (
        "README.md",
        PIPELINE_SECTION,
        "`enable` and `disable` are the switch of the hook and of the spool drain of "
        "`telemetry serve --spool-dir`.",
    ),
    (
        "README.md",
        PIPELINE_SECTION,
        "`telemetry serve` and `telemetry ingest` store events even if you never ran `enable`, "
        "though not with `DO_NOT_TRACK=1` set, and `disable` does not stop a running `serve`.",
    ),
    (
        "README.md",
        PIPELINE_SECTION,
        "`YAKIIRE_TELEMETRY=off` stops them as `DO_NOT_TRACK=1` does: under these switches "
        "`telemetry ingest` stores nothing and says why, and `telemetry serve` starts, says that "
        "nothing will be stored and refuses every post.",
    ),
    (
        "README.md",
        PIPELINE_SECTION,
        "To stop the pipeline, end `serve` with Ctrl-C and remove the environment lines you added "
        "for the export (those of `otel-env` and the token lines that `serve` prints); a shell or "
        "agent session that already has them keeps them until it ends.",
    ),
    (
        "README.md",
        PIPELINE_SECTION,
        "`measures` and `leaders` are the owner view and show exact counts.",
    ),
    (
        "README.md",
        PIPELINE_SECTION,
        "`telemetry prune` deletes database rows only when you run it, keeps a row that is "
        "exactly on its limit and never deletes a spool file.",
    ),
    (
        "README.md",
        PIPELINE_SECTION,
        "The sessions, the stored measures and the install and version history are not pruned.",
    ),
    (
        "SECURITY.md",
        LISTENER_BULLET,
        "That module serves the telemetry receiver and the dashboard server, which listen on this "
        "machine only, when you start them; neither connects out.",
    ),
    (
        "SECURITY.md",
        SERVERS_BULLET,
        "`telemetry serve` and `dash serve` bind the loopback interface only.",
    ),
    (
        "SECURITY.md",
        SERVERS_BULLET,
        "`telemetry serve` asks for the ingest token on every post unless you pass `--no-token`, "
        "which lets any program on this machine send events; the read API exists only with "
        "`--api` and keeps a token of its own; `dash serve` asks for no token, and the URL it "
        "prints holds a path nobody can guess.",
    ),
    (
        "SECURITY.md",
        SERVERS_BULLET,
        "Each refuses a request that names another host or carries an `Origin` header.",
    ),
    (
        "SECURITY.md",
        SERVERS_BULLET,
        "While `serve` is not running, another local process can take its port and receive Claude "
        "Code's export.",
    ),
    (
        "SECURITY.md",
        SERVERS_BULLET,
        "The token line that `serve` prints puts the token in the environment of the exporter, "
        "where agent tool processes may read it.",
    ),
    (
        "SECURITY.md",
        DISABLE_BULLET,
        "`disable` keeps the spool files, and `prune` never deletes them.",
    ),
    (
        "SECURITY.md",
        DISABLE_BULLET,
        "`telemetry serve` and `telemetry ingest` store events even if you never ran `enable`, "
        "and `disable` does not stop a running `serve`: stop it yourself and remove the telemetry "
        "environment lines you added.",
    ),
    (
        "SECURITY.md",
        SWITCHES_BULLET,
        "With `DO_NOT_TRACK=1` or `YAKIIRE_TELEMETRY=off` in its environment, `telemetry ingest` "
        "stores nothing and says why, and `telemetry serve` starts, says that nothing will be "
        "stored and refuses every post.",
    ),
    (
        "SECURITY.md",
        DISABLE_BULLET,
        "The pipeline installs no service and schedules no job, and the hook opens no connection.",
    ),
    (
        "SECURITY.md",
        COLLECTOR_BULLET,
        "The spool files are never deleted, and the telemetry prune command removes old database "
        "rows only when you run it; delete the state directory to remove what yakiire stored "
        "there.",
    ),
    (
        "SECURITY.md",
        COLLECTOR_BULLET,
        "A dashboard you built with dash build stays in the folder you named, a token file you "
        "made with token create --token-file stays where you put it, and the hook entries stay in "
        "Claude Code's settings until you remove them.",
    ),
    ("CHANGELOG.md", EVAL_BULLET, "The hook also treats `EVAL_YAKIIRE=1` as eval traffic."),
    (
        "CHANGELOG.md",
        PIPELINE_BULLET,
        "which keep a local database of the hook spool and of the log events of Claude Code's "
        "OpenTelemetry export and compute measures from it.",
    ),
    (
        "CHANGELOG.md",
        DASH_BULLET,
        "`yakiire dash build` writes a static dashboard into a folder you name, and "
        "`yakiire dash serve` serves it.",
    ),
    (
        "CHANGELOG.md",
        LOCAL_BULLET,
        "`telemetry serve` and `dash serve` listen on this machine only, while you run them.",
    ),
)
SPAN: Final = re.compile(r"`([^`]+)`")
LOCAL_PORT: Final = 41999


def _place(document: str, scope: str) -> str:
    """The squashed text of a section (a heading) or of the one line that starts as `scope`."""
    text = read_doc(document)
    if scope.startswith("#"):
        return squash(section(text, scope.lstrip("# ")))
    return squash(bullet(text, scope))


def _words_after(text: str, lead: str, end: str) -> list[str]:
    """The first word of each code span between `lead` and the next `end`."""
    assert lead in text
    listed = text.split(lead, 1)[1].split(end, 1)[0]
    return sorted(span.split()[0] for span in SPAN.findall(listed))


def _port_default(*words: str) -> object:
    return next(param.default for param in command_at(*words).params if param.name == "port")


@pytest.mark.parametrize(("document", "scope", "sentence"), PINNED)
def test_a_sentence_is_where_the_promise_is_made(document: str, scope: str, sentence: str) -> None:
    assert sentence in _place(document, scope)


def test_the_command_words_are_the_registered_ones() -> None:
    added = sorted((*PIPELINE_COMMAND_NAMES, cli_serve.SERVE_COMMAND_NAME))
    dashboard = sorted(typer.main.get_group(cli_dash_serve.build_dash_app()).commands)
    text = _place("README.md", PIPELINE_SECTION)
    assert _words_after(text, "Under `yakiire telemetry`:", ".") == added
    assert _words_after(text, "Under `yakiire dash`:", ".") == dashboard
    changelog = _place("CHANGELOG.md", PIPELINE_BULLET)
    assert _words_after(changelog, "`yakiire telemetry`:", ", which keep") == added
    for group, names in (("telemetry", added), ("dash", dashboard)):
        for name in names:
            assert command_at(group, name).name == name


def test_the_ports_are_the_default_ports_of_the_code() -> None:
    text = _place("README.md", PIPELINE_SECTION)
    receiver, dashboard = cli_serve.DEFAULT_PORT, cli_dash_serve.DEFAULT_PORT
    assert (
        f"`telemetry serve` listens on `{BIND_ADDRESS}:{receiver}` and `dash serve` on "
        f"`{BIND_ADDRESS}:{dashboard}`, unless you pass `--port`; each runs until you stop it."
    ) in text
    assert _port_default("telemetry", "serve") == receiver
    assert _port_default("dash", "serve") == dashboard
    endpoint = otel_env.DEFAULT_ENDPOINT
    assert endpoint == f"http://{BIND_ADDRESS}:{receiver}"


def test_the_floor_is_the_floor_of_the_code() -> None:
    assert (
        f"The dashboard and the read API (`serve --api`) show a user count below `{MIN_GROUP}`, "
        f"and the ratios built from it, as `<{MIN_GROUP}`;"
    ) in _place("README.md", PIPELINE_SECTION)


def test_the_retention_table_is_the_table_of_the_code() -> None:
    days = RETENTION_DAYS
    assert set(days) == {"tool", "event", "api", "built", "batch", "invocation"}
    lines = section(read_doc("README.md"), PIPELINE_SECTION.lstrip("# ")).splitlines()
    rows = [line for line in lines if line.startswith("| ")]
    assert rows == [
        "| database rows | deleted when older than |",
        f"| tool events | `{days['tool']}` days |",
        f"| other events | `{days['event']}` days |",
        f"| API requests | `{days['api']}` days, or `{days['built']}` days when their session has "
        "no skill invocation and a successful rollup covered their batch |",
        f"| batches | `{days['batch']}` days, when no event or API request points at them |",
        f"| skill invocations | `{days['invocation']}` days |",
    ]


def test_the_changelog_no_longer_says_that_one_switch_alone_marks_eval_traffic() -> None:
    assert "Only an explicit" not in squash(read_doc("CHANGELOG.md"))


@pytest.mark.parametrize("document", DOCUMENTS)
def test_no_document_names_a_flush_command(document: str) -> None:
    assert "telemetry flush" not in squash(read_doc(document).replace("`", "")).lower()


def _telemetry(home: Path, *words: str, env: dict[str, str | None] | None = None) -> Result:
    done = CliRunner().invoke(app, ["telemetry", *words, "--home", str(home)], env=env)
    assert done.exit_code == 0, done.output
    return done


@pytest.mark.parametrize(
    "switches",
    [(), ("init",), ("init", "enable", "disable")],
    ids=["no-state-folder", "never-enabled", "disabled"],
)
def test_ingest_stores_events_whatever_the_consent_switch_says(
    tmp_path: Path, switches: tuple[str, ...]
) -> None:
    home = tmp_path / "home"
    body = tmp_path / "body.json"
    body.write_text(json.dumps(t2_body()), encoding="utf-8")
    for switch in switches:
        _telemetry(home, switch)
    unset: dict[str, str | None] = {"DO_NOT_TRACK": None, "YAKIIRE_TELEMETRY": None}
    done = _telemetry(home, "ingest", str(body), "--json", env=unset)
    assert json.loads(done.stdout)["accepted"] > 0


def test_a_post_to_serve_is_stored_after_disable(tmp_path: Path) -> None:
    """The router and writer that `serve` runs. The command itself is driven, without consent
    calls, in tests/telemetry/pipeline/test_cli_serve.py, which a consent gate on it turns red."""
    home = tmp_path / "home"
    for switch in ("init", "enable", "disable"):
        _telemetry(home, switch)
    database = home / "yakiire.db"
    raw = json.dumps(t2_body()).encode("utf-8")
    headers = Message()
    headers["Host"] = f"{BIND_ADDRESS}:{LOCAL_PORT}"
    headers["Content-Type"] = "application/json"
    headers["Content-Length"] = str(len(raw))
    writer = ReceiverWriter(database, home / "telemetry", rollup_every_ms=None)
    writer.start()
    try:
        config = RouterConfig(port=LOCAL_PORT, ingest_token=None, writer=writer)
        reply = handle("POST", "/v1/logs", headers, io.BytesIO(raw), config)
    finally:
        writer.stop()
    assert reply.status == 200
    with closing(sqlite3.connect(database)) as conn:
        assert conn.execute("SELECT count(*) FROM tel_event").fetchone()[0] > 0
