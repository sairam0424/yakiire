"""`installed_plugins.json` (version 2) and `claude plugin list --json`: tolerant parsers that
never follow a link, never block on a special file and never read a huge file, and return nothing
for anything of the wrong type; several installs of one plugin are several entries."""

import json
import os
from pathlib import Path

import pytest

from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner
from yakiire.install.adapters.claude import (
    MAX_REGISTRY_BYTES,
    ClaudeAdapter,
    parse_installed_plugins,
    parse_plugin_list,
)
from yakiire.install.roots import Roots

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGINS: dict[str, list[dict[str, str]]] = {
    "probe-plug@yakiire-fixture": [
        {
            "scope": "user",
            "installPath": "/cache/probe-plug/0.0.1",
            "version": "0.0.1",
            "installedAt": "2026-12-16T00:00:00Z",
        }
    ],
    "data-analyst@acme": [
        {"scope": "user", "installPath": "/cache/da/1.0.0", "version": "1.0.0"},
        {"scope": "local", "installPath": "/cache/da/1.1.0", "version": "1.1.0"},
    ],
}
GOOD: dict[str, object] = {"version": 2, "plugins": PLUGINS}


def write(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document))
    return path


def test_a_valid_registry_gives_one_entry_per_install(tmp_path: Path) -> None:
    entries = parse_installed_plugins(write(tmp_path / "ip.json", GOOD))
    assert [(e.key, e.scope, e.version) for e in entries] == [
        ("probe-plug@yakiire-fixture", "user", "0.0.1"),
        ("data-analyst@acme", "user", "1.0.0"),
        ("data-analyst@acme", "local", "1.1.0"),
    ]
    assert entries[0].plugin == "probe-plug"
    assert entries[0].marketplace == "yakiire-fixture"
    assert entries[0].install_path == Path("/cache/probe-plug/0.0.1")


def test_a_missing_file_or_a_folder_gives_nothing(tmp_path: Path) -> None:
    assert parse_installed_plugins(tmp_path / "absent.json") == ()
    assert parse_installed_plugins(tmp_path) == ()


def test_a_link_is_never_followed(tmp_path: Path) -> None:
    real = write(tmp_path / "real.json", GOOD)
    link = tmp_path / "ip.json"
    link.symlink_to(real)
    assert parse_installed_plugins(link) == ()


def test_a_fifo_does_not_hang_the_parser(tmp_path: Path) -> None:
    fifo = tmp_path / "ip.json"
    os.mkfifo(fifo)
    assert parse_installed_plugins(fifo) == ()


def test_a_fifo_with_a_live_writer_is_never_read_as_a_registry(tmp_path: Path) -> None:
    fifo = tmp_path / "ip.json"
    os.mkfifo(fifo)
    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    try:
        writer = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
        try:
            payload = json.dumps(GOOD).encode()
            assert os.write(writer, payload) == len(payload)
            assert parse_installed_plugins(fifo) == ()
        finally:
            os.close(writer)
    finally:
        os.close(reader)


def test_a_huge_file_is_not_read(tmp_path: Path) -> None:
    big = tmp_path / "ip.json"
    padding = " " * (MAX_REGISTRY_BYTES + 1)
    big.write_text(json.dumps(GOOD) + padding)
    assert parse_installed_plugins(big) == ()
    small = tmp_path / "ok.json"
    small.write_text(json.dumps(GOOD) + " " * 1000)
    assert len(parse_installed_plugins(small)) == 3


@pytest.mark.parametrize(
    "document",
    [
        [],
        "text",
        None,
        {"version": 1, "plugins": PLUGINS},
        {"version": "2", "plugins": PLUGINS},
        {"version": True, "plugins": PLUGINS},
        {"version": 2, "plugins": []},
        {"version": 2, "plugins": "x"},
        {"version": 2},
    ],
)
def test_a_document_of_the_wrong_shape_gives_nothing(tmp_path: Path, document: object) -> None:
    assert parse_installed_plugins(write(tmp_path / "ip.json", document)) == ()


@pytest.mark.parametrize(
    "plugins",
    [
        {"no-at-sign": [{"scope": "user", "installPath": "/x"}]},
        {"a@b@c": [{"scope": "user", "installPath": "/x"}]},
        {"-x@acme": [{"scope": "user", "installPath": "/x"}]},
        {"x@acme": "not a list"},
        {"x@acme": ["not a dict"]},
        {"x@acme": [{"scope": 3, "installPath": "/x"}]},
        {"x@acme": [{"scope": "galaxy", "installPath": "/x"}]},
        {"x@acme": [{"scope": None, "installPath": "/x"}]},
        {"x@acme": [{"scope": True, "installPath": "/x"}]},
        {"x@acme": [{"scope": ["user"], "installPath": "/x"}]},
        {"x@acme": [{"scope": [["user"]], "installPath": "/x"}]},
        {"x@acme": [{"scope": {"a": 1}, "installPath": "/x"}]},
        {"x@acme": [{"scope": {}, "installPath": "/x"}]},
        {"x@acme": [{"scope": "user"}]},
        {"x@acme": [{"scope": "user", "installPath": 7}]},
        {"x@acme": [{"scope": "user", "installPath": "relative/path"}]},
        {"x@acme": [{"scope": "user", "installPath": ""}]},
        {"x@acme": [{"scope": "user", "installPath": "/x", "version": 5}]},
        {"x@acme": [{"scope": "user", "installPath": "/x", "version": ["1"]}]},
        {"x@acme": [{"scope": "user", "installPath": "/x", "version": {"a": 1}}]},
    ],
)
def test_an_entry_of_the_wrong_type_is_skipped_and_the_others_survive(
    tmp_path: Path, plugins: dict[str, object]
) -> None:
    document = {
        "version": 2,
        "plugins": {
            **plugins,
            "ok@acme": [{"scope": "user", "installPath": "/ok", "version": "1"}],
        },
    }
    entries = parse_installed_plugins(write(tmp_path / "ip.json", document))
    assert [e.key for e in entries] == ["ok@acme"]


def test_invalid_json_and_invalid_bytes_give_nothing(tmp_path: Path) -> None:
    path = tmp_path / "ip.json"
    path.write_bytes(b'{"version": 2, "plugins": {')
    assert parse_installed_plugins(path) == ()
    path.write_bytes(b"\xff\xfe\x00garbage")
    assert parse_installed_plugins(path) == ()
    path.write_bytes(b"[" * 100_000)
    assert parse_installed_plugins(path) == ()


LISTED = [
    {
        "id": "probe-plug@yakiire-fixture",
        "version": "0.0.1",
        "scope": "user",
        "enabled": True,
        "installPath": "/cache/probe-plug/0.0.1",
        "readFromFolder": False,
    },
    {"id": "cc-plugin-a@builtin", "version": "1", "scope": "user", "enabled": True},
    {"id": "cc-plugin-b@builtin", "version": "1", "scope": "user", "enabled": False},
    {"id": "cc-plugin-c@builtin", "version": "1", "scope": "user", "enabled": True},
]


def test_plugin_list_json_is_read_by_id_and_builtin_rows_are_marked() -> None:
    rows = parse_plugin_list(json.dumps(LISTED))
    by_id = {row.id: row for row in rows}
    assert len(rows) == 4
    probe = by_id["probe-plug@yakiire-fixture"]
    assert (probe.scope, probe.version, probe.enabled, probe.builtin) == (
        "user",
        "0.0.1",
        True,
        False,
    )
    assert probe.install_path == Path("/cache/probe-plug/0.0.1")
    assert sorted(row.id for row in rows if row.builtin) == [
        "cc-plugin-a@builtin",
        "cc-plugin-b@builtin",
        "cc-plugin-c@builtin",
    ]


@pytest.mark.parametrize("flag", [None, "yes", 1, 0, "true", [], {}, False])
def test_a_listed_row_is_enabled_only_when_the_flag_is_literally_true(flag: object) -> None:
    row: dict[str, object] = {"id": "p@mk", "scope": "user", "installPath": "/x"}
    if flag is not None:
        row["enabled"] = flag
    (parsed,) = parse_plugin_list(json.dumps([row]))
    assert parsed.enabled is False
    row["enabled"] = True
    (enabled,) = parse_plugin_list(json.dumps([row]))
    assert enabled.enabled is True


@pytest.mark.parametrize(
    "text", ["", "not json", "{}", '"x"', "[1, 2]", '[{"id": 3}]', "[" * 100_000]
)
def test_plugin_list_output_of_the_wrong_shape_gives_nothing(text: str) -> None:
    assert parse_plugin_list(text) == ()


def test_list_installed_reads_the_registry_and_leaves_builtin_rows_out(world: TempWorld) -> None:
    config = world.home / ".claude" / "plugins"
    config.mkdir(parents=True)
    document = {
        "version": 2,
        "plugins": {
            **PLUGINS,
            "cc-plugin-a@builtin": [{"scope": "user", "installPath": "/b", "version": "1"}],
        },
    }
    write(config / "installed_plugins.json", document)
    adapter = ClaudeAdapter(FakeRunner(), marketplace_current=lambda name: Path("/unused") / name)
    items = [i for i in adapter.list_installed(Roots(world.home)) if i.kind == "plugin"]
    assert sorted((i.name, str(i.path)) for i in items) == [
        ("data-analyst", "/cache/da/1.0.0"),
        ("data-analyst", "/cache/da/1.1.0"),
        ("probe-plug", "/cache/probe-plug/0.0.1"),
    ]
    assert {i.mode for i in items} == {"native"}


@pytest.mark.parametrize("scope", [["user"], {"a": 1}])
def test_list_installed_survives_a_registry_entry_with_an_unhashable_scope(
    world: TempWorld, scope: object
) -> None:
    config = world.home / ".claude" / "plugins"
    config.mkdir(parents=True)
    document = {
        "version": 2,
        "plugins": {
            "bad@acme": [{"scope": scope, "installPath": "/bad", "version": "1"}],
            "ok@acme": [{"scope": "user", "installPath": "/ok", "version": "1"}],
        },
    }
    write(config / "installed_plugins.json", document)
    adapter = ClaudeAdapter(FakeRunner(), marketplace_current=lambda name: Path("/unused") / name)
    items = [i for i in adapter.list_installed(Roots(world.home)) if i.kind == "plugin"]
    assert [(i.name, str(i.path)) for i in items] == [("ok", "/ok")]
