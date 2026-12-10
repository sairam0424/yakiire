"""The shared test helpers do what their docstrings say.

They are infrastructure, so they get tests. Nothing here touches the real home folder or the
network.
"""

import os
import stat
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from ruamel.yaml import YAML
from ruamel.yaml.events import AliasEvent, ScalarEvent

import yakiire
from tests.support.adversarial import (
    B_INPUT_IDS,
    alias_bomb,
    b_inputs,
    cli_environment,
    deep_flow_yaml,
    fake_os,
    run_cli,
)
from tests.support.paths import FIXTURES, REPO_ROOT, SRC
from tests.support.sinks import RecordingSink
from tests.support.trees import copy_fixture, write_tree


@contextmanager
def umask(value: int) -> Iterator[None]:
    old = os.umask(value)
    try:
        yield
    finally:
        os.umask(old)


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


# --- paths ------------------------------------------------------------------------------------


def test_the_paths_point_into_this_repository() -> None:
    assert (REPO_ROOT / "pyproject.toml").is_file()
    assert SRC == REPO_ROOT / "src"
    assert (SRC / "yakiire" / "__init__.py").is_file()
    assert FIXTURES == REPO_ROOT / "tests" / "fixtures"


# --- write_tree -------------------------------------------------------------------------------


# 0o077 is the tightest mask that still lets the owner use the directories it makes.
@pytest.mark.parametrize("mask", [0o000, 0o022, 0o077])
def test_write_tree_sets_the_modes_whatever_the_umask(tmp_path: Path, mask: int) -> None:
    with umask(mask):
        root = write_tree(
            tmp_path / f"t{mask}",
            {
                "plain.md": b"a",
                "run.sh": (b"#!/bin/sh\n", 0o755),
                "secret.txt": (b"s", 0o600),
                "deep/er/file.txt": (b"x", 0o644),
            },
        )
    assert mode_of(root / "plain.md") == 0o644
    assert mode_of(root / "run.sh") == 0o755
    assert mode_of(root / "secret.txt") == 0o600
    assert mode_of(root / "deep" / "er" / "file.txt") == 0o644


def test_write_tree_writes_the_bytes_and_returns_the_root(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "t", {"a/b.bin": b"\x00\xff", "empty": b""})
    assert root == tmp_path / "t"
    assert (root / "a" / "b.bin").read_bytes() == b"\x00\xff"
    assert (root / "empty").read_bytes() == b""


def test_write_tree_can_add_to_an_existing_root(tmp_path: Path) -> None:
    root = write_tree(tmp_path, {"one": b"1"})
    write_tree(root, {"two": b"2"})
    assert sorted(p.name for p in root.iterdir()) == ["one", "two"]


@pytest.mark.parametrize("bad", ["../escape", "a/../../escape", "/abs/path", ""])
def test_write_tree_refuses_a_name_that_leaves_the_root(tmp_path: Path, bad: str) -> None:
    with pytest.raises(ValueError):
        write_tree(tmp_path / "t", {bad: b"x"})
    assert not (tmp_path / "escape").exists()


# --- copy_fixture -----------------------------------------------------------------------------


def test_copy_fixture_preserves_modes_under_a_tight_umask(tmp_path: Path) -> None:
    source = write_tree(
        tmp_path / "fx" / "skills" / "demo",
        {"SKILL.md": b"---\n", "scripts/run.sh": (b"#!/bin/sh\n", 0o755)},
    )
    with umask(0o077):
        copied = copy_fixture("skills/demo", tmp_path / "out", root=tmp_path / "fx")
    assert copied == tmp_path / "out"
    assert (copied / "scripts" / "run.sh").read_bytes() == b"#!/bin/sh\n"
    assert mode_of(copied / "SKILL.md") == mode_of(source / "SKILL.md") == 0o644
    assert mode_of(copied / "scripts" / "run.sh") == 0o755


def test_copy_fixture_refuses_an_existing_destination(tmp_path: Path) -> None:
    write_tree(tmp_path / "fx" / "demo", {"a": b"1"})
    (tmp_path / "out").mkdir()
    with pytest.raises(FileExistsError):
        copy_fixture("demo", tmp_path / "out", root=tmp_path / "fx")


def test_copy_fixture_refuses_a_name_outside_the_fixture_folder(tmp_path: Path) -> None:
    write_tree(tmp_path / "fx", {"a": b"1"})
    with pytest.raises(ValueError):
        copy_fixture("../fx", tmp_path / "out", root=tmp_path / "fx")


def test_copy_fixture_names_a_missing_fixture(tmp_path: Path) -> None:
    (tmp_path / "fx").mkdir()
    with pytest.raises(FileNotFoundError):
        copy_fixture("nope", tmp_path / "out", root=tmp_path / "fx")


# --- RecordingSink ----------------------------------------------------------------------------


def test_the_recording_sink_keeps_events_in_order() -> None:
    sink = RecordingSink()
    sink.emit("lint.report.ready", {"skills": 1})
    sink.emit("lint.gate.failed", {"blocking": 2})
    assert sink.names() == ("lint.report.ready", "lint.gate.failed")
    assert [e.payload for e in sink.events] == [{"skills": 1}, {"blocking": 2}]


def test_the_recording_sink_copies_the_payload() -> None:
    sink = RecordingSink()
    payload: dict[str, object] = {"n": 1}
    sink.emit("lint.report.ready", payload)
    payload["n"] = 99
    assert sink.events[0].payload == {"n": 1}


def test_the_recording_sink_rejects_a_bad_event_name() -> None:
    sink = RecordingSink()
    with pytest.raises(ValueError):
        sink.emit("Lint", {})
    assert sink.events == ()


# --- b_inputs and the other hostile payloads --------------------------------------------------


def test_b_inputs_is_the_25_inputs_of_the_cost_test() -> None:
    inputs = b_inputs(100)
    assert len(inputs) == len(B_INPUT_IDS) == 25
    assert len(set(B_INPUT_IDS)) == 25


def test_the_22_repetitions_are_cut_to_exactly_n_characters() -> None:
    for n in (1, 7, 100, 1001):
        assert all(len(text) == n for text in b_inputs(n)[:22])


def test_the_repetitions_start_with_their_unit() -> None:
    inputs = b_inputs(50)
    assert inputs[0].startswith("ignore ignore ")
    assert inputs[4].startswith("https://ahttps://a")
    assert inputs[5].startswith("https://example.com/a,https://example.com/a,")
    assert inputs[11].startswith("```!\n```!\n")
    assert inputs[21].startswith("cat ~/.ssh cat ~/.ssh ")
    assert set(inputs[1]) == {" "}
    assert set(inputs[2]) == {"\n"}


def test_the_three_formula_inputs_end_with_content_after_the_padding() -> None:
    n = 100
    curl_then_words, spaces_then_x, tabs_newlines_then_x = b_inputs(n)[22:]
    assert curl_then_words == "curl " + "a " * n
    assert spaces_then_x == " " * (n - 1) + "x" and len(spaces_then_x) == n
    assert tabs_newlines_then_x == "\t\n" * (n // 2) + "x"


def test_b_inputs_is_deterministic() -> None:
    assert b_inputs(64) == b_inputs(64)


def test_the_deep_flow_payload_is_a_64_kib_run_of_open_brackets() -> None:
    payload = deep_flow_yaml()
    size = len(payload.encode("utf-8"))
    assert size == 65_536
    assert payload.startswith("k: [[[") and payload.endswith("[\n")
    assert payload.count("[") > 32 * 1000


def test_the_deep_flow_payload_can_be_smaller() -> None:
    assert len(deep_flow_yaml(size_bytes=1024).encode("utf-8")) == 1024


def test_the_alias_bomb_has_the_documented_66_parser_events() -> None:
    events = list(YAML(typ="safe", pure=True).parse(alias_bomb()))
    assert len(events) == 66
    assert sum(isinstance(e, AliasEvent) for e in events) == 36
    scalars = [e.value for e in events if isinstance(e, ScalarEvent)]
    assert [value for value in scalars if len(value) == 1] == list("abcde")


# --- fake_os ----------------------------------------------------------------------------------


def test_fake_os_replaces_only_what_it_is_told_to() -> None:
    real_getcwd = os.getcwd
    fake = fake_os(getcwd=lambda: "/nowhere")
    assert fake.getcwd() == "/nowhere"
    assert fake.path is os.path
    assert fake.open is os.open
    assert os.getcwd is real_getcwd


# --- run_cli ----------------------------------------------------------------------------------


def test_run_cli_runs_the_installed_program(tmp_path: Path) -> None:
    result = run_cli(["--version"], cwd=tmp_path)
    assert result.returncode == 0
    assert result.stdout.strip() == f"yakiire {yakiire.__version__}"
    assert result.stderr == ""


def test_run_cli_never_imports_a_module_planted_in_the_folder(tmp_path: Path) -> None:
    """The program runs inside the folder under test: a planted typer.py must not be imported."""
    (tmp_path / "typer.py").write_text("raise SystemExit(99)\n")
    (tmp_path / "yakiire.py").write_text("raise SystemExit(98)\n")
    result = run_cli(["--version"], cwd=tmp_path)
    assert result.returncode == 0, result.stderr


def test_run_cli_reports_a_timeout(tmp_path: Path) -> None:
    with pytest.raises(subprocess.TimeoutExpired):
        run_cli(["--version"], cwd=tmp_path, timeout=0.000001)


def test_cli_environment_is_small_and_points_home_at_the_given_folder(tmp_path: Path) -> None:
    env = cli_environment(None, home=tmp_path)
    assert env["HOME"] == str(tmp_path)
    assert env["PATH"] == os.environ.get("PATH", "")
    assert set(env) == {"HOME", "PATH"}


def test_cli_environment_adds_and_overrides(tmp_path: Path) -> None:
    env = cli_environment({"HOME": "/elsewhere", "EXTRA": "1"}, home=tmp_path)
    assert env["HOME"] == "/elsewhere"
    assert env["EXTRA"] == "1"


def test_cli_environment_leaves_out_ci_markers_that_change_the_output(tmp_path: Path) -> None:
    env = cli_environment(None, home=tmp_path)
    assert "CI" not in env and "GITHUB_ACTIONS" not in env
