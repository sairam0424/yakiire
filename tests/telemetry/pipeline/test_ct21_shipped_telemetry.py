"""CT-21: the shipped `yakiire telemetry` commands, their options and `--help` bytes stay as main
9dd252a ships them (plan step 11, OD-W2-40 option A).

M3 registers the pipeline commands (otel-env, serve, flush, ingest, rollup, measures, leaders,
doctor, prune, token, dash) in the same group. Registration must not change what the seven
shipped commands (and the root `top` and `unused`) print or accept, so this module compares the
help lines and the parameter tuples against `ct21_golden.GOLDEN`, which was captured from the
unedited command line before any pipeline file existed.

Typer reads GITHUB_ACTIONS, FORCE_COLOR, PY_COLORS and TERMINAL_WIDTH once, at import, so the
runner environment alone cannot undo colour or a forced width in CI. `capture` therefore strips
ANSI sequences and lifts the width cap for the one call.
"""

from __future__ import annotations

import difflib
import enum
import re
import types
import typing
from collections.abc import Sequence
from pathlib import Path

import pytest
import typer.core
import typer.main
import typer.rich_utils
from typer.testing import CliRunner

from tests.telemetry.pipeline import ct21_golden
from tests.telemetry.pipeline.ct21_golden import CommandGolden, ParamGolden
from yakiire.cli import app
from yakiire.telemetry import derive

GROUP = ("telemetry",)
TARGETS: tuple[tuple[str, ...], ...] = (
    GROUP,
    *(("telemetry", name) for name in ct21_golden.SHIPPED_NAMES),
    ("top",),
    ("unused",),
)
IDS = [" ".join(path) for path in TARGETS]
EXPECTED_SORT_FIELDS = ("usage", "agent", "user")
HELP_ENV: dict[str, str] = {"COLUMNS": "80", "NO_COLOR": "1", "TERM": "dumb"}
PROG_NAME = "yakiire"

# CSI (ESC [ ... final byte) and OSC (ESC ] ... BEL or ESC \) sequences, such as colours and links.
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
COMMANDS_BORDER = re.compile(r"^╭─ Commands ─+╮$")


def strip_ansi(text: str) -> str:
    return ANSI.sub("", text)


def _walk(path: tuple[str, ...]) -> typer.core.TyperGroup | typer.core.TyperCommand:
    command = typer.main.get_command(app)
    for position, name in enumerate(path):
        assert isinstance(command, typer.core.TyperGroup), (
            f"`yakiire {' '.join(path[:position])}` has no subcommands, so `{name}` is not there"
        )
        child = command.commands.get(name)
        assert child is not None, f"`yakiire {' '.join(path[: position + 1])}` is not a command"
        assert isinstance(child, typer.core.TyperGroup | typer.core.TyperCommand)
        command = child
    assert isinstance(command, typer.core.TyperGroup | typer.core.TyperCommand)
    return command


def _raw_help(path: tuple[str, ...]) -> str:
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(typer.rich_utils, "MAX_WIDTH", None, raising=False)
        result = CliRunner(env=dict(HELP_ENV)).invoke(app, [*path, "--help"], prog_name=PROG_NAME)
    assert result.exit_code == 0, f"`yakiire {' '.join(path)} --help` exited {result.exit_code}"
    return result.output


def _help_lines(path: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(line.rstrip() for line in strip_ansi(_raw_help(path)).splitlines())


def _annotation_name(annotation: object) -> str:
    """A name that is the same on every supported Python (`Path`, not `pathlib._local.Path`)."""
    origin = typing.get_origin(annotation)
    if origin is None:
        return str(getattr(annotation, "__qualname__", None) or repr(annotation))
    parts = [_annotation_name(item) for item in typing.get_args(annotation)]
    if origin in (typing.Union, types.UnionType):
        return " | ".join(parts)
    if origin is typing.Literal:
        return "Literal[" + ", ".join(repr(item) for item in typing.get_args(annotation)) + "]"
    return f"{getattr(origin, '__qualname__', repr(origin))}[{', '.join(parts)}]"


def _annotation(param: object) -> object:
    descriptor = getattr(param, "type_descriptor", None)
    return getattr(descriptor, "annotation", None)


def _type_name(param: object) -> str:
    annotation = _annotation(param)
    name = _annotation_name(annotation) if annotation is not None else "?"
    low, high = getattr(param, "min", None), getattr(param, "max", None)
    return name if low is None and high is None else f"{name}[min={low}, max={high}]"


def _choices(param: object) -> tuple[str, ...] | None:
    annotation = _annotation(param)
    if isinstance(annotation, type) and issubclass(annotation, enum.Enum):
        return tuple(str(member.value) for member in annotation)
    if typing.get_origin(annotation) is typing.Literal:
        return tuple(str(item) for item in typing.get_args(annotation))
    return None


def _param_golden(param: object) -> ParamGolden:
    default_repr = repr(getattr(param, "default", None))
    assert " at 0x" not in default_repr, f"a default that embeds an address: {default_repr}"
    return ParamGolden(
        name=str(getattr(param, "name", "")),
        opts=tuple(getattr(param, "opts", ())),
        secondary_opts=tuple(getattr(param, "secondary_opts", ())),
        type_name=_type_name(param),
        required=bool(getattr(param, "required", False)),
        is_flag=bool(getattr(param, "is_flag", False)),
        default_repr=default_repr,
        choices=_choices(param),
        help=str(getattr(param, "help", None) or ""),
    )


def capture(path: tuple[str, ...]) -> CommandGolden:
    """The help lines and the parameters that `yakiire <path> --help` shows, as they are now."""
    command = _walk(path)
    return CommandGolden(
        help_lines=_help_lines(path),
        params=tuple(_param_golden(param) for param in command.params),
    )


def split_group_help(lines: Sequence[str]) -> tuple[tuple[str, ...], dict[str, str]]:
    """The head (every line before the Commands panel) and one collapsed row per command.

    A row is the first line of a command (its name starts right after the panel edge) plus every
    continuation line up to the next command name; runs of whitespace collapse to one space, so
    the width of the name column does not matter.
    """
    start = next((at for at, line in enumerate(lines) if COMMANDS_BORDER.match(line)), None)
    assert start is not None, "the group help has no Commands panel"
    rows: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in lines[start + 1 :]:
        if line.startswith("╰"):
            break
        body = line.removeprefix("│").removesuffix("│")
        if not body.strip():
            continue
        if body.startswith(" ") and not body.startswith("  "):
            name, _, rest = body.strip().partition(" ")
            current = rows.setdefault(name, [])
            current.append(rest)
        else:
            assert current is not None, f"a continuation line before any command: {line!r}"
            current.append(body)
    collapsed = {name: " ".join(" ".join(parts).split()) for name, parts in rows.items()}
    return tuple(lines[:start]), collapsed


def _diff(label: str, expected: Sequence[str], actual: Sequence[str]) -> str:
    lines = difflib.unified_diff(expected, actual, "golden", "now", lineterm="", n=2)
    return f"{label}:\n" + "\n".join(lines)


def _problems(path: tuple[str, ...], expected: CommandGolden, actual: CommandGolden) -> list[str]:
    problems: list[str] = []
    if path != GROUP and expected.help_lines != actual.help_lines:
        problems.append(_diff("help lines", expected.help_lines, actual.help_lines))
    if expected.params != actual.params:
        problems.append(
            _diff(
                "parameters",
                [repr(param) for param in expected.params],
                [repr(param) for param in actual.params],
            )
        )
    return problems


def test_the_golden_covers_every_target_and_nothing_else() -> None:
    assert set(ct21_golden.GOLDEN) == set(TARGETS)


def test_the_shipped_telemetry_command_set_is_exactly_the_seven() -> None:
    group = _walk(GROUP)
    assert isinstance(group, typer.core.TyperGroup)
    names = set(group.commands)
    assert set(ct21_golden.SHIPPED_NAMES) <= names, sorted(set(ct21_golden.SHIPPED_NAMES) - names)
    assert names - set(ct21_golden.PIPELINE_NAMES) == set(ct21_golden.SHIPPED_NAMES), sorted(names)
    root = typer.main.get_command(app)
    assert isinstance(root, typer.core.TyperGroup)
    assert {"top", "unused", "telemetry"} <= set(root.commands)


@pytest.mark.parametrize("path", TARGETS, ids=IDS)
def test_each_shipped_command_keeps_options_defaults_and_help_lines(path: tuple[str, ...]) -> None:
    problems = _problems(path, ct21_golden.GOLDEN[path], capture(path))
    assert not problems, f"CT-21: `yakiire {' '.join(path)}` changed\n" + "\n".join(problems)


def test_the_group_help_keeps_its_head_and_every_shipped_row_after_whitespace_collapse() -> None:
    golden_head, golden_rows = split_group_help(ct21_golden.GOLDEN[GROUP].help_lines)
    head, rows = split_group_help(capture(GROUP).help_lines)
    assert set(golden_rows) == set(ct21_golden.SHIPPED_NAMES)
    assert head == golden_head, _diff("group help head", golden_head, head)
    for name in ct21_golden.SHIPPED_NAMES:
        assert rows.get(name) == golden_rows[name], (
            f"CT-21: the `yakiire telemetry` row of `{name}` changed\n"
            + _diff(name, [golden_rows[name]], [rows.get(name, "<missing>")])
        )


def test_top_by_fields_are_usage_agent_user_and_a_bad_value_exits_2(tmp_path: Path) -> None:
    assert derive.SORT_FIELDS == EXPECTED_SORT_FIELDS
    env = {**HELP_ENV, "HOME": str(tmp_path), "CLAUDE_CONFIG_DIR": str(tmp_path)}
    for path in (("telemetry", "top"), ("top",)):
        result = CliRunner(env=env).invoke(
            app, [*path, "--by", "bogus", "--home", str(tmp_path)], prog_name=PROG_NAME
        )
        text = " ".join(strip_ansi(result.output).replace("│", " ").split())
        assert result.exit_code == 2, text
        assert f"--by must be one of: {', '.join(EXPECTED_SORT_FIELDS)}" in text, text


def test_no_pipeline_name_reuses_a_shipped_name() -> None:
    shipped, pipeline = set(ct21_golden.SHIPPED_NAMES), set(ct21_golden.PIPELINE_NAMES)
    assert not shipped & pipeline
    assert len(shipped) == len(ct21_golden.SHIPPED_NAMES) == 7
    assert len(pipeline) == len(ct21_golden.PIPELINE_NAMES) == 11


@pytest.mark.parametrize("path", TARGETS, ids=IDS)
def test_help_capture_is_stable_across_two_runs_and_two_homes(
    path: tuple[str, ...], tmp_path: Path
) -> None:
    first, second = capture(path), capture(path)
    assert first == second
    for name in ("home-a", "home-b"):
        root = tmp_path / name
        (root / "cwd").mkdir(parents=True)
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("HOME", str(root))
            patch.setenv("TMPDIR", str(root / "tmp"))
            patch.chdir(root / "cwd")
            assert capture(path) == first, f"the help of `{' '.join(path)}` depends on {name}"


@pytest.mark.parametrize(
    ("raw", "plain"),
    [
        ("\x1b[1mbold\x1b[0m", "bold"),
        ("\x1b[38;5;208morange\x1b[39m text", "orange text"),
        ("\x1b[2K\x1b[1Gtext", "text"),
        ("\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\", "link"),
        ("\x1b]8;id=1;https://example.com\x07link\x1b]8;;\x07", "link"),
        ("nothing to strip: [1m not an escape", "nothing to strip: [1m not an escape"),
    ],
)
def test_ansi_stripper_removes_sgr_and_osc_samples(raw: str, plain: str) -> None:
    assert strip_ansi(raw) == plain


def test_capture_has_no_escape_bytes_even_when_typer_forces_a_coloured_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = ("telemetry", "status")
    plain = capture(path)
    monkeypatch.setattr(typer.rich_utils, "FORCE_TERMINAL", True)
    monkeypatch.setattr(typer.rich_utils, "COLOR_SYSTEM", "standard")
    monkeypatch.setitem(HELP_ENV, "TERM", "xterm-256color")
    monkeypatch.setitem(HELP_ENV, "NO_COLOR", "")
    assert "\x1b" in _raw_help(path), "the forced terminal no longer colours: the sample is empty"
    coloured = capture(path)
    assert not any("\x1b" in line for line in coloured.help_lines)
    assert coloured == plain


def _panel(rows: Sequence[tuple[str, Sequence[str]]]) -> list[str]:
    """A Commands panel drawn the way rich draws it: the name column is as wide as the longest."""
    inner, width = 70, max(len(name) for name, _ in rows)
    lines = ["╭─ Commands " + "─" * (inner - 11) + "╮"]
    for name, texts in rows:
        for at, text in enumerate(texts):
            label = name if at == 0 else ""
            lines.append(("│ " + f"{label:<{width}}  {text}").ljust(inner + 1) + "│")
    return [*lines, "╰" + "─" * inner + "╯"]


HEAD = [" Usage: yakiire telemetry [OPTIONS] COMMAND [ARGS]...", "", " Group help text."]
SHIPPED_ROWS: list[tuple[str, Sequence[str]]] = [
    ("init", ["Create the private state", "directories."]),
    ("status", ["Show consent."]),
]


def test_a_longer_new_command_name_does_not_change_the_row_comparison() -> None:
    before = [*HEAD, *_panel(SHIPPED_ROWS)]
    after = [*HEAD, *_panel([*SHIPPED_ROWS, ("otel-env", ["Print the OTel settings."])])]
    assert before != after  # the name column is wider, so the raw lines differ
    head_before, rows_before = split_group_help(before)
    head_after, rows_after = split_group_help(after)
    assert head_before == head_after == tuple(HEAD)
    assert rows_before == {
        "init": "Create the private state directories.",
        "status": "Show consent.",
    }
    assert {name: rows_after[name] for name in rows_before} == rows_before
    assert set(rows_after) - set(rows_before) == {"otel-env"}


def test_a_changed_word_in_a_shipped_row_is_still_caught() -> None:
    changed: list[tuple[str, Sequence[str]]] = [
        ("init", ["Create the private state", "folders."]),
        SHIPPED_ROWS[1],
    ]
    _, rows = split_group_help([*HEAD, *_panel(SHIPPED_ROWS)])
    _, rows_changed = split_group_help([*HEAD, *_panel(changed)])
    assert rows_changed["init"] != rows["init"]
    assert rows_changed["status"] == rows["status"]


def test_a_head_line_that_moves_is_caught() -> None:
    head, _ = split_group_help([*HEAD, *_panel(SHIPPED_ROWS)])
    moved, _ = split_group_help([*HEAD[:2], " Another help text.", *_panel(SHIPPED_ROWS)])
    assert head != moved


def test_walk_refuses_a_missing_command() -> None:
    with pytest.raises(AssertionError, match="is not a command"):
        _walk(("telemetry", "serve-not-here"))
