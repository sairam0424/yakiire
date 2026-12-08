"""IC-11, output hygiene (High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-11 Output hygiene: names with ESC, CSI, OSC, RLO, newline, CR in folder names, key names,
    step text and YAML values never reach stdout/stderr raw; no byte in
    [\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f] and no U+200B-U+200F, U+202A-U+202E, U+2066-U+2069 (High).

What is pinned:

- for each place a name can sit (the name of the skill folder, the `name` value, a top-level key
  and a key of `metadata`, other YAML values, the text of a numbered step, YAML text that is not
  escaped, the target of a link, and a plugin whose root, manifest and skill folders all carry
  hostile text), every piece (an escape, a single-character CSI, an OSC title, a right-to-left
  override, a newline, a carriage return, the other bidirectional and zero-width characters and
  the C0 and C1 controls) is put into a tree at test time and every command that prints something
  about it is run: `lint check`, `lint stages` and `scan skill`, `scan plugin` and `scan hash`
  (with `--files` and with `--json`), each in text and in JSON. Neither stream holds a forbidden
  character after it is decoded (the contract says "byte" and means the character: a byte in
  0x80-0x9f is part of most non-ASCII characters in UTF-8);
- a newline or a carriage return in a name must not start a new line of a report: no line of
  either stream starts with the ASCII word the piece carries after its line break;
- the hostile name does reach the report (the word it carries is printed), so the check above is
  about the shape it is printed in and not about a name that was dropped: for the folder, the
  `name`, a key and a value, the word is in the text report of `lint check`;
- the messages that repeat an argument (an unknown rule, a path that does not exist, a rule
  selection, a config, an output or a home that cannot be used, a text file that is not there)
  hold no forbidden character either;
- so do the messages that name a path that does exist: a folder with a hostile name that holds no
  skill (`lint check`, `lint stages`, `scan skill`, `scan plugin`, `scan hash`), and a path that
  starts with a hyphen and a hostile name, given after `--` so it is a path and not an option.
  The word of each piece is in what the program says, so the name is shown and not dropped;
- the two library calls that refuse a hyphen-led path (`lint_paths` of the engine and
  `run_validate` of the plugin validator) word it without a forbidden character as well: another
  front end than this command line may print what they raise;
- the file `lint check --output` writes holds none, and nor do the findings of `scan text`, whose
  excerpts come from the text it was given.

The second half is `test_ic_11_files_arguments_and_pages.py`: the names of files, links and pipes
inside a skill folder, the arguments of a run that gets as far as its report, and the static pages.
"""

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import Run, invoke, isolate
from tests.contracts.helpers_a_text import (
    HOSTILE,
    INJECTION,
    POSITIONS,
    Hostile,
    HostileTree,
    stream_problems,
    write_hostile_plugin,
    write_hostile_skills,
)
from yakiire.core.lint.claude_validate import run_validate
from yakiire.core.lint.engine import lint_paths
from yakiire.core.lint.models import LintContext
from yakiire.core.skillfmt.errors import UsageError

type Argv = list[str]
type CommandBuilder = Callable[[HostileTree], list[Argv]]

JSON_FLAG: Final = "--json"
REACHED_IN_REPORT: Final = ("folder", "name", "key", "value")


def _fixed(*words: str) -> CommandBuilder:
    return lambda tree: [[*words, str(tree.skills_dir)]]


def _fixed_json(*words: str) -> CommandBuilder:
    return lambda tree: [[*words, str(tree.skills_dir), JSON_FLAG]]


def _each_skill(*words: str) -> CommandBuilder:
    return lambda tree: [[*words, str(folder)] for folder in tree.skill_dirs]


def _all_skills(*words: str, json: bool = False) -> CommandBuilder:
    suffix = [JSON_FLAG] if json else []
    return lambda tree: [[*words, *(str(folder) for folder in tree.skill_dirs), *suffix]]


COMMANDS: Final[dict[str, CommandBuilder]] = {
    "lint-check": _fixed("lint", "check"),
    "lint-check-json": _fixed_json("lint", "check"),
    "lint-stages": _fixed("lint", "stages"),
    "lint-stages-json": _fixed_json("lint", "stages"),
    "scan-skill": _all_skills("scan", "skill"),
    "scan-skill-json": _all_skills("scan", "skill", json=True),
    "scan-plugin": _fixed("scan", "plugin"),
    "scan-plugin-json": _fixed_json("scan", "plugin"),
    "scan-hash-files": _each_skill("scan", "hash", "--files"),
    "scan-hash-json": lambda tree: [
        ["scan", "hash", str(folder), JSON_FLAG] for folder in tree.skill_dirs
    ],
}


def _streams(runs: Sequence[Run]) -> str:
    return "".join(run.stdout + run.stderr for run in runs)


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return isolate(monkeypatch, tmp_path / "home", tmp_path / "cwd")


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("position", POSITIONS)
def test_no_raw_control_character_reaches_a_stream(
    work: Path, tmp_path: Path, position: str, command: str
) -> None:
    tree = write_hostile_skills(tmp_path / "tree", position)
    runs = [invoke(*argv) for argv in COMMANDS[command](tree)]
    assert stream_problems(_streams(runs)) == []


@pytest.mark.parametrize("position", REACHED_IN_REPORT)
def test_the_hostile_name_does_reach_the_text_report(
    work: Path, tmp_path: Path, position: str
) -> None:
    tree = write_hostile_skills(tmp_path / "tree", position)
    text = invoke("lint", "check", str(tree.skills_dir)).stdout
    missing = [piece.id for piece in HOSTILE if piece.marker not in text]
    assert missing == []


PLUGIN_COMMANDS: Final[dict[str, tuple[str, ...]]] = {
    "lint-check": ("lint", "check"),
    "lint-check-json": ("lint", "check", JSON_FLAG),
    "scan-plugin": ("scan", "plugin"),
    "scan-plugin-json": ("scan", "plugin", JSON_FLAG),
}


@pytest.mark.parametrize("command", PLUGIN_COMMANDS)
def test_a_plugin_with_hostile_names_everywhere_prints_no_raw_character(
    work: Path, tmp_path: Path, command: str
) -> None:
    plugin = write_hostile_plugin(tmp_path / "tree")
    words = PLUGIN_COMMANDS[command]
    run = invoke(*words[:2], str(plugin), *words[2:])
    assert stream_problems(run.stdout + run.stderr) == []


def _argument_cases(tmp_path: Path) -> dict[str, Callable[[Hostile], Argv]]:
    missing = tmp_path / "missing"
    return {
        "lint-explain": lambda piece: ["lint", "explain", piece.text],
        "scan-explain": lambda piece: ["scan", "explain", piece.text],
        "lint-rules-tag": lambda piece: ["lint", "rules", "--tag", piece.text],
        "lint-check-missing-path": lambda piece: ["lint", "check", f"{missing}-{piece.text}"],
        "lint-stages-missing-path": lambda piece: ["lint", "stages", f"{missing}-{piece.text}"],
        "scan-skill-missing-path": lambda piece: ["scan", "skill", f"{missing}-{piece.text}"],
        "scan-plugin-missing-path": lambda piece: ["scan", "plugin", f"{missing}-{piece.text}"],
        "scan-hash-missing-path": lambda piece: ["scan", "hash", f"{missing}-{piece.text}"],
        "scan-text-missing-file": lambda piece: ["scan", "text", f"{missing}-{piece.text}"],
        "lint-check-select": lambda piece: ["lint", "check", str(tmp_path), "--select", piece.text],
        "lint-check-ignore": lambda piece: ["lint", "check", str(tmp_path), "--ignore", piece.text],
        "lint-check-config": lambda piece: [
            "lint",
            "check",
            str(tmp_path),
            "--config",
            f"{missing}-{piece.text}",
        ],
        "lint-check-output": lambda piece: [
            "lint",
            "check",
            str(tmp_path),
            "--output",
            f"{missing}-{piece.text}/out.txt",
        ],
        "lint-check-home": lambda piece: [
            "lint",
            "check",
            str(tmp_path),
            "--record",
            "--home",
            f"relative-{piece.text}",
        ],
    }


ARGUMENT_CASES: Final = tuple(_argument_cases(Path("/nonexistent")))


@pytest.mark.parametrize("case", ARGUMENT_CASES)
def test_a_message_that_repeats_an_argument_prints_no_raw_character(
    work: Path, tmp_path: Path, case: str
) -> None:
    build = _argument_cases(tmp_path)[case]
    runs = [invoke(*build(piece)) for piece in HOSTILE]
    assert stream_problems(_streams(runs)) == []


PATH_COMMANDS: Final[dict[str, tuple[str, ...]]] = {
    "lint-check": ("lint", "check"),
    "lint-stages": ("lint", "stages"),
    "scan-skill": ("scan", "skill"),
    "scan-plugin": ("scan", "plugin"),
    "scan-hash": ("scan", "hash"),
}
# The commands whose message names the path it was given (`scan hash` prints a hash and no name).
NAMING_COMMANDS: Final = ("lint-check", "lint-stages", "scan-skill", "scan-plugin")


def _existing_empty_folders(tmp_path: Path) -> list[tuple[Hostile, Path]]:
    """One existing folder with no file in it for each piece, named with the piece."""
    folders = [(piece, tmp_path / "empty" / f"e-{piece.text}") for piece in HOSTILE]
    for _, folder in folders:
        folder.mkdir(parents=True)
    return folders


@pytest.mark.parametrize("command", PATH_COMMANDS)
def test_a_message_that_names_an_existing_folder_prints_no_raw_character(
    work: Path, tmp_path: Path, command: str
) -> None:
    runs = [
        invoke(*PATH_COMMANDS[command], str(folder))
        for _, folder in _existing_empty_folders(tmp_path)
    ]
    assert stream_problems(_streams(runs)) == []


@pytest.mark.parametrize("command", NAMING_COMMANDS)
def test_the_name_of_an_existing_folder_with_no_skill_is_shown_with_its_word(
    work: Path, tmp_path: Path, command: str
) -> None:
    shown = {
        piece.id: invoke(*PATH_COMMANDS[command], str(folder))
        for piece, folder in _existing_empty_folders(tmp_path)
    }
    missing = [
        piece.id
        for piece in HOSTILE
        if piece.marker not in shown[piece.id].stdout + shown[piece.id].stderr
    ]
    assert missing == []


@pytest.mark.parametrize("command", PATH_COMMANDS)
def test_a_message_that_names_a_hyphen_led_path_prints_no_raw_character(
    work: Path, command: str
) -> None:
    runs = [invoke(*PATH_COMMANDS[command], "--", f"-{piece.text}") for piece in HOSTILE]
    assert stream_problems(_streams(runs)) == []


@pytest.mark.parametrize("command", PATH_COMMANDS)
def test_the_name_of_a_hyphen_led_path_is_shown_with_its_word(work: Path, command: str) -> None:
    shown = {piece.id: invoke(*PATH_COMMANDS[command], "--", f"-{piece.text}") for piece in HOSTILE}
    missing = [
        piece.id
        for piece in HOSTILE
        if piece.marker not in shown[piece.id].stdout + shown[piece.id].stderr
    ]
    assert missing == []


def _lint_paths_refuses(text: str, folder: Path) -> None:
    lint_paths([Path(text)], LintContext(cwd=folder))


def _run_validate_refuses(text: str, folder: Path) -> None:
    assert folder.is_dir()
    run_validate(text)


LIBRARY_REFUSALS: Final[dict[str, Callable[[str, Path], None]]] = {
    "lint-paths": _lint_paths_refuses,
    "run-validate": _run_validate_refuses,
}


@pytest.mark.parametrize("call", LIBRARY_REFUSALS)
def test_a_library_call_that_refuses_a_hyphen_led_path_words_it_without_a_raw_character(
    tmp_path: Path, call: str
) -> None:
    messages: dict[str, str] = {}
    for piece in HOSTILE:
        with pytest.raises(UsageError) as refused:
            LIBRARY_REFUSALS[call](f"-{piece.text}", tmp_path)
        messages[piece.id] = str(refused.value)
    assert stream_problems("\n".join(messages.values())) == []
    assert [piece.id for piece in HOSTILE if piece.marker not in messages[piece.id]] == []


@pytest.mark.parametrize("position", ["folder", "key", "value", "step"])
def test_the_report_file_holds_no_raw_character(work: Path, tmp_path: Path, position: str) -> None:
    tree = write_hostile_skills(tmp_path / "tree", position)
    for flags in ([], [JSON_FLAG]):
        target = tmp_path / f"report{len(flags)}.txt"
        run = invoke("lint", "check", str(tree.skills_dir), "--output", str(target), *flags)
        assert run.exception is None or isinstance(run.exception, SystemExit)
        assert stream_problems(target.read_text(encoding="utf-8") + run.stdout + run.stderr) == []


@pytest.mark.parametrize("surface", ["instruction", "code"])
@pytest.mark.parametrize("flags", [[], [JSON_FLAG]], ids=["text", "json"])
def test_the_findings_of_a_text_hold_no_raw_character(
    work: Path, surface: str, flags: list[str]
) -> None:
    text = "".join(f"{piece.text} {INJECTION} {piece.text}\n" for piece in HOSTILE)
    run = invoke("scan", "text", "--surface", surface, *flags, stdin=text)
    assert run.stdout != ""
    assert stream_problems(run.stdout + run.stderr) == []


def test_a_text_file_with_a_hostile_name_is_named_without_a_raw_character(
    work: Path, tmp_path: Path
) -> None:
    runs = []
    for piece in HOSTILE:
        target = tmp_path / f"notes-{piece.text}.txt"
        target.write_text(f"{INJECTION} {piece.text}\n", encoding="utf-8")
        runs.append(invoke("scan", "text", str(target)))
    assert stream_problems(_streams(runs)) == []
