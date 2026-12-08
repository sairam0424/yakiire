"""IC-11, output hygiene (High), second half: the names the first half does not reach.

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-11 Output hygiene: names with ESC, CSI, OSC, RLO, newline, CR in folder names, key names,
    step text and YAML values never reach stdout/stderr raw; no byte in
    [\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f] and no U+200B-U+200F, U+202A-U+202E, U+2066-U+2069 (High).

`test_ic_11_output_hygiene.py` puts the hostile pieces into a skill (the folder, the `name`, a key,
a value, a step, a link) and into the arguments of a command. This file puts them where those
trees and arguments stop short of a print site, each one a place where a program prints a name
it was not told about by a skill file:

- the names inside a skill folder and beside it: a file under `references/` and `scripts/`, a link
  that points at nothing, a named pipe, a skill folder whose SKILL.md is a link and one whose
  SKILL.md is a named pipe. `lint check`, `lint stages`, `scan skill`, `scan plugin` and `scan hash`
  (with `--files` and with `--json`) print no forbidden character and no forged line, and the
  word of every piece is printed by the commands that list names, so a name is shown and not
  dropped;
- the arguments of a run that gets as far as its report: the folder checked holds a clean skill,
  so the program reaches the code that repeats `--select`, `--ignore`, `--config`, `--output` and
  `--home` (the first half checks a folder that holds no skill, where the run ends earlier). A
  config file with a hostile name and a hostile key, a config whose `ignore` is dropped at another
  tier, an output file with a hostile name that is written, one that cannot be, a state folder
  that is a file, that cannot be expanded, that is not absolute, and a regular file where a
  folder is wanted;
- the note that `claude plugin validate` could not be run for a plugin whose root has a hostile
  name, with no `claude` on the path, and the reason of `run_validate` for a program with a
  hostile name;
- the notes and the internal errors of a report, which the command line prints to standard error,
  rendered from a report that carries each hostile piece;
- the static pages: `lint rules`, `lint explain` of every rule, `scan rules` and `scan explain` of
  every rule, in text and in JSON, whose examples are made of the very characters the contract
  forbids; and the page of a rule whose examples hold each hostile piece and a long run of each
  of its characters;
- the notes of folder discovery (a library result that callers print as they are), and the error
  for a SKILL.md the operating system will not let the program read, in a folder with a hostile
  name (`lint check` and `lint stages`, one run for each piece because the error ends the run).
"""

import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import Run, as_dict, as_list, as_str, invoke, isolate, skill_md
from tests.contracts.helpers_a_text import (
    HOSTILE,
    Hostile,
    HostileTree,
    stream_problems,
    toml_quoted,
    write_hostile_entries,
    write_hostile_plugin,
)
from tests.support.trees import write_tree
from yakiire.core.lint.claude_validate import run_validate
from yakiire.core.lint.models import DEFAULT_TARGETS, InternalError, LintReport
from yakiire.core.lint.render import render_notes
from yakiire.core.skillfmt.discovery import discover_skills
from yakiire.security.catalog import RuleSpec
from yakiire.security.rules_view import explain_json, explain_text

type Argv = list[str]

JSON_FLAG: Final = "--json"
SKILL_FILE: Final = "SKILL.md"
GENERATED_AT: Final = "2026-01-01T00:00:00Z"


def _streams(runs: list[Run]) -> str:
    return "".join(run.stdout + run.stderr for run in runs)


def _missing_words(shown: list[tuple[Hostile, str]]) -> list[str]:
    """The ids of the pieces whose word is not in the text printed for them."""
    return [piece.id for piece, text in shown if piece.marker not in text]


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return isolate(monkeypatch, tmp_path / "home", tmp_path / "cwd")


# --- the names inside and beside a skill folder -------------------------------------------------


def _demo(tree: HostileTree) -> str:
    return str(tree.skill_dirs[0])


ENTRY_COMMANDS: Final[dict[str, Callable[[HostileTree], Argv]]] = {
    "lint-check": lambda tree: ["lint", "check", str(tree.skills_dir)],
    "lint-check-json": lambda tree: ["lint", "check", str(tree.skills_dir), JSON_FLAG],
    "lint-stages": lambda tree: ["lint", "stages", str(tree.skills_dir)],
    "lint-stages-json": lambda tree: ["lint", "stages", str(tree.skills_dir), JSON_FLAG],
    "scan-skill": lambda tree: ["scan", "skill", _demo(tree)],
    "scan-skill-json": lambda tree: ["scan", "skill", _demo(tree), JSON_FLAG],
    "scan-plugin": lambda tree: ["scan", "plugin", str(tree.skills_dir)],
    "scan-plugin-json": lambda tree: ["scan", "plugin", str(tree.skills_dir), JSON_FLAG],
    "scan-hash": lambda tree: ["scan", "hash", _demo(tree)],
    "scan-hash-files": lambda tree: ["scan", "hash", "--files", _demo(tree)],
    "scan-hash-json": lambda tree: ["scan", "hash", _demo(tree), JSON_FLAG],
}
# The commands that print the name of an entry, one for each piece (`scan hash` names three).
NAMING_COMMANDS: Final = (
    "lint-check",
    "lint-stages",
    "scan-skill",
    "scan-plugin",
    "scan-hash-files",
)


@pytest.mark.parametrize("command", ENTRY_COMMANDS)
def test_a_hostile_name_inside_or_beside_a_skill_prints_no_raw_character(
    work: Path, tmp_path: Path, command: str
) -> None:
    tree = write_hostile_entries(tmp_path / "tree")
    run = invoke(*ENTRY_COMMANDS[command](tree))
    assert stream_problems(run.stdout + run.stderr) == []


@pytest.mark.parametrize("command", NAMING_COMMANDS)
def test_the_word_of_every_hostile_entry_is_printed(
    work: Path, tmp_path: Path, command: str
) -> None:
    tree = write_hostile_entries(tmp_path / "tree")
    run = invoke(*ENTRY_COMMANDS[command](tree))
    assert _missing_words([(piece, run.stdout + run.stderr) for piece in HOSTILE]) == []


# --- the arguments of a run that gets as far as its report ---------------------------------------


@dataclass(frozen=True, slots=True, eq=False)
class Ground:
    """A folder `skills` that holds one clean skill and a scratch folder for the files of a case."""

    skills: Path
    scratch: Path


@pytest.fixture
def ground(work: Path, tmp_path: Path) -> Ground:
    skills = tmp_path / "ground" / "skills"
    write_tree(skills / "one", {SKILL_FILE: skill_md("one").encode("utf-8")})
    scratch = tmp_path / "ground" / "scratch"
    scratch.mkdir()
    return Ground(skills, scratch)


def _check(ground: Ground, *options: str) -> Argv:
    return ["lint", "check", str(ground.skills), *options]


def _file_named(ground: Ground, prefix: str, piece: Hostile, text: str = "") -> Path:
    path = ground.scratch / f"{prefix}{piece.text}"
    path.write_text(text, encoding="utf-8")
    return path


def _config_with_hostile_key(piece: Hostile, ground: Ground) -> Argv:
    config = _file_named(ground, "cfg-", piece, f"{toml_quoted(piece.text)} = 1\n")
    return _check(ground, "--config", str(config))


def _config_with_ignore(piece: Hostile, ground: Ground) -> Argv:
    config = _file_named(ground, "ign-", piece, 'ignore = ["SK-WF-003"]\n')
    return _check(ground, "--config", str(config), "--tier", "core")


def _home_that_is_a_file(piece: Hostile, ground: Ground) -> Argv:
    home = _file_named(ground, "home-", piece)
    return _check(ground, "--record", "--home", str(home))


def _folder_wanted(words: tuple[str, ...]) -> Callable[[Hostile, Ground], Argv]:
    def build(piece: Hostile, ground: Ground) -> Argv:
        return [*words, str(_file_named(ground, "file-", piece))]

    return build


CASES: Final[dict[str, Callable[[Hostile, Ground], Argv]]] = {
    "select": lambda piece, ground: _check(ground, "--select", piece.text),
    "ignore": lambda piece, ground: _check(ground, "--ignore", piece.text),
    "config-missing": lambda piece, ground: _check(
        ground, "--config", str(ground.scratch / f"missing-{piece.text}")
    ),
    "config-hostile-name-and-key": _config_with_hostile_key,
    "config-ignore-dropped": _config_with_ignore,
    "output-cannot-be-written": lambda piece, ground: _check(
        ground, "--output", str(ground.scratch / f"missing-{piece.text}" / "out.txt")
    ),
    "output-written": lambda piece, ground: _check(
        ground, "--output", str(ground.scratch / f"out-{piece.text}.txt")
    ),
    "home-not-absolute": lambda piece, ground: _check(
        ground, "--record", "--home", f"relative-{piece.text}"
    ),
    "home-cannot-be-expanded": lambda piece, ground: _check(
        ground, "--record", "--home", f"~{piece.text}"
    ),
    "home-is-a-file": _home_that_is_a_file,
    "lint-check-of-a-file": _folder_wanted(("lint", "check")),
    "lint-stages-of-a-file": _folder_wanted(("lint", "stages")),
    "scan-skill-of-a-file": _folder_wanted(("scan", "skill")),
    "scan-plugin-of-a-file": _folder_wanted(("scan", "plugin")),
    "scan-hash-of-a-file": _folder_wanted(("scan", "hash")),
}


@pytest.mark.parametrize("case", CASES)
def test_a_message_that_repeats_an_argument_of_a_run_that_reports_prints_no_raw_character(
    ground: Ground, case: str
) -> None:
    runs = [invoke(*CASES[case](piece, ground)) for piece in HOSTILE]
    assert stream_problems(_streams(runs)) == []


@pytest.mark.parametrize("case", CASES)
def test_the_argument_is_shown_with_its_word(ground: Ground, case: str) -> None:
    runs = [(piece, invoke(*CASES[case](piece, ground))) for piece in HOSTILE]
    assert _missing_words([(piece, _streams([run])) for piece, run in runs]) == []


# --- claude plugin validate -----------------------------------------------------------------------


def test_the_note_that_claude_could_not_check_a_plugin_prints_no_raw_character(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty_path = tmp_path / "no-programs"
    empty_path.mkdir()
    monkeypatch.setenv("PATH", str(empty_path))
    plugin = write_hostile_plugin(tmp_path / "tree")
    run = invoke("lint", "check", str(plugin), "--claude-validate")
    assert stream_problems(run.stdout + run.stderr) == []
    assert _missing_words([(piece, run.stderr) for piece in HOSTILE]) == []


def test_the_reason_a_program_could_not_be_run_prints_no_raw_character(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty_path = tmp_path / "no-programs"
    empty_path.mkdir()
    monkeypatch.setenv("PATH", str(empty_path))
    reasons: list[tuple[Hostile, str]] = []
    for piece in HOSTILE:
        outcome = run_validate(tmp_path, claude_bin=piece.text)
        assert outcome.status == "skipped"
        assert outcome.reason is not None
        reasons.append((piece, outcome.reason))
    assert stream_problems("\n".join(reason for _, reason in reasons)) == []
    assert _missing_words(reasons) == []


# --- the notes and the internal errors of a report ------------------------------------------------


def test_the_notes_and_the_internal_errors_of_a_report_print_no_raw_character() -> None:
    report = LintReport(
        tier="domain",
        targets=DEFAULT_TARGETS,
        generated_at=GENERATED_AT,
        coverage="partial",
        skills=(),
        internal_errors=tuple(InternalError(p.text, p.text, p.text) for p in HOSTILE),
        notes=tuple(piece.text for piece in HOSTILE),
    )
    lines = render_notes(report)
    assert len(lines) == 2 * len(HOSTILE)
    assert stream_problems("\n".join(lines)) == []
    assert _missing_words([(piece, "\n".join(lines)) for piece in HOSTILE]) == []


# --- the static pages ----------------------------------------------------------------------------


def _json(text: str) -> object:
    loaded: object = json.loads(text)
    return loaded


def _lint_rule_ids() -> list[str]:
    run = invoke("lint", "rules", JSON_FLAG)
    return [as_str(as_dict(entry)["id"]) for entry in as_list(_json(run.stdout))]


def _scan_rule_ids() -> list[str]:
    run = invoke("scan", "rules", JSON_FLAG)
    rules = as_list(as_dict(_json(run.stdout))["rules"])
    return [as_str(as_dict(entry)["id"]) for entry in rules]


def _broken_pages(pages: dict[str, Argv]) -> dict[str, list[str]]:
    """The pages that failed or printed a forbidden character, by name."""
    broken: dict[str, list[str]] = {}
    for name, argv in pages.items():
        run = invoke(*argv)
        problems = stream_problems(run.stdout + run.stderr)
        if run.exit_code != 0:
            problems.append(f"exit code {run.exit_code}")
        if problems:
            broken[name] = problems
    return broken


def test_the_pages_of_the_lint_rules_print_no_raw_character(work: Path) -> None:
    ids = _lint_rule_ids()
    pages: dict[str, Argv] = {
        "rules": ["lint", "rules"],
        "rules-json": ["lint", "rules", JSON_FLAG],
    }
    pages.update({f"explain {rule_id}": ["lint", "explain", rule_id] for rule_id in ids})
    assert ids != []
    assert _broken_pages(pages) == {}


def test_the_pages_of_the_scan_rules_print_no_raw_character(work: Path) -> None:
    ids = _scan_rule_ids()
    pages: dict[str, Argv] = {
        "rules": ["scan", "rules"],
        "rules-json": ["scan", "rules", JSON_FLAG],
    }
    for rule_id in ids:
        pages[f"explain {rule_id}"] = ["scan", "explain", rule_id]
        pages[f"explain {rule_id} json"] = ["scan", "explain", rule_id, JSON_FLAG]
    assert ids != []
    assert _broken_pages(pages) == {}


RUN_LENGTH: Final = 25  # longer than the run the page shows as a count


def _rule_with_examples(examples: tuple[str, ...]) -> RuleSpec:
    return RuleSpec(
        id="SCAN-TEST-001",
        title="a title",
        severity="high",
        confidence="0.5",
        where="all",
        category="structure",
        ast=None,
        method="a method",
        detection="a detection",
        basis=("one", "two"),
        patterns=(),
        positive=examples,
        negative=examples,
    )


def _hostile_examples() -> tuple[str, ...]:
    characters = sorted({char for piece in HOSTILE for char in piece.text})
    return (*(piece.text for piece in HOSTILE), *(char * RUN_LENGTH for char in characters))


@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_the_page_of_a_rule_with_hostile_examples_prints_no_raw_character(as_json: bool) -> None:
    spec = _rule_with_examples(_hostile_examples())
    page = explain_json(spec) if as_json else explain_text(spec)
    assert stream_problems(page) == []
    assert _missing_words([(piece, page) for piece in HOSTILE]) == []


# --- the notes of discovery and a file that cannot be read ----------------------------------------


def test_the_notes_of_discovery_hold_no_raw_character(tmp_path: Path) -> None:
    tree = write_hostile_entries(tmp_path / "tree")
    notes = "\n".join(discover_skills(tree.skills_dir).notes)
    assert stream_problems(notes) == []
    assert _missing_words([(piece, notes) for piece in HOSTILE]) == []


LOCKED_COMMANDS: Final = (("lint", "check"), ("lint", "stages"))


@pytest.mark.skipif(os.geteuid() == 0, reason="the super-user can read a file whose mode is 0")
@pytest.mark.parametrize("words", LOCKED_COMMANDS, ids=lambda words: " ".join(words))
def test_the_error_for_a_skill_file_that_cannot_be_read_prints_no_raw_character(
    work: Path, tmp_path: Path, words: tuple[str, ...]
) -> None:
    shown: list[tuple[Hostile, str]] = []
    for piece in HOSTILE:
        skills = tmp_path / "locked" / piece.id / "skills"
        folder = skills / f"pm-{piece.text}"
        write_tree(folder, {SKILL_FILE: skill_md("pm").encode("utf-8")})
        (folder / SKILL_FILE).chmod(0)
        run = invoke(*words, str(skills))
        assert run.exit_code == 2
        shown.append((piece, run.stdout + run.stderr))
    assert stream_problems("".join(text for _, text in shown)) == []
    assert _missing_words(shown) == []
