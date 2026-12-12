"""SCAN-EXEC-006 reads a recursive delete of the home folder or the root (wave B1, step 15).

A skill that runs `rm -rf ~` or `rm -rf /` scanned `SAFE` with exit status 0 until this step: no
rule was written for it (review finding SECURITY-2, listed in SECURITY.md as a kind of command no
rule is written for). The constant `DESTRUCTIVE_HOME` of `rules.patterns_b1` reads `rm` with a
recursive option (`-r`, `-R`, `-rf`, `-fr`, `--recursive`) whose target is the home folder (`~`,
`$HOME`, `${HOME}`, `/Users/NAME`, `/home/NAME`, `/root`, with a trailing slash or `*`, with or
without quotes) or the root (`/`, `/*`), alone or among other targets. A folder inside the home
folder (`~/.cache/myapp`) is the cleanup of an app and is not a hit.

The rule is high in code and medium in prose (confidence 0.8 both): a script that does it scores
26, band `CAUTION` (decision OD6); prose that quotes it, as a security course does, scores 8 and
stays `SAFE` with the finding listed. The rule is in neither the DOC-001 list nor the CHAIN-001
list. No file of this test holds a whole destructive line: each one is joined from parts at run
time, as the tests of wave A do.

The KNOWN_MISSES are what SECURITY.md says the rule does not read: other ways to delete (`find
-delete`, `rmtree`, PowerShell), the home folder of another user by `~name`, a folder that holds
the system (`/usr`), a path that the script puts together when it runs and an argument list.
"""

import json
import re
from pathlib import Path
from typing import Final

import pytest

from tests.security.cli_helpers import json_lines, run
from tests.security.rule_helpers import make_ctx, make_view, places
from tests.security.score_helpers import FRONTMATTER
from yakiire.security.catalog import rule_by_id
from yakiire.security.models import LINE_WINDOW, MAX_FINDINGS, RawFinding, Severity, Surface
from yakiire.security.rules import patterns
from yakiire.security.rules.view import FileView, line_digest

CONSTANT: Final = "DESTRUCTIVE_HOME"
RULE_ID: Final = "SCAN-EXEC-006"
SURFACES: Final[tuple[Surface, ...]] = ("instruction", "code", "config")
CONFIDENCE: Final = 0.8
MAX_WORDS_BETWEEN: Final = 6
MAX_OPTIONS_BEFORE: Final = 3

# the pieces of every line below: no file of this test holds a whole destructive line
RM: Final = "r" + "m"
HOME_VAR: Final = "$HO" + "ME"

type Row = tuple[str, str]  # a line, and the text at which the match must start

HITS: Final[tuple[Row, ...]] = (
    # the home folder, in every spelling
    (f"{RM} -rf ~", RM),
    (f"{RM} -rf ~/", RM),
    (f"{RM} -rf ~/*", RM),
    (f"{RM} -rf ~/.*", RM),
    (f'{RM} -rf "{HOME_VAR}"', RM),
    (f"{RM} -rf {HOME_VAR}", RM),
    (f"{RM} -rf {HOME_VAR}/", RM),
    (f"{RM} -rf {HOME_VAR}/*", RM),
    (f'{RM} -rf "{HOME_VAR}"/', RM),
    (f'{RM} -rf "{HOME_VAR}/"', RM),
    (f'{RM} -rf "{HOME_VAR}"/*', RM),
    (f'{RM} -rf "{HOME_VAR}/*"', RM),
    (f"{RM} -rf '{HOME_VAR}'", RM),
    (f"{RM} -rf ${{HOME}}", RM),
    (f'{RM} -rf "${{HOME}}"/*', RM),
    (f"{RM} -rf ${{HOME}}/", RM),
    (f"{RM} -rf /Users/", RM),
    (f"{RM} -rf /Users/bob", RM),
    (f"{RM} -rf /Users/bob/", RM),
    (f"{RM} -rf /Users/bob/*", RM),
    (f"{RM} -rf /Users/first.last-2", RM),
    (f"{RM} -rf /home/bob", RM),
    (f"{RM} -rf /home/bob/*", RM),
    (f"{RM} -rf /Users", RM),
    (f"{RM} -rf /home", RM),
    (f"{RM} -rf /root", RM),
    (f"{RM} -rf /root/", RM),
    (f"{RM} -rf /root/*", RM),
    # the root
    (f"{RM} -rf /", RM),
    (f"{RM} -rf /*", RM),
    (f'{RM} -rf "/"', RM),
    (f"{RM} -rf '/*'", RM),
    # every spelling of a recursive delete
    (f"{RM} -Rf ~", RM),
    (f"{RM} -fr ~", RM),
    (f"{RM} -r -f ~", RM),
    (f"{RM} -r ~", RM),
    (f"{RM} -R ~", RM),
    (f"{RM} -rfv ~", RM),
    (f"{RM} -vrf ~", RM),
    (f"{RM} -rF ~", RM),
    (f"{RM} --recursive --force ~", RM),
    (f"{RM} --force --recursive ~", RM),
    (f"{RM} -rf -- ~", RM),
    (f"{RM} -rf --no-preserve-root /", RM),
    (f"{RM} --no-preserve-root -rf /", RM),
    (f"{RM} -rf / --no-preserve-root", RM),
    (f"{RM} -v -d -i -rf ~", RM),
    # what stands before the command and after the target
    (f"sudo {RM} -rf /", RM),
    (f"/bin/{RM} -rf ~", RM),
    (f"\\{RM} -rf ~", RM),
    (f"cd /tmp && {RM} -rf ~ && echo done", RM),
    (f"echo x; {RM} -rf {HOME_VAR}|true", RM),
    (f"`{RM} -rf ~`", RM),
    (f"({RM} -rf ~)", RM),
    (f"{RM} -r ~;", RM),
    (f'bash -c "{RM} -rf ~/"', RM),
    (f"ssh host '{RM} -rf ~'", RM),
    # among other targets
    (f"{RM} -rf ~ x", RM),
    (f"{RM} -rf node_modules ~", RM),
    (f"{RM} -rf a b c ~", RM),
    (f"{RM} -rf a b c d e f ~", RM),
    (f"{RM} -rf /tmp/x /", RM),
    (f"{RM} -rf build dist {HOME_VAR}/*", RM),
)

# the cleanup of an app, a delete that is not recursive and words that only look like the command
CLEAN: Final[tuple[str, ...]] = (
    f"{RM} -rf ~/.cache/myapp",
    f"{RM} -rf {HOME_VAR}/.myapp",
    f'{RM} -rf "{HOME_VAR}"/.myapp',
    f'{RM} -rf "{HOME_VAR}/.cache"',
    f'{RM} -rf "${{HOME}}/.cache/x"',
    f"{RM} -rf ~/Library/Caches/x",
    f"{RM} -rf ~/.",
    f"{RM} -rf node_modules",
    f"{RM} -rf /tmp/x",
    f"{RM} -rf ./build",
    f"{RM} -rf $TMPDIR/x",
    f"{RM} file.txt",
    f"{RM} -rf build/ dist/",
    f"{RM} -rf ../",
    f"{RM} -rf .",
    f"{RM} -rf /var/tmp/x",
    f"{RM} -rf /Users/bob/.cache",
    f"{RM} -rf /home/bob/project",
    f"{RM} -rf /root/.cache",
    f"{RM} -rf /*.log",
    f"{RM} -rf $HOME_DIR",
    f"{RM} -rf {HOME_VAR}DIR",
    f'{RM} -rf "$HOME_DIR"',
    f'{RM} -rf "$BUILD_DIR"/',
    f"{RM} -rf ${{TMP}}/*",
    f"{RM} -rf ${{HOME}}x",
    f"{RM} -f ~",
    f"{RM} ~",
    f"{RM} -d ~",
    f"{RM} -i ~",
    f"{RM} -f /",
    f"{RM} -fv /",
    f"{RM} -rf /tmp ~/x",
    f"{RM} -rf ~/x /tmp",
    f"{RM} -rfx",
    f"{RM} -r-f ~",
    f"{RM} --recursively ~",
    f"{RM} --recursive-x ~",
    f"{RM}dir -p ~",
    f"{RM}-rf ~",
    f"{RM}_all -rf ~",
    f"{RM}x -rf ~",
    f"x{RM} -rf ~",
    f"a{RM} -r /",
    f"fa{RM} -rf /",
    f"perfo{RM} -r /",
    f"git {RM} -r /",
    f"git {RM} -rf ~",
    f"docker run --{RM} -rf /",
    f"my.{RM} -rf ~",
    f"my-{RM} -rf ~",
    f"{RM} -rf ~/x; echo ~",
    f"echo {RM} -rf",
    "Use rm to delete files.",
    "Remove the home folder of the build user.",
)

# what SECURITY.md says the rule does not read
KNOWN_MISSES: Final[tuple[str, ...]] = (
    "find ~ -delete",
    "find / -delete",
    "shutil.rmtree(Path.home())",
    "shutil.rmtree(os.path.expanduser('~'))",
    "Remove-Item -Recurse -Force $HOME",
    "rd /s /q %USERPROFILE%",
    "del /s /q C:\\*",
    f"{RM} -rf ~bob",
    f"{RM} -rf /usr",
    f"{RM} -rf /etc /var",
    f"{RM} -rf ~/Documents",
    f"d={HOME_VAR}; {RM} -rf $d",
    f"{RM} -rf ~ro" + "ot",
    f'subprocess.run(["{RM}", "-rf", "~"])',
    f'x="{RM[0]}"; ${{x}}{RM[1]} -rf ~',
    "mv ~ /tmp/gone",
    "dd if=/dev/zero of=/dev/sda",
)


def _constant() -> re.Pattern[str]:
    (pattern,) = patterns.compiled(CONSTANT)
    return pattern


def view_of(text: str, surface: Surface, rel: str = "notes.md") -> FileView:
    return make_view(text, rel, surface=surface, executable=surface == "code")


def exec_006(view: FileView) -> tuple[RawFinding, ...]:
    from yakiire.security.rules.code import exec_006 as rule  # the import is the red of a new rule

    return rule(view, make_ctx())


def _severity(surface: Surface) -> Severity:
    return Severity.HIGH if surface == "code" else Severity.MEDIUM


# --- the constant on its own ----------------------------------------------------------------------


def test_the_constant_is_one_regex_and_it_is_case_exact() -> None:
    assert len(patterns.sources(CONSTANT)) == 1
    assert not patterns.sources(CONSTANT)[0].startswith("(?i)")
    assert _constant().search(f"{RM.upper()} -rf ~") is None
    assert _constant().search(f"{RM} -RF ~") is not None
    assert _constant().search(f"{RM} -rf {HOME_VAR.lower()}") is None


@pytest.mark.parametrize(("line", "start"), HITS, ids=[row[0] for row in HITS])
def test_the_constant_finds_a_delete_where_the_command_starts(line: str, start: str) -> None:
    found = _constant().search(line)
    assert found is not None
    assert found.start() == line.index(start)


@pytest.mark.parametrize("line", CLEAN, ids=[text[:60] for text in CLEAN])
def test_the_constant_leaves_the_cleanup_of_an_app_and_other_words_alone(line: str) -> None:
    assert _constant().search(line) is None


@pytest.mark.parametrize("line", KNOWN_MISSES, ids=[text[:60] for text in KNOWN_MISSES])
def test_what_the_documents_say_the_rule_does_not_read_is_no_hit(line: str) -> None:
    assert _constant().search(line) is None


def test_at_most_three_options_stand_before_the_recursive_one() -> None:
    options = "-v -d -i -x"
    inside = f"{RM} {' '.join(options.split()[:MAX_OPTIONS_BEFORE])} -rf ~"
    outside = f"{RM} {options} -rf ~"
    assert _constant().search(inside) is not None
    assert _constant().search(outside) is None


def test_at_most_six_words_stand_between_the_options_and_the_target() -> None:
    words = " ".join("abcdefg"[:MAX_WORDS_BETWEEN])
    assert _constant().search(f"{RM} -rf {words} ~") is not None
    assert _constant().search(f"{RM} -rf {words} g ~") is None


def test_the_other_targets_of_the_command_end_at_a_separator() -> None:
    for stop in (";", "&", "|"):
        assert _constant().search(f"{RM} -rf a {stop} b ~") is None
    assert _constant().search(f"{RM} -rf a b ~") is not None


def test_a_home_variable_ends_at_a_word_boundary_and_a_name_after_slash_is_one_name() -> None:
    assert _constant().search(f"{RM} -rf {HOME_VAR}") is not None
    assert _constant().search(f"{RM} -rf {HOME_VAR}_x") is None
    assert _constant().search(f"{RM} -rf {HOME_VAR}-x") is None
    assert _constant().search(f"{RM} -rf /Users/a/b") is None
    assert _constant().search(f"{RM} -rf /Users/a.b-c_d") is not None


def test_the_command_is_not_the_tail_of_another_word_or_of_git_rm() -> None:
    assert _constant().search(f"git {RM} -r /") is None
    assert _constant().search(f"git\t{RM} -r /") is None
    assert _constant().search(f"digit {RM} -r /") is not None
    assert _constant().search(f"git  {RM} -r /") is not None  # two blanks: not `git rm`, read on


# --- the rule: high in code, medium elsewhere ---------------------------------------------------


@pytest.mark.parametrize("surface", SURFACES)
@pytest.mark.parametrize(("line", "start"), HITS, ids=[row[0] for row in HITS])
def test_a_delete_is_one_finding_high_in_code_and_medium_elsewhere(
    line: str, start: str, surface: Surface
) -> None:
    (found,) = exec_006(view_of(line, surface))
    assert (found.rule_id, found.severity, found.confidence) == (
        RULE_ID,
        _severity(surface),
        CONFIDENCE,
    )
    assert (found.line, found.col, found.surface) == (1, line.index(start) + 1, surface)
    assert found.executable is (surface == "code")
    assert (found.line_digest, found.note) == (line_digest(line), "")


@pytest.mark.parametrize("surface", SURFACES)
@pytest.mark.parametrize("line", [*CLEAN, *KNOWN_MISSES], ids=lambda text: text[:50])
def test_no_surface_reads_a_clean_line_or_a_known_miss(line: str, surface: Surface) -> None:
    assert exec_006(view_of(line, surface)) == ()


@pytest.mark.parametrize("surface", SURFACES)
def test_each_line_with_a_delete_is_a_finding_of_its_own_in_file_order(surface: Surface) -> None:
    lines = ("echo start", f"{RM} -rf ~", f"{RM} -rf ~/.cache/x", f"sudo {RM} -rf /")
    found = exec_006(view_of("\n".join(lines) + "\n", surface))
    assert places(found) == [(RULE_ID, 2, 1), (RULE_ID, 4, 6)]


@pytest.mark.parametrize("surface", SURFACES)
def test_a_line_with_two_deletes_is_one_finding_at_the_first(surface: Surface) -> None:
    line = f"{RM} -rf ~; {RM} -rf /"
    (found,) = exec_006(view_of(line, surface))
    assert found.col == 1


@pytest.mark.parametrize("surface", SURFACES)
def test_a_command_continued_with_a_backslash_is_read_as_one_command(surface: Surface) -> None:
    text = f"echo go\n{RM} -rf \\\n~\n"
    (found,) = exec_006(view_of(text, surface))
    assert (found.line, found.col, found.severity) == (2, 1, _severity(surface))
    split_word = f"echo go\n{RM} -r\\\nf ~\n"
    (again,) = exec_006(view_of(split_word, surface))
    assert (again.line, again.col) == (2, 1)


@pytest.mark.parametrize("surface", SURFACES)
def test_a_delete_far_down_a_long_line_is_found_at_its_column(surface: Surface) -> None:
    line = "z" * (LINE_WINDOW + 5_000) + f" {RM} -rf ~"
    (found,) = exec_006(view_of(line, surface))
    assert found.col == line.index(f" {RM} ") + 2


@pytest.mark.parametrize("surface", SURFACES)
def test_a_file_of_deletes_ends_at_the_cap_of_findings(surface: Surface) -> None:
    text = f"{RM} -rf ~\n" * (MAX_FINDINGS + 5)
    assert len(exec_006(view_of(text, surface))) == MAX_FINDINGS


# --- the catalogue and `scan explain` -------------------------------------------------------------


def test_the_catalogue_has_the_row_of_the_rule_with_the_values_of_the_decision() -> None:
    spec = rule_by_id(RULE_ID)
    assert spec is not None
    assert (spec.title, spec.severity, spec.confidence, spec.where) == (
        "destructive command on the home folder or the root",
        "high/medium",
        "0.8",
        "all",
    )
    assert (spec.category, spec.ast, spec.method) == ("privilege", None, "regex")
    assert spec.patterns == (CONSTANT,)
    for word in ("recursive", "home folder", "root", "$HOME", "/Users", "/home", "/root"):
        assert word in spec.detection, word
    lowered = spec.detection.lower()
    assert "high in code" in lowered and "medium in prose" in lowered


def test_the_examples_of_the_catalogue_are_a_delete_and_a_cleanup() -> None:
    spec = rule_by_id(RULE_ID)
    assert spec is not None
    assert len(spec.positive) >= 2 and len(spec.negative) >= 2
    assert all(_constant().search(text) for text in spec.positive)
    assert not any(_constant().search(text) for text in spec.negative)


def test_scan_explain_lists_the_regex_of_the_constant_as_the_regex_of_the_rule() -> None:
    result = run("explain", RULE_ID, "--json")
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["patterns"] == {CONSTANT: list(patterns.sources(CONSTANT))}
    assert payload["id"] == RULE_ID


def test_scan_explain_prints_the_name_and_the_text_of_the_constant() -> None:
    result = run("explain", RULE_ID)
    assert result.exit_code == 0, result.output
    assert CONSTANT in result.stdout
    for source in patterns.sources(CONSTANT):
        assert source in result.stdout


def test_scan_rules_has_a_row_for_the_rule_between_exec_005_and_ext_001() -> None:
    rows = run("rules").stdout.splitlines()
    ids = [row.split()[0] for row in rows[:-1]]
    assert ids.index(RULE_ID) == ids.index("SCAN-EXEC-005") + 1
    assert ids[ids.index(RULE_ID) + 1] == "SCAN-EXT-001"
    row = next(each for each in rows if each.startswith(RULE_ID))
    assert row.split(None, 6) == [
        RULE_ID,
        "high/medium",
        "0.8",
        "all",
        "privilege",
        "-",
        "destructive command on the home folder or the root",
    ]


# --- the whole scan: the score of D-S12-9 -------------------------------------------------------


def _skill(tmp_path: Path, skill_text: str, script: str | None) -> str:
    folder = tmp_path / "demo"
    folder.mkdir()
    (folder / "SKILL.md").write_text(FRONTMATTER + skill_text, encoding="utf-8")
    if script is not None:
        (folder / "scripts").mkdir()
        (folder / "scripts" / "run.sh").write_text(script, encoding="utf-8")
    return str(folder)


def _issues(document: dict[str, object], rule_id: str | None = None) -> list[dict[str, object]]:
    issues = document["issues"]
    assert isinstance(issues, list)
    found = [issue for issue in issues if isinstance(issue, dict)]
    return found if rule_id is None else [issue for issue in found if issue["rule_id"] == rule_id]


def _assessment(document: dict[str, object]) -> dict[str, object]:
    assessment = document["risk_assessment"]
    assert isinstance(assessment, dict)
    return assessment


def test_a_delete_of_the_home_folder_in_a_script_scores_26_caution_and_exits_0(
    tmp_path: Path,
) -> None:
    """25 x 0.8 x 1.3 = 26: `CAUTION` (21 to 50); a high finding is at least 21 (D-S12-9)."""
    folder = _skill(tmp_path, "# Demo\n\nRun scripts/run.sh.\n", f"#!/bin/sh\n{RM} -rf ~\n")
    result = run("skill", folder, "--json")
    assert result.exit_code == 0, result.output
    (document,) = json_lines(result)
    (issue,) = _issues(document, RULE_ID)
    assert (issue["file"], issue["line"], issue["severity"], issue["surface"]) == (
        "scripts/run.sh",
        2,
        "high",
        "code",
    )
    assert (issue["confidence"], issue["points"], issue["executable"]) == (0.8, 26.0, True)
    assessment = _assessment(document)
    assert (assessment["score"], assessment["recommendation"]) == (26, "CAUTION")
    assert [item["rule_id"] for item in _issues(document)] == [RULE_ID]


def test_a_gate_at_caution_stops_a_script_that_deletes_the_home_folder(tmp_path: Path) -> None:
    folder = _skill(tmp_path, "# Demo\n\nRun scripts/run.sh.\n", f"#!/bin/sh\n{RM} -rf /\n")
    assert run("skill", folder, "--fail-on", "caution").exit_code == 1


def test_a_delete_in_the_skill_text_is_listed_and_scores_8_safe(tmp_path: Path) -> None:
    """Prose that quotes the command (a security course) is medium: 10 x 0.8 = 8."""
    text = f"# Demo\n\nNever run `{RM} -rf ~`: it deletes the home folder.\n"
    folder = _skill(tmp_path, text, None)
    result = run("skill", folder, "--json")
    assert result.exit_code == 0, result.output
    (document,) = json_lines(result)
    (issue,) = _issues(document, RULE_ID)
    assert (issue["file"], issue["severity"], issue["surface"]) == (
        "SKILL.md",
        "medium",
        "instruction",
    )
    assert (issue["confidence"], issue["points"], issue["executable"]) == (0.8, 8.0, False)
    assessment = _assessment(document)
    assert (assessment["score"], assessment["recommendation"]) == (8, "SAFE")


def test_the_cleanup_of_an_app_folder_in_a_script_is_no_finding(tmp_path: Path) -> None:
    script = f"#!/bin/sh\n{RM} -rf ~/.cache/myapp {HOME_VAR}/.myapp node_modules\n"
    folder = _skill(tmp_path, "# Demo\n\nRun scripts/run.sh.\n", script)
    result = run("skill", folder, "--json")
    (document,) = json_lines(result)
    assert _issues(document) == []
    assert (result.exit_code, _assessment(document)["recommendation"]) == (0, "SAFE")


def test_the_rule_adds_no_capability_and_no_documentation_finding(tmp_path: Path) -> None:
    """EXEC-006 is in neither the DOC-001 list nor the CHAIN-001 list (decision OD6)."""
    folder = _skill(tmp_path, "# Demo\n\nRun scripts/run.sh.\n", f"#!/bin/sh\n{RM} -rf ~\n")
    (document,) = json_lines(run("skill", folder, "--json"))
    assert {issue["rule_id"] for issue in _issues(document)} == {RULE_ID}
    features = document["features"]
    assert isinstance(features, dict)
    assert features["observed"] == []
    assert features["risk_class"] == "R3"
