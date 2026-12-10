"""`yakiire lint check` and `yakiire-lint.toml`: the flags win, and `ignore` is for domain only.

The file supplies what the command line does not: `tier`, `targets` and `ignore`. A flag that is
given replaces the file's value (so `--ignore` replaces the whole `ignore` list). `ignore` is
honoured at tier domain only (D-S01-20): in the file it is dropped with a note at any other tier,
on the command line it is a usage error there. The file is found from the first path, or named
with `--config`; a bad file is a usage error.
"""

from pathlib import Path

import pytest

from tests.core.lint.cli_helpers import bad_colon, lint, out_lines
from tests.core.lint.jsonview import obj, parse, skills_of
from tests.support.trees import copy_fixture


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """`tmp/proj/plug-skill` (the fixture with three workflow warnings) with the working folder
    at `tmp`."""
    copy_fixture("skills/plug-skill", tmp_path / "proj" / "plug-skill")
    monkeypatch.chdir(tmp_path)
    return tmp_path / "proj"


def _config(folder: Path, text: str, name: str = "yakiire-lint.toml") -> Path:
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


def _rules_shown(stdout: str) -> list[str]:
    return [line.split()[2] for line in stdout.splitlines()[:-1]]


def test_the_tier_of_the_file_is_the_tier_of_the_run(project: Path) -> None:
    _config(project, 'tier = "core"\n')
    result = lint("check", "proj/plug-skill")
    assert out_lines(result)[-1] == (
        "1 skill, 0 errors, 3 warnings, 0 infos; blocking 3; gate FAIL (tier core)"
    )
    assert result.exit_code == 1


def test_the_tier_flag_beats_the_file(project: Path) -> None:
    _config(project, 'tier = "core"\n')
    result = lint("check", "proj/plug-skill", "--tier", "domain")
    assert out_lines(result)[-1].endswith("gate PASS (tier domain)")
    assert result.exit_code == 0


def test_the_targets_of_the_file_are_the_targets_of_the_run(project: Path) -> None:
    _config(project, 'targets = ["codex", "gemini"]\n')
    body = parse(lint("check", "proj/plug-skill", "--json").stdout)
    assert body["targets"] == ["codex", "gemini"]


def test_a_target_flag_replaces_the_targets_of_the_file(project: Path) -> None:
    _config(project, 'targets = ["codex", "gemini"]\n')
    body = parse(lint("check", "proj/plug-skill", "--target", "cursor", "--json").stdout)
    assert body["targets"] == ["cursor"]


def test_no_file_means_the_defaults(project: Path) -> None:
    body = parse(lint("check", "proj/plug-skill", "--json").stdout)
    assert body["targets"] == ["claude-code", "agent-skills"] and body["tier"] == "domain"


def test_the_ignore_list_of_the_file_is_honoured_at_tier_domain(project: Path) -> None:
    _config(project, 'ignore = ["SK-WF-002", "SK-WF-003"]\n')
    result = lint("check", "proj/plug-skill")
    assert _rules_shown(result.stdout) == ["SK-WF-001"]
    assert result.stderr == ""


def test_the_ignore_list_of_the_file_is_dropped_with_a_note_at_any_other_tier(
    project: Path,
) -> None:
    written = _config(project, 'tier = "core"\nignore = ["SK-WF-002"]\n')
    result = lint("check", "proj/plug-skill")
    assert _rules_shown(result.stdout) == ["SK-WF-003", "SK-WF-001", "SK-WF-002"]
    assert result.stderr.strip() == (
        f"note: {written}: ignore is honoured only at tier domain, so it is dropped at tier core"
    )
    assert result.exit_code == 1


def test_the_ignore_list_of_the_file_is_dropped_when_the_flag_sets_another_tier(
    project: Path,
) -> None:
    _config(project, 'ignore = ["SK-WF-002"]\n')
    result = lint("check", "proj/plug-skill", "--tier", "always-on")
    assert "SK-WF-002" in result.stdout
    assert "dropped at tier always-on" in result.stderr


def test_an_empty_ignore_list_in_the_file_gives_no_note(project: Path) -> None:
    _config(project, 'tier = "core"\nignore = []\n')
    assert lint("check", "proj/plug-skill").stderr == ""


def test_the_ignore_flag_replaces_the_ignore_list_of_the_file(project: Path) -> None:
    _config(project, 'ignore = ["SK-WF-002"]\n')
    result = lint("check", "proj/plug-skill", "--ignore", "SK-WF-003")
    assert _rules_shown(result.stdout) == ["SK-WF-001", "SK-WF-002"]


def test_the_ignore_flag_at_a_tier_that_is_not_domain_is_still_refused(project: Path) -> None:
    _config(project, 'tier = "core"\n')
    result = lint("check", "proj/plug-skill", "--ignore", "SK-WF-002")
    assert result.exit_code == 2
    assert result.stderr.strip() == "error: --ignore is allowed only at tier domain, not at core"


def test_a_file_in_a_parent_folder_is_found_from_the_path(project: Path, tmp_path: Path) -> None:
    _config(tmp_path, 'tier = "core"\n')
    assert lint("check", "proj/plug-skill").exit_code == 1


def test_only_the_first_path_picks_the_file(project: Path, tmp_path: Path) -> None:
    _config(project, 'tier = "core"\n')
    bad_colon(tmp_path / "other")
    result = lint("check", "other/bad-colon", "proj/plug-skill", "--json")
    assert parse(result.stdout)["tier"] == "domain"
    result = lint("check", "proj/plug-skill", "other/bad-colon", "--json")
    assert parse(result.stdout)["tier"] == "core"


def test_a_named_file_replaces_the_search(project: Path, tmp_path: Path) -> None:
    _config(project, 'tier = "core"\n')
    other = _config(tmp_path, 'tier = "always-on"\n', name="other.toml")
    body = parse(lint("check", "proj/plug-skill", "--config", str(other), "--json").stdout)
    assert body["tier"] == "always-on"


def test_a_named_file_that_is_missing_is_a_usage_error(project: Path) -> None:
    result = lint("check", "proj/plug-skill", "--config", "nowhere.toml")
    assert result.exit_code == 2
    assert result.stderr.startswith("error: cannot read the config file ")
    assert "nowhere.toml" in result.stderr and result.stdout == ""


def test_a_file_with_an_unknown_key_is_a_usage_error_that_names_the_file(project: Path) -> None:
    written = _config(project, 'select = ["SK-FM"]\n')
    result = lint("check", "proj/plug-skill")
    assert result.exit_code == 2
    assert result.stderr.strip() == (
        f"error: {written}: unknown key 'select'; the keys are targets, tier and ignore"
    )
    assert result.stdout == ""


@pytest.mark.parametrize(
    "line", ['tier = "weekly"', 'targets = ["nope"]', "ignore = 3", "tier = ", "[table]"]
)
def test_a_file_with_a_bad_value_or_bad_text_is_a_usage_error(project: Path, line: str) -> None:
    _config(project, line + "\n")
    result = lint("check", "proj/plug-skill")
    assert result.exit_code == 2 and result.stdout == ""
    assert result.stderr.startswith("error: ")


def test_a_file_that_names_an_unknown_rule_to_ignore_is_a_usage_error(project: Path) -> None:
    _config(project, 'ignore = ["SK-NOPE-001"]\n')
    result = lint("check", "proj/plug-skill")
    assert result.exit_code == 2
    assert "unknown rule id for --ignore: 'SK-NOPE-001'" in result.stderr


def test_a_file_that_names_an_error_rule_to_ignore_is_a_usage_error(project: Path) -> None:
    _config(project, 'ignore = ["SK-FM-001"]\n')
    result = lint("check", "proj/plug-skill")
    assert result.exit_code == 2
    assert "SK-FM-001 is an error rule and cannot be ignored" in result.stderr


def test_a_bad_file_is_refused_even_when_the_path_is_missing(project: Path) -> None:
    _config(project, 'tier = "weekly"\n')
    result = lint("check", "proj/nowhere")
    assert result.exit_code == 2
    assert result.stdout == ""


def test_the_settings_of_a_file_reach_the_json_report_of_each_result(project: Path) -> None:
    _config(project, 'tier = "core"\ntargets = ["claude-ai"]\n')
    body = parse(lint("check", "proj/plug-skill", "--json").stdout)
    assert body["tier"] == "core" and body["targets"] == ["claude-ai"]
    assert obj(skills_of(body)[0]["summary"])["gate"] == "fail"


def test_a_path_below_a_file_says_no_such_folder_and_not_a_config_error(
    project: Path,
) -> None:
    _config(project, 'tier = "core"\n')
    (project / "file.txt").write_text("x", encoding="utf-8")
    result = lint("check", "proj/file.txt/missing")
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr.strip() == "error: no such folder: proj/file.txt/missing"
