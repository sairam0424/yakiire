"""The small decisions of `lint` commands, called directly (the command line tests go through them).

`settings_of` puts the flags and `yakiire-lint.toml` together (a given flag wins, a repeated value
counts once, the file's ignore list is for tier domain only), `database_path` picks the state
folder, `require_paths` refuses a path that could pass for an option, `os_reason` words a refusal
of the system, `skills_under` and `stage_entry` find and name the skills `lint stages` shows.
"""

import os
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.cli_helpers import bad_colon, good_skill
from tests.core.lint.helpers import write_files
from tests.core.lint.store_helpers import lint_report, skill_result
from yakiire.cli_common import OutputFormat
from yakiire.core.lint.commands import (
    CheckOptions,
    database_path,
    os_reason,
    require_paths,
    settings_of,
    skills_under,
    stage_entry,
    with_claude_facts,
)
from yakiire.core.lint.config import CONFIG_FILE_NAME, LintConfig
from yakiire.core.lint.engine import lint_paths
from yakiire.core.lint.models import DEFAULT_TARGETS, LintContext
from yakiire.core.skillfmt.constants import Target, Tier
from yakiire.core.skillfmt.errors import UsageError

NOTE: Final = "note: "


def _options(
    *,
    tier: Tier | None = None,
    targets: tuple[Target, ...] = (),
    ignore: tuple[str, ...] = (),
) -> CheckOptions:
    return CheckOptions(
        paths=(Path("x"),),
        tier=tier,
        targets=targets,
        select=(),
        ignore=ignore,
        fmt=OutputFormat.TEXT,
        output=None,
        fail_on="blocking",
        claude_validate=False,
        record=False,
        home=None,
        config=None,
        max_findings=200,
    )


# --- os_reason ---------------------------------------------------------------------------------


def test_the_reason_is_the_wording_of_the_system() -> None:
    assert os_reason(OSError(2, "No such file or directory")) == "No such file or directory"
    assert os_reason(FileNotFoundError(2, "gone")) == "gone"


def test_the_reason_is_shown_escaped() -> None:
    assert os_reason(OSError(5, "bad\x1b[2J\n")) == "bad\\x1b[2J\\n"
    assert os_reason(OSError(5, "ok \\ path")) == "ok \\\\ path"


@pytest.mark.parametrize(
    ("error", "name"),
    [
        (OSError(), "OSError"),
        (PermissionError(), "PermissionError"),
        (OSError(0, ""), "OSError"),
        (FileNotFoundError("only a text"), "FileNotFoundError"),
    ],
)
def test_without_words_of_its_own_the_reason_is_the_name_of_the_error(
    error: OSError, name: str
) -> None:
    assert os_reason(error) == name


# --- require_paths -----------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["-x", "--help", "-", "--", "-rf"])
def test_a_path_that_starts_with_a_hyphen_is_refused(name: str) -> None:
    with pytest.raises(UsageError) as caught:
        require_paths([Path("fine"), Path(name)])
    assert str(caught.value) == f"a path must not start with a hyphen: {name}"


@pytest.mark.parametrize("name", ["x-y", "a-", "dir/-x", "/abs/-x", "skills", "."])
def test_a_path_with_a_hyphen_elsewhere_is_fine(name: str) -> None:
    require_paths([Path(name)])


def test_a_dot_slash_spelling_is_folded_by_the_path_type_and_so_still_refused() -> None:
    """`Path("./-x")` is `-x`: a folder with such a name is given by an absolute path."""
    with pytest.raises(UsageError, match="must not start with a hyphen: -x"):
        require_paths([Path("./-x")])


def test_no_path_has_nothing_to_refuse() -> None:
    require_paths([])


def test_the_refused_name_is_shown_escaped() -> None:
    with pytest.raises(UsageError) as caught:
        require_paths([Path("-\x1b[2J")])
    assert str(caught.value) == "a path must not start with a hyphen: -\\x1b[2J"


# --- settings_of -------------------------------------------------------------------------------


def test_with_nothing_given_the_settings_are_the_defaults() -> None:
    settings = settings_of(_options(), None)
    assert (settings.tier, settings.targets, settings.ignore, settings.notes) == (
        "domain",
        DEFAULT_TARGETS,
        (),
        (),
    )


def test_a_config_that_says_nothing_changes_nothing() -> None:
    assert settings_of(_options(), LintConfig()) == settings_of(_options(), None)


def test_the_file_fills_what_the_flags_leave() -> None:
    config = LintConfig(targets=("codex",), tier="core", ignore=())
    settings = settings_of(_options(), config)
    assert (settings.tier, settings.targets) == ("core", ("codex",))


def test_a_flag_that_is_given_wins_over_the_file() -> None:
    config = LintConfig(targets=("codex",), tier="core")
    settings = settings_of(_options(tier="always-on", targets=("gemini",)), config)
    assert (settings.tier, settings.targets) == ("always-on", ("gemini",))


def test_the_domain_tier_flag_beats_a_file_that_says_core() -> None:
    assert settings_of(_options(tier="domain"), LintConfig(tier="core")).tier == "domain"


def test_a_repeated_target_counts_once_in_the_order_first_given() -> None:
    settings = settings_of(_options(targets=("codex", "gemini", "codex")), None)
    assert settings.targets == ("codex", "gemini")


def test_a_repeated_ignore_counts_once_in_the_order_first_given() -> None:
    settings = settings_of(_options(ignore=("SK-B", "SK-A", "SK-B")), None)
    assert settings.ignore == ("SK-B", "SK-A")


def test_the_ignore_flag_replaces_the_ignore_list_of_the_file() -> None:
    config = LintConfig(ignore=("SK-FILE",))
    assert settings_of(_options(ignore=("SK-FLAG",)), config).ignore == ("SK-FLAG",)


def test_the_ignore_list_of_the_file_is_kept_at_tier_domain() -> None:
    settings = settings_of(_options(), LintConfig(ignore=("SK-A", "SK-B")))
    assert settings.ignore == ("SK-A", "SK-B") and settings.notes == ()


@pytest.mark.parametrize("tier", ["core", "always-on"])
def test_the_ignore_list_of_the_file_is_dropped_with_a_note_at_any_other_tier(tier: Tier) -> None:
    config = LintConfig(tier="core", ignore=("SK-A",), source=Path("/work/yakiire-lint.toml"))
    settings = settings_of(_options(tier=tier), config)
    assert settings.ignore == ()
    assert settings.notes == (
        f"{NOTE}/work/yakiire-lint.toml: ignore is honoured only at tier domain, "
        f"so it is dropped at tier {tier}",
    )


def test_a_config_made_by_hand_names_the_file_by_its_usual_name() -> None:
    settings = settings_of(_options(tier="core"), LintConfig(ignore=("SK-A",)))
    assert settings.notes[0].startswith(f"{NOTE}{CONFIG_FILE_NAME}: ignore is honoured only")


def test_the_source_in_the_note_is_shown_escaped() -> None:
    config = LintConfig(ignore=("SK-A",), source=Path("/w/\x1b[2J/yakiire-lint.toml"))
    (note,) = settings_of(_options(tier="core"), config).notes
    assert note.startswith("note: /w/\\x1b[2J/yakiire-lint.toml: ")


def test_an_empty_ignore_list_in_the_file_makes_no_note() -> None:
    assert settings_of(_options(tier="core"), LintConfig(ignore=())).notes == ()


def test_a_flag_ignore_at_another_tier_is_kept_for_the_engine_to_refuse() -> None:
    settings = settings_of(_options(tier="core", ignore=("SK-A",)), LintConfig(ignore=("SK-B",)))
    assert settings.ignore == ("SK-A",) and settings.notes == ()


# --- database_path -----------------------------------------------------------------------------


@pytest.fixture
def home_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path / "h"))
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    return tmp_path / "h"


def test_the_flag_names_the_state_folder(home_env: Path, tmp_path: Path) -> None:
    assert database_path(tmp_path / "s") == tmp_path / "s" / "yakiire.db"


def test_without_a_flag_the_environment_then_the_home_folder_decide(
    home_env: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert database_path(None) == home_env / ".yakiire" / "yakiire.db"
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / "e"))
    assert database_path(None) == tmp_path / "e" / "yakiire.db"


def test_a_tilde_in_the_flag_is_the_home_folder(home_env: Path) -> None:
    assert database_path(Path("~/state")) == home_env / "state" / "yakiire.db"


@pytest.mark.parametrize(
    ("given", "shown"), [("state", "state"), ("./state", "state"), ("../state", "../state")]
)
def test_a_relative_home_is_refused(home_env: Path, given: str, shown: str) -> None:
    with pytest.raises(UsageError) as caught:
        database_path(Path(given))
    assert str(caught.value) == f"--home must be an absolute path, got '{shown}'"


def test_a_home_that_cannot_be_expanded_is_refused(home_env: Path) -> None:
    with pytest.raises(UsageError, match=r"--home cannot be expanded: ~no-such-user-yk/x"):
        database_path(Path("~no-such-user-yk/x"))


def test_the_home_in_a_message_is_shown_escaped(home_env: Path) -> None:
    with pytest.raises(UsageError) as caught:
        database_path(Path("a\x1b[2J"))
    assert str(caught.value) == "--home must be an absolute path, got 'a\\x1b[2J'"


# --- the claude facts --------------------------------------------------------------------------


def test_without_the_flag_the_report_is_returned_as_it_is() -> None:
    report = lint_report(skill_result())
    returned, notes = with_claude_facts(report, False)
    assert returned is report and notes == ()


def test_with_the_flag_and_no_plugin_root_the_report_is_returned_as_it_is() -> None:
    report = lint_report(skill_result(scope="skill"))
    returned, notes = with_claude_facts(report, True)
    assert returned is report
    assert len(notes) == 1 and notes[0].startswith("note: --claude-validate checks plugin roots")


# --- finding and naming skills -----------------------------------------------------------------


def test_a_link_to_a_skill_folder_is_listed_once_under_the_first_spelling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good_skill(tmp_path / "real", "demo")
    os.symlink(tmp_path / "real" / "demo", tmp_path / "alias")
    monkeypatch.chdir(tmp_path)
    refs, notes = skills_under([Path("real/demo"), Path("alias")])
    assert [ref.display for ref in refs] == ["alias"] and notes == ()


def test_the_skills_of_two_paths_are_in_display_order(tmp_path: Path) -> None:
    good_skill(tmp_path, "b-skill")
    good_skill(tmp_path, "a-skill")
    refs, _ = skills_under([tmp_path / "b-skill", tmp_path / "a-skill"])
    assert [ref.path.name for ref in refs] == ["a-skill", "b-skill"]


def test_the_notes_of_discovery_come_back_once_each(tmp_path: Path) -> None:
    files = {f"s{n:03d}/SKILL.md": "---\nname: x\ndescription: d\n---\n" for n in range(501)}
    write_files(tmp_path / "skills", files)
    refs, notes = skills_under([tmp_path / "skills", tmp_path / "skills"])
    assert len(refs) == 500
    assert len(notes) == 1 and "more than 500 skills" in notes[0]


@pytest.mark.parametrize(
    ("front", "expected"),
    [
        ("name: shown\ndescription: Use when asked.", "shown"),
        ("name: ' '\ndescription: Use when asked.", "demo"),
        ("name: '\t'\ndescription: Use when asked.", "demo"),
        ("name: ''\ndescription: Use when asked.", "demo"),
        ("name: 3\ndescription: Use when asked.", "demo"),
        ("name: [a]\ndescription: Use when asked.", "demo"),
        ("description: Use when asked.", "demo"),
        ("name: [", "demo"),
    ],
)
def test_the_name_of_a_stage_entry_is_the_name_the_lint_report_shows(
    tmp_path: Path, front: str, expected: str
) -> None:
    write_files(tmp_path / "demo", {"SKILL.md": f"---\n{front}\n---\n\nbody\n"})
    (ref,) = skills_under([tmp_path / "demo"])[0]
    assert stage_entry(ref).name == expected
    report = lint_paths([tmp_path / "demo"], LintContext(cwd=tmp_path, select=("SK-LAY-001",)))
    assert report.skills[0].name == expected


def test_a_stage_entry_has_the_shown_path_and_the_stages_of_the_skill(tmp_path: Path) -> None:
    bad_colon(tmp_path)
    (ref,) = skills_under([tmp_path / "bad-colon"])[0]
    entry = stage_entry(ref)
    assert entry.path == ref.display and entry.stages.stage1 is None


def test_a_home_with_a_control_code_that_cannot_be_expanded_is_shown_escaped(
    home_env: Path,
) -> None:
    with pytest.raises(UsageError) as caught:
        database_path(Path("~no-such-user-yk\x1b[2J/x"))
    assert str(caught.value) == "--home cannot be expanded: ~no-such-user-yk\\x1b[2J/x"
