"""`yakiire-lint.toml` (S01 4.2, D-S01-20): found by walking up from the first path, or named.

The file is the author's own text, so it is read through `safeio` (no link, no pipe, a size cap,
strict UTF-8) and parsed by `tomllib`; a key the file may not have, a value of a wrong type and
text that is not TOML are a usage error (exit 2) that names the file. The nearest file wins and
a file named with `--config` replaces the search. Nothing here decides which wins between the
file and the command line: that is the command's job (`test_cli_check_config.py`).
"""

import dataclasses
import os
from pathlib import Path
from typing import Final

import pytest

from yakiire.core.lint.config import (
    CONFIG_FILE_NAME,
    MAX_CONFIG_BYTES,
    LintConfig,
    load_config,
)
from yakiire.core.skillfmt.errors import UsageError

SKILL: Final = "---\nname: demo\ndescription: Use when asked.\n---\n"


def _write(folder: Path, text: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / CONFIG_FILE_NAME
    path.write_text(text, encoding="utf-8")
    return path


def _load(first: Path, explicit: Path | None = None) -> LintConfig:
    found = load_config(first, explicit)
    assert found is not None
    return found


# --- finding the file ---------------------------------------------------------------------------


def test_the_file_name_is_the_one_of_the_spec() -> None:
    assert CONFIG_FILE_NAME == "yakiire-lint.toml"


def test_no_file_anywhere_up_the_tree_gives_none(tmp_path: Path) -> None:
    (tmp_path / "a" / "b").mkdir(parents=True)
    assert load_config(tmp_path / "a" / "b", None) is None


def test_the_file_in_the_folder_of_the_path_is_found(tmp_path: Path) -> None:
    written = _write(tmp_path / "repo", 'tier = "core"\n')
    found = _load(tmp_path / "repo")
    assert found.tier == "core"
    assert found.source == written


def test_the_search_walks_up_through_the_parents(tmp_path: Path) -> None:
    _write(tmp_path, 'tier = "always-on"\n')
    deep = tmp_path / "a" / "b" / "c"
    deep.mkdir(parents=True)
    assert _load(deep).tier == "always-on"


def test_the_nearest_file_wins(tmp_path: Path) -> None:
    _write(tmp_path, 'tier = "always-on"\n')
    _write(tmp_path / "a", 'tier = "core"\n')
    (tmp_path / "a" / "b").mkdir()
    assert _load(tmp_path / "a" / "b").tier == "core"
    assert _load(tmp_path / "a").tier == "core"
    assert _load(tmp_path).tier == "always-on"


def test_a_path_that_is_a_file_starts_the_search_in_its_folder(tmp_path: Path) -> None:
    _write(tmp_path / "skill", 'tier = "core"\n')
    skill_file = tmp_path / "skill" / "SKILL.md"
    skill_file.write_text(SKILL, encoding="utf-8")
    assert _load(skill_file).tier == "core"


def test_a_path_that_does_not_exist_still_starts_the_search_at_its_nearest_folder(
    tmp_path: Path,
) -> None:
    _write(tmp_path, 'tier = "core"\n')
    assert _load(tmp_path / "missing" / "deeper").tier == "core"


def test_a_relative_path_is_taken_from_the_working_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path / "repo", 'tier = "core"\n')
    monkeypatch.chdir(tmp_path / "repo")
    assert _load(Path("skills/x")).tier == "core"


def test_dots_in_the_path_are_folded_before_the_search(tmp_path: Path) -> None:
    _write(tmp_path / "a", 'tier = "core"\n')
    _write(tmp_path / "b", 'tier = "always-on"\n')
    (tmp_path / "a" / "x").mkdir()
    assert _load(tmp_path / "a" / "x" / ".." / ".." / "b").tier == "always-on"


def test_the_folder_of_the_path_itself_is_looked_at_before_its_parent(tmp_path: Path) -> None:
    _write(tmp_path / "a", 'tier = "core"\n')
    _write(tmp_path / "a" / "b", 'tier = "always-on"\n')
    assert _load(tmp_path / "a" / "b").tier == "always-on"


# --- the named file -----------------------------------------------------------------------------


def test_a_named_file_replaces_the_search(tmp_path: Path) -> None:
    _write(tmp_path / "repo", 'tier = "core"\n')
    other = tmp_path / "other.toml"
    other.write_text('tier = "always-on"\n', encoding="utf-8")
    found = _load(tmp_path / "repo", other)
    assert found.tier == "always-on" and found.source == other


def test_a_named_file_is_used_even_when_the_search_would_find_nothing(tmp_path: Path) -> None:
    other = tmp_path / "other.toml"
    other.write_text('targets = ["codex"]\n', encoding="utf-8")
    assert _load(tmp_path, other).targets == ("codex",)


def test_a_named_file_that_is_missing_is_a_usage_error_naming_it(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="nowhere.toml"):
        load_config(tmp_path, tmp_path / "nowhere.toml")


def test_a_named_folder_is_a_usage_error(tmp_path: Path) -> None:
    (tmp_path / "folder.toml").mkdir()
    with pytest.raises(UsageError, match="folder.toml"):
        load_config(tmp_path, tmp_path / "folder.toml")


def test_a_named_file_that_is_a_link_is_a_usage_error(tmp_path: Path) -> None:
    real = tmp_path / "real.toml"
    real.write_text('tier = "core"\n', encoding="utf-8")
    os.symlink(real, tmp_path / "link.toml")
    with pytest.raises(UsageError, match="link.toml"):
        load_config(tmp_path, tmp_path / "link.toml")


# --- the values ---------------------------------------------------------------------------------


def test_all_three_keys_are_read(tmp_path: Path) -> None:
    _write(
        tmp_path,
        'targets = ["claude-code", "codex"]\ntier = "domain"\nignore = ["SK-DESC-006"]\n',
    )
    found = _load(tmp_path)
    assert found.targets == ("claude-code", "codex")
    assert found.tier == "domain"
    assert found.ignore == ("SK-DESC-006",)


def test_an_empty_file_is_a_config_that_says_nothing(tmp_path: Path) -> None:
    _write(tmp_path, "")
    found = _load(tmp_path)
    assert (found.targets, found.tier, found.ignore) == (None, None, ())


def test_comments_and_blank_lines_are_fine(tmp_path: Path) -> None:
    _write(tmp_path, '# the gate\n\ntier = "core"  # reviewed skills\n')
    assert _load(tmp_path).tier == "core"


@pytest.mark.parametrize("tier", ["domain", "core", "always-on"])
def test_every_tier_is_accepted(tmp_path: Path, tier: str) -> None:
    _write(tmp_path, f'tier = "{tier}"\n')
    assert _load(tmp_path).tier == tier


@pytest.mark.parametrize(
    "target", ["claude-code", "agent-skills", "claude-ai", "codex", "gemini", "cursor", "opencode"]
)
def test_every_target_is_accepted(tmp_path: Path, target: str) -> None:
    _write(tmp_path, f'targets = ["{target}"]\n')
    assert _load(tmp_path).targets == (target,)


def test_a_repeated_target_is_kept_once_in_the_order_first_seen(tmp_path: Path) -> None:
    _write(tmp_path, 'targets = ["codex", "claude-code", "codex", "gemini", "claude-code"]\n')
    assert _load(tmp_path).targets == ("codex", "claude-code", "gemini")


def test_a_repeated_ignore_is_kept_once_in_the_order_first_seen(tmp_path: Path) -> None:
    _write(tmp_path, 'ignore = ["SK-B", "SK-A", "SK-B"]\n')
    assert _load(tmp_path).ignore == ("SK-B", "SK-A")


def test_no_ignore_key_means_an_empty_tuple(tmp_path: Path) -> None:
    _write(tmp_path, 'tier = "core"\n')
    assert _load(tmp_path).ignore == ()
    assert _load(tmp_path).targets is None


def test_an_empty_ignore_list_is_valid(tmp_path: Path) -> None:
    _write(tmp_path, "ignore = []\n")
    assert _load(tmp_path).ignore == ()


@pytest.mark.parametrize(
    "line",
    [
        'tier = "weekly"',
        "tier = 3",
        "tier = true",
        'tier = ["core"]',
        'tier = ""',
        'tier = "Core"',
    ],
)
def test_a_tier_that_is_not_one_of_the_three_is_a_usage_error(tmp_path: Path, line: str) -> None:
    _write(tmp_path, line + "\n")
    with pytest.raises(UsageError, match=r"tier must be one of domain, core, always-on"):
        load_config(tmp_path, None)


@pytest.mark.parametrize(
    "line",
    [
        'targets = "codex"',
        "targets = []",
        "targets = [1]",
        'targets = ["nope"]',
        'targets = ["codex", "nope"]',
        'targets = [["codex"]]',
        "targets = true",
        'targets = ["Codex"]',
    ],
)
def test_targets_that_are_not_a_list_of_known_targets_are_a_usage_error(
    tmp_path: Path, line: str
) -> None:
    _write(tmp_path, line + "\n")
    with pytest.raises(UsageError, match=r"targets must be a non-empty list of .*opencode"):
        load_config(tmp_path, None)


@pytest.mark.parametrize(
    "line",
    ['ignore = "SK-DESC-006"', "ignore = [1]", "ignore = [true]", 'ignore = [["SK-DESC-006"]]'],
)
def test_ignore_that_is_not_a_list_of_texts_is_a_usage_error(tmp_path: Path, line: str) -> None:
    _write(tmp_path, line + "\n")
    with pytest.raises(UsageError, match="ignore must be a list of rule ids"):
        load_config(tmp_path, None)


def test_an_unknown_key_is_a_usage_error_that_names_it_and_the_known_keys(tmp_path: Path) -> None:
    _write(tmp_path, 'tier = "core"\nselect = ["SK-FM"]\n')
    with pytest.raises(UsageError, match=r"unknown key 'select'.*targets, tier and ignore"):
        load_config(tmp_path, None)


def test_a_table_is_an_unknown_key(tmp_path: Path) -> None:
    _write(tmp_path, "[lint]\ntier = 'core'\n")
    with pytest.raises(UsageError, match="unknown key 'lint'"):
        load_config(tmp_path, None)


def test_the_name_of_an_unknown_key_is_shown_escaped(tmp_path: Path) -> None:
    _write(tmp_path, '"a\\u001b[2Jb" = 1\n')
    with pytest.raises(UsageError) as caught:
        load_config(tmp_path, None)
    assert "\x1b" not in str(caught.value)
    assert "a\\x1b[2Jb" in str(caught.value)


# --- text that cannot be used -----------------------------------------------------------------


def test_text_that_is_not_toml_is_a_usage_error_naming_the_file(tmp_path: Path) -> None:
    written = _write(tmp_path, "tier = \n")
    with pytest.raises(UsageError, match="not valid TOML") as caught:
        load_config(tmp_path, None)
    assert str(written) in str(caught.value)


def test_the_message_of_the_toml_error_is_shown_escaped(tmp_path: Path) -> None:
    _write(tmp_path, 'a = "x\x1b[2J"\n')
    with pytest.raises(UsageError) as caught:
        load_config(tmp_path, None)
    assert "\x1b" not in str(caught.value)


def test_a_file_over_the_size_cap_is_a_usage_error(tmp_path: Path) -> None:
    _write(tmp_path, "#" * MAX_CONFIG_BYTES + "\n")
    with pytest.raises(UsageError, match="larger than the size limit"):
        load_config(tmp_path, None)


def test_a_file_of_exactly_the_cap_is_read(tmp_path: Path) -> None:
    assert MAX_CONFIG_BYTES == 65_536
    prefix = 'tier = "core"\n# '
    filler = "x" * (MAX_CONFIG_BYTES - len(prefix) - 1)
    written = _write(tmp_path, prefix + filler + "\n")
    assert written.stat().st_size == MAX_CONFIG_BYTES
    assert _load(tmp_path).tier == "core"


def test_a_file_that_is_not_utf8_is_a_usage_error(tmp_path: Path) -> None:
    (tmp_path / CONFIG_FILE_NAME).write_bytes(b'tier = "core"\n# \xff\xfe\n')
    with pytest.raises(UsageError, match="not valid UTF-8"):
        load_config(tmp_path, None)


def test_a_file_with_a_nul_byte_is_a_usage_error(tmp_path: Path) -> None:
    (tmp_path / CONFIG_FILE_NAME).write_bytes(b'tier = "core"\n# \x00\n')
    with pytest.raises(UsageError, match="NUL|UTF-8"):
        load_config(tmp_path, None)


@pytest.mark.parametrize("closers", [0, 30_000])
def test_a_file_that_nests_a_value_thousands_of_levels_deep_is_a_usage_error(
    tmp_path: Path, closers: int
) -> None:
    written = _write(tmp_path, "a = " + "[" * 30_000 + "]" * closers + "\n")
    with pytest.raises(UsageError, match="the TOML is nested too deeply") as caught:
        load_config(tmp_path, None)
    assert str(written) in str(caught.value)


def test_a_config_file_that_is_a_link_is_a_usage_error_not_followed(tmp_path: Path) -> None:
    real = tmp_path / "elsewhere.toml"
    real.write_text('tier = "core"\n', encoding="utf-8")
    folder = tmp_path / "repo"
    folder.mkdir()
    os.symlink(real, folder / CONFIG_FILE_NAME)
    with pytest.raises(UsageError, match="symbolic link"):
        load_config(folder, None)


def test_a_folder_named_like_the_config_file_is_a_usage_error(tmp_path: Path) -> None:
    (tmp_path / CONFIG_FILE_NAME).mkdir()
    with pytest.raises(UsageError, match="not a regular file"):
        load_config(tmp_path, None)


def test_the_name_of_the_folder_in_an_error_is_shown_escaped(tmp_path: Path) -> None:
    folder = tmp_path / "evil\x1b[2J"
    _write(folder, "tier = \n")
    with pytest.raises(UsageError) as caught:
        load_config(folder, None)
    assert "\x1b" not in str(caught.value)
    assert "evil\\x1b[2J" in str(caught.value)


# --- the value ----------------------------------------------------------------------------------


def test_the_config_is_frozen_and_slotted() -> None:
    made = LintConfig(targets=("codex",), tier="core", ignore=("SK-A",))
    assert not hasattr(made, "__dict__")
    for name in ("targets", "tier", "ignore", "source"):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(made, name, None)


def test_a_config_made_by_hand_has_no_source_and_no_value_set() -> None:
    made = LintConfig()
    assert (made.targets, made.tier, made.ignore, made.source) == (None, None, (), None)


def test_the_message_of_the_toml_error_passes_through_printable_once(tmp_path: Path) -> None:
    """tomllib escapes the control character itself (`'\\x1b'`), so the text that comes out of
    `printable` has that backslash doubled: the proof that every message goes through it."""
    _write(tmp_path, 'a = "x\x1b[2J"\n')
    with pytest.raises(UsageError) as caught:
        load_config(tmp_path, None)
    assert "Illegal character '\\\\x1b' (at line 1, column 7)" in str(caught.value)
