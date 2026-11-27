"""Which skills Claude Code has available: user folders and enabled plugins, minus what is off.

Measured on the real config (2026-11-27): 264 user skill folders (48 of them symlinks), 155
`skillOverrides` all valued "off" and keyed by folder name, 64 `enabledPlugins` (32 false), a
registry of 63 plugins with `installPath`; a skill's identity is its folder name (22 folders have a
different display name in their frontmatter).
"""

import json
import os
from pathlib import Path

import pytest

from tests.telemetry.inventory_helpers import CANARY, make_config, skill_folder
from yakiire.telemetry import inventory


def names(found: inventory.Inventory) -> list[str]:
    return sorted(skill.name for skill in found.available)


def origin(found: inventory.Inventory, name: str) -> str:
    return next(skill.origin for skill in found.available if skill.name == name)


# --- your own skills ------------------------------------------------------------------------------


def test_user_skill_folders_with_a_skill_file_are_available(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha", "beta"])
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha", "beta"]
    assert origin(found, "alpha") == "yours"


def test_a_folder_without_a_skill_file_and_a_plain_file_are_ignored(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    (config / "skills" / "empty-folder").mkdir()
    (config / "skills" / "notes.md").write_text("not a skill")
    assert names(inventory.read_inventory(config)) == ["alpha"]


def test_a_symlinked_skill_folder_is_available(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    target = skill_folder(tmp_path / "elsewhere", "linked-skill")
    (config / "skills" / "linked-skill").symlink_to(target, target_is_directory=True)
    assert names(inventory.read_inventory(config)) == ["alpha", "linked-skill"]


def test_the_folder_name_is_the_identity_not_the_display_name(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg")
    skill_folder(config / "skills", "agentdb-advanced", display_name="AgentDB Advanced Features")
    assert names(inventory.read_inventory(config)) == ["agentdb-advanced"]


def test_a_folder_name_that_cannot_be_a_skill_name_is_counted_not_listed(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    skill_folder(config / "skills", "has a space")
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha"] and found.unreadable == 1


# --- what is switched off -------------------------------------------------------------------------


def test_a_skill_switched_off_is_not_available_and_is_counted(tmp_path: Path) -> None:
    config = make_config(
        tmp_path / "cfg", user_skills=["alpha", "beta", "gamma"], overrides=["beta"]
    )
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha", "gamma"] and found.switched_off == 1


@pytest.mark.parametrize("value", ["on", True, None, 1, "", {"a": 1}])
def test_an_override_that_is_not_off_changes_nothing(tmp_path: Path, value: object) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"], overrides={"alpha": value})
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha"] and found.switched_off == 0


def test_an_override_for_a_skill_that_is_not_installed_is_not_counted(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"], overrides=["ghost"])
    assert inventory.read_inventory(config).switched_off == 0


# --- plugins --------------------------------------------------------------------------------------


def test_enabled_plugin_skills_are_named_plugin_colon_skill(tmp_path: Path) -> None:
    config = make_config(
        tmp_path / "cfg", plugins={"vercel@market": {"skills": ["deploy", "env"], "enabled": True}}
    )
    found = inventory.read_inventory(config)
    assert names(found) == ["vercel:deploy", "vercel:env"]
    assert origin(found, "vercel:deploy") == "vercel"


def test_disabled_plugin_skills_are_left_out_and_counted(tmp_path: Path) -> None:
    config = make_config(
        tmp_path / "cfg",
        user_skills=["alpha"],
        plugins={
            "live@m": {"skills": ["one"], "enabled": True},
            "dead@m": {"skills": ["two", "three"], "enabled": False},
        },
    )
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha", "live:one"]
    assert found.disabled_plugin_skills == 2


def test_a_plugin_missing_from_enabled_plugins_counts_as_enabled(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", plugins={"quiet@m": {"skills": ["x"], "enabled": None}})
    assert names(inventory.read_inventory(config)) == ["quiet:x"]


def test_a_plugin_skill_can_be_switched_off_by_its_full_name(tmp_path: Path) -> None:
    config = make_config(
        tmp_path / "cfg",
        plugins={"p@m": {"skills": ["a", "b"], "enabled": True}},
        overrides=["p:a"],
    )
    found = inventory.read_inventory(config)
    assert names(found) == ["p:b"] and found.switched_off == 1


def test_a_plugin_without_a_skills_folder_adds_nothing(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", plugins={"cmds@m": {"skills": [], "enabled": True}})
    assert inventory.read_inventory(config).available == ()


@pytest.mark.parametrize("value", ["false", "", 0, None, [], {"a": 1}])
def test_an_enabled_plugins_value_that_is_not_a_bool_is_ignored(
    tmp_path: Path, value: object
) -> None:
    """Only a real `false` turns a plugin off; a falsy non-bool must not."""
    config = make_config(tmp_path / "cfg", plugins={"p@m": {"skills": ["a"], "enabled": True}})
    (config / "settings.json").write_text(json.dumps({"enabledPlugins": {"p@m": value}}))
    assert names(inventory.read_inventory(config)) == ["p:a"]


# --- project skills and duplicates ----------------------------------------------------------------


def test_project_skill_directories_are_added_with_their_own_origin(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    project = tmp_path / "proj" / ".claude" / "skills"
    skill_folder(project, "local-only")
    found = inventory.read_inventory(config, [project])
    assert names(found) == ["alpha", "local-only"]
    assert origin(found, "local-only") == "project"


def test_the_same_name_in_two_places_is_listed_once_and_yours_wins(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["shared"])
    project = tmp_path / "proj" / "skills"
    skill_folder(project, "shared")
    found = inventory.read_inventory(config, [project])
    assert names(found) == ["shared"] and origin(found, "shared") == "yours"


# --- damaged or missing files ---------------------------------------------------------------------


@pytest.mark.parametrize("content", ["{not json", "[1, 2]", "5", ""])
def test_unreadable_settings_leave_everything_available_and_say_so(
    tmp_path: Path, content: str
) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha", "beta"], overrides=["beta"])
    (config / "settings.json").write_text(content)
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha", "beta"]
    assert found.settings_readable is False and found.switched_off == 0


def test_a_missing_settings_file_is_normal(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"], write_settings=False)
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha"] and found.settings_readable is True


def test_settings_keys_of_the_wrong_shape_are_ignored(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    (config / "settings.json").write_text(
        json.dumps({"skillOverrides": ["alpha"], "enabledPlugins": "yes"})
    )
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha"] and found.switched_off == 0


@pytest.mark.parametrize(
    "registry",
    [
        "{not json",
        "[]",
        '{"plugins": []}',
        '{"plugins": {"p@m": "text"}}',
        '{"plugins": {"p@m": [{}]}}',
    ],
)
def test_a_damaged_plugin_registry_is_counted_and_not_fatal(tmp_path: Path, registry: str) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    (config / "plugins").mkdir()
    (config / "plugins" / "installed_plugins.json").write_text(registry)
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha"]
    assert found.unreadable >= 1


def test_a_plugin_whose_folder_is_gone_is_not_fatal(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", plugins={"p@m": {"skills": ["a"], "enabled": True}})
    registry = json.loads((config / "plugins" / "installed_plugins.json").read_text())
    registry["plugins"]["p@m"][0]["installPath"] = str(tmp_path / "no-such-dir")
    (config / "plugins" / "installed_plugins.json").write_text(json.dumps(registry))
    assert inventory.read_inventory(config).available == ()


def test_a_missing_config_directory_reads_as_empty(tmp_path: Path) -> None:
    found = inventory.read_inventory(tmp_path / "nowhere")
    assert found.available == () and found.unreadable == 0


# --- privacy --------------------------------------------------------------------------------------


def test_nothing_from_settings_but_two_keys_is_kept(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"], overrides=["alpha"])
    found = inventory.read_inventory(config)
    assert CANARY not in repr(found)


def test_an_unreadable_settings_file_is_never_quoted(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    (config / "settings.json").write_text('{"token": "' + CANARY + '" this is not json')
    assert CANARY not in repr(inventory.read_inventory(config))


# --- where the config lives -----------------------------------------------------------------------


def test_the_config_directory_follows_claude_config_dir() -> None:
    assert inventory.default_config_dir({"CLAUDE_CONFIG_DIR": "/data/claude"}) == Path(
        "/data/claude"
    )


def test_the_default_config_directory_is_dot_claude_in_the_home() -> None:
    assert inventory.default_config_dir({}) == Path.home() / ".claude"


def test_projects_are_found_under_the_same_config_directory() -> None:
    from yakiire.telemetry import transcripts

    env = {"CLAUDE_CONFIG_DIR": "/data/claude"}
    assert transcripts.default_projects_dir(env) == inventory.default_config_dir(env) / "projects"


@pytest.mark.skipif(os.geteuid() == 0, reason="root can list a directory with mode 000")
def test_a_skills_folder_that_cannot_be_listed_is_counted(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    (config / "skills").chmod(0)
    try:
        found = inventory.read_inventory(config)
    finally:
        (config / "skills").chmod(0o755)
    assert found.available == () and found.unreadable == 1
