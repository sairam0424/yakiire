"""Which skills Claude Code has available: user folders and enabled plugins, minus what is off.

Measured on the real config (2026-11-27): 264 user skill folders (48 of them symlinks), 155
`skillOverrides` all valued "off" and keyed by folder name, 64 `enabledPlugins` (32 false), a
registry of 63 plugins with `installPath`; a skill's identity is its folder name (22 folders have a
different display name in their frontmatter).
"""

import json
import os
import signal
from collections.abc import Iterator
from contextlib import contextmanager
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


# --- review findings: odd paths, pipes and huge files ---------------------------------------------


class Hung(Exception):
    """Not an OSError on purpose: the code under test catches OSError and would hide it."""


@contextmanager
def within(seconds: int) -> Iterator[None]:
    """Fail the test instead of hanging it: a named pipe must never block the command."""

    def too_slow(signum: int, frame: object) -> None:
        raise Hung(f"still running after {seconds} s")

    previous = signal.signal(signal.SIGALRM, too_slow)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def set_install_path(config: Path, value: str) -> None:
    registry = json.loads((config / "plugins" / "installed_plugins.json").read_text())
    registry["plugins"]["p@m"][0]["installPath"] = value
    (config / "plugins" / "installed_plugins.json").write_text(json.dumps(registry))


@pytest.mark.parametrize("value", ["/tmp/x\u0000y", "/tmp/x\ud800y"])
def test_an_install_path_that_cannot_be_a_path_is_counted_not_a_crash(
    tmp_path: Path, value: str
) -> None:
    config = make_config(
        tmp_path / "cfg", user_skills=["alpha"], plugins={"p@m": {"skills": ["a"], "enabled": True}}
    )
    set_install_path(config, value)
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha"] and found.unreadable == 1


@pytest.mark.parametrize("name", ["settings.json", "plugins/installed_plugins.json"])
def test_a_named_pipe_in_place_of_a_config_file_does_not_hang_the_command(
    tmp_path: Path, name: str
) -> None:
    config = make_config(
        tmp_path / "cfg", user_skills=["alpha"], plugins={"p@m": {"skills": ["a"], "enabled": True}}
    )
    target = config / name
    target.unlink()
    os.mkfifo(target)
    with within(10):
        found = inventory.read_inventory(config)
    assert "alpha" in names(found)
    assert found.settings_readable is (name != "settings.json")
    assert found.unreadable == (1 if name != "settings.json" else 0)


def test_a_directory_named_like_a_config_file_is_unreadable_not_fatal(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"], write_settings=False)
    (config / "settings.json").mkdir()
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha"] and found.settings_readable is False


@pytest.mark.parametrize("name", ["settings.json", "plugins/installed_plugins.json"])
def test_a_config_file_over_the_size_cap_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    config = make_config(
        tmp_path / "cfg", user_skills=["alpha"], plugins={"p@m": {"skills": ["a"], "enabled": True}}
    )
    monkeypatch.setattr(inventory, "MAX_CONFIG_BYTES", 40)
    found = inventory.read_inventory(config)
    assert found.settings_readable is False  # the real settings file is over 40 bytes
    assert found.unreadable >= 1 and "p:a" not in names(found)


def test_a_symlinked_settings_file_is_still_read(tmp_path: Path) -> None:
    """Dotfile managers link settings.json: refusing symlinks here would hide real overrides."""
    config = make_config(tmp_path / "cfg", user_skills=["alpha", "beta"], overrides=["beta"])
    real = tmp_path / "dotfiles" / "settings.json"
    real.parent.mkdir()
    (config / "settings.json").rename(real)
    (config / "settings.json").symlink_to(real)
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha"] and found.settings_readable is True


# --- review findings: a plugin registry entry per scope or version --------------------------------


def add_second_entry(config: Path, install: Path) -> None:
    registry = json.loads((config / "plugins" / "installed_plugins.json").read_text())
    registry["plugins"]["p@m"].append(
        {"installPath": str(install), "version": "2", "scope": "project"}
    )
    (config / "plugins" / "installed_plugins.json").write_text(json.dumps(registry))


def test_a_stale_first_registry_entry_does_not_hide_the_skills_of_the_second(
    tmp_path: Path,
) -> None:
    config = make_config(tmp_path / "cfg", plugins={"p@m": {"skills": ["a"], "enabled": True}})
    live = tmp_path / "live-install"
    skill_folder(live / "skills", "b")
    set_install_path(config, str(tmp_path / "deleted-install"))
    add_second_entry(config, live)
    assert names(inventory.read_inventory(config)) == ["p:b"]


def test_every_registry_entry_adds_its_skills_once(tmp_path: Path) -> None:
    config = make_config(
        tmp_path / "cfg", plugins={"p@m": {"skills": ["a", "shared"], "enabled": True}}
    )
    newer = tmp_path / "newer-install"
    skill_folder(newer / "skills", "shared")
    skill_folder(newer / "skills", "b")
    add_second_entry(config, newer)
    assert names(inventory.read_inventory(config)) == ["p:a", "p:b", "p:shared"]


def test_the_same_install_path_listed_twice_is_read_once(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", plugins={"p@m": {"skills": ["a"], "enabled": True}})
    registry = json.loads((config / "plugins" / "installed_plugins.json").read_text())
    add_second_entry(config, Path(registry["plugins"]["p@m"][0]["installPath"]))
    found = inventory.read_inventory(config)
    assert names(found) == ["p:a"] and found.unreadable == 0


def test_a_plugin_with_no_usable_install_directory_is_counted(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", plugins={"p@m": {"skills": ["a"], "enabled": True}})
    set_install_path(config, str(tmp_path / "gone"))
    found = inventory.read_inventory(config)
    assert found.available == () and found.unreadable == 1


def test_a_plugin_that_ships_commands_only_is_not_an_error(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", plugins={"cmds@m": {"skills": [], "enabled": True}})
    found = inventory.read_inventory(config)
    assert found.available == () and found.unreadable == 0


# --- review findings: --skills-dir that holds nothing ---------------------------------------------


def test_a_project_directory_with_no_skills_is_reported(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    typo = tmp_path / "proj" / ".claude" / "skils"  # a typo: the folder does not exist
    real = tmp_path / "real" / "skills"
    skill_folder(real, "x")
    found = inventory.read_inventory(config, [typo, real])
    assert found.empty_project_dirs == (str(typo),)


# --- review findings: inventory behaviours that had no test ---------------------------------------


def test_a_switched_off_name_present_in_two_places_is_counted_once(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["dup"], overrides=["dup"])
    project = tmp_path / "proj" / "skills"
    skill_folder(project, "dup")
    found = inventory.read_inventory(config, [project])
    assert found.available == () and found.switched_off == 1


def test_unreadable_names_are_counted_in_project_folders_too(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg")
    project = tmp_path / "proj" / "skills"
    skill_folder(project, "has a space")
    assert inventory.read_inventory(config, [project]).unreadable == 1


def test_unreadable_names_are_counted_in_plugin_skill_folders_too(tmp_path: Path) -> None:
    config = make_config(
        tmp_path / "cfg", plugins={"p@m": {"skills": ["good", "bad name"], "enabled": True}}
    )
    found = inventory.read_inventory(config)
    assert names(found) == ["p:good"] and found.unreadable == 1


def test_deeply_nested_config_files_are_unreadable_not_a_crash(tmp_path: Path) -> None:
    config = make_config(
        tmp_path / "cfg", user_skills=["alpha"], plugins={"p@m": {"skills": ["a"], "enabled": True}}
    )
    deep = "[" * 200_000 + "]" * 200_000
    (config / "settings.json").write_text(deep)
    (config / "plugins" / "installed_plugins.json").write_text(deep)
    found = inventory.read_inventory(config)
    assert names(found) == ["alpha"] and found.settings_readable is False and found.unreadable == 1


def test_an_empty_install_path_is_refused_not_read_from_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = make_config(tmp_path / "cfg", plugins={"p@m": {"skills": ["a"], "enabled": True}})
    decoy = tmp_path / "cwd"
    skill_folder(decoy / "skills", "from-the-working-directory")
    set_install_path(config, "")
    monkeypatch.chdir(decoy)
    found = inventory.read_inventory(config)
    assert found.available == () and found.unreadable == 1


def test_a_plugin_key_that_cannot_be_a_name_is_refused(tmp_path: Path) -> None:
    config = make_config(
        tmp_path / "cfg", plugins={"bad name@m": {"skills": ["a"], "enabled": True}}
    )
    found = inventory.read_inventory(config)
    assert found.available == () and found.unreadable == 1


def test_an_empty_claude_config_dir_falls_back_to_the_default() -> None:
    assert inventory.default_config_dir({"CLAUDE_CONFIG_DIR": ""}) == Path.home() / ".claude"
