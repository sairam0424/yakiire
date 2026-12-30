"""`lock.json` as the installer commands write it and `install --frozen` reads it, run as commands
over temp folders with a fake `claude` on the PATH."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator, Mapping
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from typer.testing import Result

from tests.wiring.support import build_world
from tests.wiring.test_apps import Cli, _log_arguments, _release, _write
from yakiire.core.folderhash import FolderHasher
from yakiire.install.apply import ApplyContext
from yakiire.install.apply_report import ApplyReport
from yakiire.install.seam import PlannedOp
from yakiire.wiring.apps import wired_apps

WAVE = "version: 1\nskills: [{name: wave}]\n"
GREET = "version: 1\nskills: [{name: greet}]\n"
AGENT = ("--agent", "claude-code")
EXTRAS = "version: 1\nplugins: [{name: extras}]\n"
LINKS = ("--mode", "skills-dir")  # a plugin installed as one link for each of its skills
REPOSITORY = Path(__file__).parents[2]


@pytest.fixture
def cli(tmp_path: Path) -> Iterator[Cli]:
    world = build_world(tmp_path)
    log = _log_arguments(world)
    with ExitStack() as resources:
        apps = wired_apps(world.ambient, resources=resources, start_sync=lambda request: None)
        found = Cli(world, log, apps)
        found.owner_settings()
        _release(found.state)
        yield found


def _project(cli: Cli, layer: str = WAVE) -> Path:
    """Make the working folder a repository whose own layer declares `layer`."""
    root = cli.world.work
    (root / ".git").mkdir()
    _write(root / ".yakiire" / "yakiire.yaml", layer)
    return root


def _declare(cli: Cli, layer: str) -> None:
    _write(cli.state / "user.yaml", layer)


def _install(cli: Cli, *args: str) -> Result:
    return cli.run(cli.apps.install, *AGENT, *args)


def _ok(result: Result) -> Result:
    assert result.exit_code == 0, result.output
    return result


def _refused(result: Result) -> None:
    assert result.exit_code == 5, result.output
    assert "lock.json does not match the plan" in result.output


def _document(path: Path) -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads(path.read_text("utf-8")))


def _entries(path: Path) -> Mapping[str, Mapping[str, Any]]:
    return {entry["name"]: entry for entry in _document(path)["entries"]}


def _tamper(path: Path, name: str) -> None:
    document = _document(path)
    for entry in document["entries"]:
        if entry["name"] == name:
            entry["sourceSha256"] = "0" * 64
    path.write_text(json.dumps(document), encoding="utf-8")


def _user_lock(cli: Cli) -> Path:
    return cli.state / "lock.json"


def _project_lock(cli: Cli) -> Path:
    return cli.world.work / ".yakiire" / "lock.json"


# --- the user scope -------------------------------------------------------------------------------


def test_an_install_records_both_hashes_in_the_user_lock_file(cli: Cli) -> None:
    _declare(cli, WAVE)

    _ok(_install(cli, "--yes"))

    folder = cli.skill_folder("wave")
    source = cli.state / "marketplaces/acme/releases/0123456789ab/plugins/extras/skills/wave"
    entry = _entries(_user_lock(cli))["wave"]
    assert entry["kind"] == "skill"
    assert entry["marketplace"] == "acme"
    assert entry["version"] == "1.0.0"
    assert entry["sourceSha256"] == FolderHasher().manifest(source).folder_hash
    installed = FolderHasher().manifest(folder).folder_hash
    assert entry["agents"] == {"claude-code": {"mode": "symlink", "installedSha256": installed}}
    assert _user_lock(cli).stat().st_mode & 0o777 == 0o600
    assert not _project_lock(cli).exists()


def test_frozen_passes_on_an_unchanged_setup_and_leaves_the_lock_file(cli: Cli) -> None:
    _declare(cli, WAVE)
    _ok(_install(cli, "--yes"))
    written = _user_lock(cli).read_bytes()
    before = _user_lock(cli).stat().st_mtime_ns

    _ok(_install(cli, "--frozen"))
    _ok(_install(cli, "--yes"))

    assert _user_lock(cli).read_bytes() == written
    assert _user_lock(cli).stat().st_mtime_ns == before


def test_frozen_fails_after_the_lock_file_is_changed(cli: Cli) -> None:
    _declare(cli, WAVE)
    _ok(_install(cli, "--yes"))
    _tamper(_user_lock(cli), "wave")
    changed = _user_lock(cli).read_bytes()

    _refused(_install(cli, "--frozen"))

    assert _user_lock(cli).read_bytes() == changed


def test_frozen_fails_after_the_declared_items_change(cli: Cli) -> None:
    _declare(cli, WAVE)
    _ok(_install(cli, "--yes"))
    _declare(cli, "version: 1\nskills: [{name: wave}, {name: greet}]\n")

    _refused(_install(cli, "--frozen"))

    assert list(_entries(_user_lock(cli))) == ["wave"]


def test_an_install_that_changes_nothing_writes_a_missing_lock_file(cli: Cli) -> None:
    _declare(cli, WAVE)
    _ok(_install(cli, "--yes"))
    _user_lock(cli).unlink()

    _ok(_install(cli, "--yes"))

    assert list(_entries(_user_lock(cli))) == ["wave"]
    _ok(_install(cli, "--frozen"))


def _files(root: Path) -> dict[str, bytes | str]:
    """Every file and link under `root`, with its content or its target."""
    return {
        found.relative_to(root).as_posix(): (
            os.readlink(found) if found.is_symlink() else found.read_bytes()
        )
        for found in root.rglob("*")
        if found.is_symlink() or found.is_file()
    }


def test_an_idle_project_install_writes_only_the_missing_project_lock_file(cli: Cli) -> None:
    root = _project(cli)
    _ok(_install(cli, "--yes"))
    _project_lock(cli).unlink()
    before = _files(root)

    _ok(_install(cli, "--yes"))

    after = _files(root)
    assert set(before) <= set(after)
    assert {name for name in after if after[name] != before.get(name)} == {".yakiire/lock.json"}


def test_a_dry_run_writes_no_lock_file(cli: Cli) -> None:
    _declare(cli, WAVE)

    _ok(_install(cli, "--dry-run"))

    assert not _user_lock(cli).exists()


def test_a_run_with_a_failed_item_writes_no_lock_file(cli: Cli) -> None:
    _declare(cli, "version: 1\nplugins: [{name: tools}]\nskills: [{name: wave}]\n")

    result = _install(cli, "--yes")

    assert result.exit_code == 4, result.output
    assert cli.skill_folder("wave").exists()
    assert not _user_lock(cli).exists()


def test_adding_and_removing_a_skill_keeps_the_lock_file_up_to_date(cli: Cli) -> None:
    _ok(cli.run(cli.apps.skill, "add", "greet", *AGENT, "--yes"))
    assert list(_entries(_user_lock(cli))) == ["greet"]

    _ok(cli.run(cli.apps.skill, "remove", "greet", *AGENT))

    assert _document(_user_lock(cli))["entries"] == []


def test_a_lock_file_that_cannot_be_read_is_refused_and_kept(cli: Cli) -> None:
    _declare(cli, WAVE)
    _write(_user_lock(cli), "not json")

    result = _install(cli, "--yes")

    assert result.exit_code != 0, result.output
    assert "lock.json is not valid JSON" in result.output
    assert _user_lock(cli).read_text("utf-8") == "not json"


# --- the project scope ----------------------------------------------------------------------------


def test_each_scope_is_recorded_in_its_own_lock_file(cli: Cli) -> None:
    _project(cli)
    _declare(cli, GREET)

    _ok(_install(cli, "--yes"))

    assert list(_entries(_project_lock(cli))) == ["wave"]
    assert list(_entries(_user_lock(cli))) == ["greet"]
    assert _project_lock(cli).stat().st_mode & 0o777 == 0o644
    assert list((cli.world.work / ".yakiire" / "tmp").glob("*lock.json")) == []


def test_frozen_in_a_project_checks_each_scope_against_its_lock_file(cli: Cli) -> None:
    _project(cli)
    _declare(cli, GREET)
    _ok(_install(cli, "--yes"))
    written = (_project_lock(cli).read_bytes(), _user_lock(cli).read_bytes())

    _ok(_install(cli, "--frozen"))

    assert (_project_lock(cli).read_bytes(), _user_lock(cli).read_bytes()) == written
    _tamper(_user_lock(cli), "greet")
    _refused(_install(cli, "--frozen"))
    _user_lock(cli).write_bytes(written[1])
    _tamper(_project_lock(cli), "wave")
    _refused(_install(cli, "--frozen"))


def test_a_run_for_the_user_scope_alone_leaves_the_project_lock_file(cli: Cli) -> None:
    _project(cli)
    _ok(_install(cli, "--yes"))
    written = _project_lock(cli).read_bytes()

    _ok(cli.run(cli.apps.skill, "add", "greet", *AGENT, "--yes"))

    assert _project_lock(cli).read_bytes() == written
    assert list(_entries(_user_lock(cli))) == ["greet"]


def test_folders_of_one_project_share_its_lock_file(cli: Cli) -> None:
    root = _project(cli)
    below = root / "below"
    _write(below / ".yakiire" / "yakiire.yaml", WAVE)

    _ok(_install(cli, "--yes", "--cwd", str(below)))
    _ok(_install(cli, "--frozen", "--cwd", str(below)))

    assert list(_entries(_project_lock(cli))) == ["wave"]
    assert not (below / ".yakiire" / "lock.json").exists()


def test_a_linked_project_lock_file_is_refused_and_its_target_kept(cli: Cli) -> None:
    _project(cli)
    target = cli.world.base / "elsewhere.json"
    target.write_text("untouched", encoding="utf-8")
    _project_lock(cli).symlink_to(target)

    result = _install(cli, "--yes")

    assert result.exit_code != 0, result.output
    assert target.read_text("utf-8") == "untouched"
    assert _project_lock(cli).is_symlink()


# --- what `--frozen` compares ---------------------------------------------------------------------


def _save(path: Path, document: Mapping[str, Any]) -> None:
    path.write_text(json.dumps(document), encoding="utf-8")


def test_frozen_checks_a_plugin_installed_as_skill_links_for_being_listed(cli: Cli) -> None:
    _declare(cli, EXTRAS)
    _ok(_install(cli, "--yes", *LINKS))
    _ok(_install(cli, "--frozen", *LINKS))
    _tamper(_user_lock(cli), "extras")
    changed = _user_lock(cli).read_bytes()

    _ok(_install(cli, "--frozen", *LINKS))
    _ok(_install(cli, "--yes", *LINKS))

    assert _user_lock(cli).read_bytes() == changed
    _save(_user_lock(cli), {**_document(_user_lock(cli)), "entries": []})
    _refused(_install(cli, "--frozen", *LINKS))


def test_frozen_fails_after_the_recorded_installed_hash_of_a_skill_changes(cli: Cli) -> None:
    _declare(cli, WAVE)
    _ok(_install(cli, "--yes"))
    document = _document(_user_lock(cli))
    document["entries"][0]["agents"]["claude-code"]["installedSha256"] = "0" * 64
    _save(_user_lock(cli), document)

    _refused(_install(cli, "--frozen"))


def test_frozen_passes_after_a_skill_is_no_longer_declared_and_not_pruned(cli: Cli) -> None:
    _declare(cli, "version: 1\nskills: [{name: wave}, {name: greet}]\n")
    _ok(_install(cli, "--yes"))
    _declare(cli, WAVE)

    _ok(_install(cli, "--frozen"))


def test_frozen_finds_a_user_item_that_only_the_project_lock_file_lists(cli: Cli) -> None:
    _project(cli)
    _declare(cli, GREET)
    _ok(_install(cli, "--yes"))
    mine, shared = _document(_user_lock(cli)), _document(_project_lock(cli))
    _save(_project_lock(cli), {**shared, "entries": shared["entries"] + mine["entries"]})
    _save(_user_lock(cli), {**mine, "entries": []})

    _ok(_install(cli, "--frozen"))


def _said(path: str) -> str:
    return " ".join((REPOSITORY / path).read_text("utf-8").split())


def test_the_documents_say_what_frozen_compares() -> None:
    readme = _said("README.md")
    for sentence in (
        "A file is rebuilt from what is installed on this machine, after a run in which no item "
        "failed; a run that changes nothing writes no lock file while the lock files agree with it "
        "in what `--frozen` compares, and `--dry-run` and the updates that `sync` applies do not "
        "rewrite them.",
        "`install --frozen` ends with `E_FROZEN_MISMATCH` (exit status 5) when the run would "
        "change something or an installed copy has drifted, or when `lock.json` does not list a "
        "planned item that the run does not skip, or records another source or installed hash "
        "for a skill.",
        "For a plugin installed as skill links, what it checks in `lock.json` is only that the "
        "plugin is listed.",
        "In a repository a project item is checked against the repository's file, and a user item "
        "against the state folder's file, or against the repository's when the state folder's "
        "file does not list it.",
    ):
        assert sentence in readme
    assert (
        "`install --frozen` passes on an unchanged setup and ends with `E_FROZEN_MISMATCH` when "
        "the run would change something or an installed copy has drifted, or when `lock.json` "
        "does not list a planned item that the run does not skip, or records another hash for a "
        "skill; for a plugin installed as skill links, what it checks in `lock.json` is only that "
        "the plugin is listed."
    ) in _said("CHANGELOG.md")
    module = _said("src/yakiire/install/lock_record.py")
    for sentence in (
        "and a user item against the state folder's, or against the repository's when the state "
        "folder's file does not list it.",
        "the updater of a sync (`require_live_row`) does not rewrite them. `--frozen` compares "
        "a skill by its hashes and not by its version, so it reports an update that changed the "
        "content of a skill; a plugin installed as skill links is checked for presence only, so "
        "a run of noops that the files confirm leaves its entry as it was.",
    ):
        assert sentence in module


# --- the background updater -----------------------------------------------------------------------


def test_an_apply_of_the_background_updater_writes_no_lock_file() -> None:
    from yakiire.install.lock_record import record_lock

    updater = SimpleNamespace(options=SimpleNamespace(require_live_row=True))

    op = cast("PlannedOp", SimpleNamespace(op="update", scope="user"))

    record_lock((op,), ApplyReport(), cast("ApplyContext", updater))  # nothing else is read
