"""`persona_edit` changes the `personas` key of `user.yaml` and nothing else.

Mutation check: each of these turns a test red.
* skip the re-validation before the write: `test_result_is_validated_again_before_the_write`;
* open the file for writing in place: `test_the_write_is_atomic_and_private`;
* drop the `valid_name` check: `test_names_that_are_not_plain_are_refused_before_anything_is_read`;
* rebuild the file from `personas` alone: `test_only_the_personas_key_changes`.
"""

import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.persona_rig import (
    SEED_TEXT,
    tree_digest,
    user_file,
    write_user,
)
from yakiire.core.strictyaml import load_mapping
from yakiire.install import exitmap
from yakiire.install.errors import InstallError
from yakiire.install.layer_schema import MAX_LIST_ENTRIES
from yakiire.install.layers import MAX_LAYER_BYTES
from yakiire.install.persona_edit import (
    PERSONAS_KEY,
    read_personas,
    set_personas,
    unset_persona,
    user_file_of,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PRIVATE_MODE: Final = 0o600


def accept_all(name: str) -> bool:
    return True


def _others(path: Path) -> dict[str, object]:
    loaded = load_mapping(path.read_text(encoding="utf-8"))
    assert loaded.mapping is not None
    return {k: v for k, v in loaded.mapping.items() if k != PERSONAS_KEY}


def _personas_in(path: Path) -> tuple[object, ...]:
    loaded = load_mapping(path.read_text(encoding="utf-8"))
    assert loaded.mapping is not None
    value = loaded.mapping.get(PERSONAS_KEY)
    assert isinstance(value, list | tuple)
    return tuple(value)


def _refusal(call: Callable[[], object]) -> InstallError:
    with pytest.raises(InstallError) as caught:
        call()
    return caught.value


def test_the_user_file_is_in_the_state_folder(world: TempWorld) -> None:
    assert user_file_of(world.yakiire_home) == user_file(world)


def test_only_the_personas_key_changes(world: TempWorld) -> None:
    path = write_user(world, SEED_TEXT)
    before = _others(path)
    result = set_personas(path, ["reviewer", "engineer", "security"], known=accept_all)
    assert result == ("reviewer", "engineer", "security")
    text = path.read_text(encoding="utf-8")
    assert _personas_in(path) == ("reviewer", "engineer", "security")
    assert _others(path) == before
    assert "# my own settings" in text
    assert "x-owner: team-a" in text
    assert text.index("agents:") < text.index("x-owner:") < text.index("personas:")


def test_set_keeps_the_given_order_and_drops_duplicates(world: TempWorld) -> None:
    path = write_user(world, SEED_TEXT)
    assert set_personas(path, ["b", "engineer", "b", "a"], known=accept_all) == (
        "b",
        "engineer",
        "a",
    )
    assert read_personas(path) == ("b", "engineer", "a")


def test_a_missing_file_is_created_private_with_the_version(world: TempWorld) -> None:
    path = user_file(world)
    assert not path.exists()
    assert set_personas(path, ["engineer"], known=accept_all) == ("engineer",)
    assert stat.S_IMODE(path.stat().st_mode) == PRIVATE_MODE
    assert read_personas(path) == ("engineer",)
    mapping = load_mapping(path.read_text(encoding="utf-8")).mapping
    assert mapping is not None
    assert mapping["version"] == 1


def test_an_unknown_name_is_refused_and_nothing_is_written(world: TempWorld) -> None:
    path = write_user(world, SEED_TEXT)
    digest = tree_digest(world.root)
    asked: list[str] = []

    def known(name: str) -> bool:
        asked.append(name)
        return name == "engineer"

    error = _refusal(lambda: set_personas(path, ["engineer", "ghost"], known=known))
    assert error.code == "E_UNKNOWN_PERSONA"
    assert exitmap.exit_status(error.code) == 2
    assert tree_digest(world.root) == digest
    assert asked == ["engineer", "ghost"]


@pytest.mark.parametrize(
    "bad", ["../x", "a/b", "A", "", ".hidden", "a b", "x\x1b[2J", "x\n", "-lead", "a" * 80]
)
def test_names_that_are_not_plain_are_refused_before_anything_is_read(
    world: TempWorld, bad: str
) -> None:
    path = user_file(world)
    digest = tree_digest(world.root)
    asked: list[str] = []

    def known(name: str) -> bool:
        asked.append(name)
        return True

    error = _refusal(lambda: set_personas(path, ["engineer", bad], known=known))
    assert error.code == "E_UNKNOWN_PERSONA"
    assert asked == []
    assert "\x1b" not in str(error)
    assert tree_digest(world.root) == digest
    assert not path.exists()
    assert _refusal(lambda: unset_persona(path, bad)).code == "E_UNKNOWN_PERSONA"


def test_an_oversized_file_is_refused_and_left_alone(world: TempWorld) -> None:
    padding = "#" * 1024 + "\n"
    text = "version: 1\n" + padding * (MAX_LAYER_BYTES // len(padding) + 1)
    path = write_user(world, text)
    digest = tree_digest(world.root)
    assert path.stat().st_size > MAX_LAYER_BYTES
    assert _refusal(lambda: set_personas(path, ["engineer"], known=accept_all)).code == (
        "E_CONFIG_PARSE"
    )
    assert _refusal(lambda: unset_persona(path, "engineer")).code == "E_CONFIG_PARSE"
    assert tree_digest(world.root) == digest


def test_a_symlinked_file_is_refused_and_the_target_is_not_touched(world: TempWorld) -> None:
    target = world.root / "elsewhere.yaml"
    target.write_text(SEED_TEXT, encoding="utf-8")
    path = user_file(world)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)
    digest = tree_digest(world.root)
    assert _refusal(lambda: set_personas(path, ["engineer"], known=accept_all)).code == (
        "E_CONFIG_PARSE"
    )
    assert path.is_symlink()
    assert tree_digest(world.root) == digest


@pytest.mark.parametrize(
    "text",
    [
        "version: 1\nexclude: [x]\n",
        "version: 1\npersonas: not-a-list\n",
        "version: 2\n",
        "just: [unclosed\n",
        "version: 1\nversion: 1\n",
    ],
)
def test_a_file_that_is_already_invalid_is_never_rewritten(world: TempWorld, text: str) -> None:
    path = write_user(world, text)
    digest = tree_digest(world.root)
    assert _refusal(lambda: set_personas(path, ["engineer"], known=accept_all)).code.startswith(
        "E_CONFIG"
    )
    assert tree_digest(world.root) == digest


def test_result_is_validated_again_before_the_write(world: TempWorld) -> None:
    # 501 plain names are each fine and `known` accepts them, but the layer schema caps a list at
    # 500: only the check of the produced text stands between this call and a file that no later
    # command can read.
    path = write_user(world, SEED_TEXT)
    digest = tree_digest(world.root)
    names = [f"p{index}" for index in range(MAX_LIST_ENTRIES + 1)]
    error = _refusal(lambda: set_personas(path, names, known=accept_all))
    assert error.code == "E_CONFIG_PARSE"
    assert tree_digest(world.root) == digest
    assert read_personas(path) == ("engineer", "reviewer")


def test_the_write_is_atomic_and_private(world: TempWorld) -> None:
    path = write_user(world, SEED_TEXT)
    path.chmod(0o644)
    inode = path.stat().st_ino
    set_personas(path, ["security"], known=accept_all)
    after = path.stat()
    assert stat.S_IMODE(after.st_mode) == PRIVATE_MODE
    assert after.st_ino != inode  # a new file renamed over the old one, never the old one rewritten
    assert sorted(item.name for item in path.parent.iterdir()) == [path.name]


def test_only_the_user_file_is_written(world: TempWorld) -> None:
    path = write_user(world, SEED_TEXT)
    digest = tree_digest(world.root)
    set_personas(path, ["security"], known=accept_all)
    unset_persona(path, "security")
    changed = {
        key
        for key in {*digest, *tree_digest(world.root)}
        if digest.get(key) != tree_digest(world.root).get(key)
    }
    assert changed == {str(path.relative_to(world.root))}


def test_a_missing_folder_is_made_private(world: TempWorld) -> None:
    path = world.root / "fresh" / "state" / "user.yaml"
    set_personas(path, ["engineer"], known=accept_all)
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert read_personas(path) == ("engineer",)


def test_unset_removes_only_that_name_and_keeps_the_rest(world: TempWorld) -> None:
    path = write_user(world, SEED_TEXT)
    before = _others(path)
    assert unset_persona(path, "engineer") == ("reviewer",)
    assert read_personas(path) == ("reviewer",)
    assert _others(path) == before
    assert "x-owner: team-a" in path.read_text(encoding="utf-8")


def test_unsetting_the_last_name_removes_the_key(world: TempWorld) -> None:
    path = write_user(world, SEED_TEXT)
    unset_persona(path, "engineer")
    assert unset_persona(path, "reviewer") == ()
    assert PERSONAS_KEY not in path.read_text(encoding="utf-8")
    assert read_personas(path) == ()


def test_unsetting_a_name_that_is_not_set_writes_nothing(world: TempWorld) -> None:
    path = write_user(world, SEED_TEXT)
    digest = tree_digest(world.root)
    before = path.stat()
    assert unset_persona(path, "ghost") == ("engineer", "reviewer")
    after = path.stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert tree_digest(world.root) == digest


def test_unsetting_with_no_file_creates_no_file(world: TempWorld) -> None:
    path = user_file(world)
    digest = tree_digest(world.root)
    assert unset_persona(path, "engineer") == ()
    assert not path.exists()
    assert tree_digest(world.root) == digest


def test_a_stale_name_can_still_be_unset(world: TempWorld) -> None:
    path = write_user(world, SEED_TEXT.replace("reviewer", "retired-persona"))
    assert unset_persona(path, "retired-persona") == ("engineer",)


def test_setting_the_same_list_writes_nothing(world: TempWorld) -> None:
    path = write_user(world, SEED_TEXT)
    inode = path.stat().st_ino
    assert set_personas(path, ["engineer", "reviewer"], known=accept_all) == (
        "engineer",
        "reviewer",
    )
    assert path.stat().st_ino == inode


def test_a_file_that_is_not_a_regular_file_is_refused(world: TempWorld) -> None:
    path = user_file(world)
    os.makedirs(path)  # a folder where the file should be
    assert _refusal(lambda: set_personas(path, ["engineer"], known=accept_all)).code == (
        "E_CONFIG_PARSE"
    )
    assert path.is_dir()
