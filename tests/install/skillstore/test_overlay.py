"""AT-S03-16: the `agents/openai.yaml` overlay of an opted-out skill, and its collision rule.

The overlay is written iff SKILL.md has `disable-model-invocation: true`, with the same bytes
whichever agent the install is for (D-S03-9), so the installed hash is never the source hash. A
skill that ships its own `agents/openai.yaml` is refused as `overlay_conflict` (OD-S03-4 c).
"""

import inspect
import os
import stat
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.install.skillstore import helpers
from tests.install.support import fixtures
from tests.install.support.skills import OVERLAY_TEXT as SUPPORT_OVERLAY_TEXT
from tests.install.support.skills import build_healme, write_tree
from yakiire.install.errors import InstallError
from yakiire.install.skillstore import (
    OVERLAY_PATH,
    OVERLAY_TEXT,
    apply_overlay,
    overlay_conflict,
    stage_skill,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


def _stage(tmp_path: Path, files: dict[str, str] | None = None) -> Path:
    return write_tree(tmp_path / "stage", {"SKILL.md": "x\n", **(files or {})})


def test_at_s03_16_the_two_line_policy_file_is_pinned() -> None:
    assert OVERLAY_PATH == "agents/openai.yaml"
    assert OVERLAY_TEXT == "policy:\n  allow_implicit_invocation: false\n"
    assert OVERLAY_TEXT == SUPPORT_OVERLAY_TEXT


def test_overlay_without_the_flag_nothing_is_written(tmp_path: Path) -> None:
    stage = _stage(tmp_path)
    before = helpers.snapshot(stage)
    assert apply_overlay(stage, disable_model_invocation=False) is False
    assert helpers.snapshot(stage) == before


@pytest.mark.parametrize("mask", [0o000, 0o022, 0o077, 0o277])
def test_overlay_with_the_flag_the_file_and_its_folder_have_fixed_modes(
    mask: int, tmp_path: Path
) -> None:
    stage = _stage(tmp_path)
    previous = os.umask(mask)
    try:
        assert apply_overlay(stage, disable_model_invocation=True) is True
    finally:
        os.umask(previous)
    assert (stage / OVERLAY_PATH).read_bytes() == OVERLAY_TEXT.encode()
    assert stat.S_IMODE(os.lstat(stage / "agents").st_mode) == 0o755
    assert stat.S_IMODE(os.lstat(stage / OVERLAY_PATH).st_mode) == 0o644


def test_overlay_an_agents_folder_with_other_files_takes_the_overlay_beside_them(
    tmp_path: Path,
) -> None:
    stage = _stage(tmp_path, {"agents/other.yaml": "keep: true\n"})
    apply_overlay(stage, disable_model_invocation=True)
    assert (stage / "agents" / "other.yaml").read_text() == "keep: true\n"
    assert (stage / OVERLAY_PATH).read_text() == OVERLAY_TEXT


def _agents_file(stage: Path) -> None:
    (stage / "agents").write_text("not a folder\n")


def _agents_yaml(stage: Path) -> None:
    write_tree(stage, {OVERLAY_PATH: "mine: true\n"})


def _agents_link(stage: Path) -> None:
    (stage / "real-agents").mkdir()
    (stage / "agents").symlink_to("real-agents")


def _agents_dangling(stage: Path) -> None:
    (stage / "agents").symlink_to("nowhere")


def _agents_yaml_dangling(stage: Path) -> None:
    (stage / "agents").mkdir()
    (stage / OVERLAY_PATH).symlink_to("nowhere")


COLLISIONS = [_agents_file, _agents_yaml, _agents_link, _agents_dangling, _agents_yaml_dangling]
COLLISION_IDS = [fn.__name__.lstrip("_") for fn in COLLISIONS]


@pytest.mark.parametrize("make", COLLISIONS, ids=COLLISION_IDS)
def test_overlay_a_collision_is_refused_and_nothing_is_changed(
    make: Callable[[Path], None], tmp_path: Path
) -> None:
    stage = _stage(tmp_path)
    make(stage)
    before = helpers.snapshot(stage)
    with pytest.raises(InstallError) as caught:
        apply_overlay(stage, disable_model_invocation=True)
    assert (caught.value.code, caught.value.details["reason"]) == (
        "E_SKILL_INVALID",
        "overlay_conflict",
    )
    assert helpers.snapshot(stage) == before


@pytest.mark.parametrize("make", COLLISIONS, ids=COLLISION_IDS)
def test_overlay_without_the_flag_a_collision_is_not_an_error(
    make: Callable[[Path], None], tmp_path: Path
) -> None:
    stage = _stage(tmp_path)
    make(stage)
    before = helpers.snapshot(stage)
    assert apply_overlay(stage, disable_model_invocation=False) is False
    assert helpers.snapshot(stage) == before


@pytest.mark.parametrize("make", COLLISIONS, ids=COLLISION_IDS)
def test_overlay_the_collision_predicate_sees_what_the_overlay_would_overwrite(
    make: Callable[[Path], None], tmp_path: Path
) -> None:
    stage = _stage(tmp_path)
    assert overlay_conflict(stage) is False
    make(stage)
    assert overlay_conflict(stage) is True


def test_overlay_an_agents_folder_without_the_file_is_not_a_collision(tmp_path: Path) -> None:
    assert overlay_conflict(_stage(tmp_path, {"agents/other.yaml": "x\n"})) is False


def test_overlay_it_is_never_overwritten_by_a_second_application(tmp_path: Path) -> None:
    stage = _stage(tmp_path)
    apply_overlay(stage, disable_model_invocation=True)
    with pytest.raises(InstallError) as caught:
        apply_overlay(stage, disable_model_invocation=True)
    assert caught.value.details["reason"] == "overlay_conflict"


def test_overlay_the_function_takes_no_agent_so_every_install_gets_the_same_bytes() -> None:
    assert list(inspect.signature(apply_overlay).parameters) == [
        "stage_dir",
        "disable_model_invocation",
    ]


def test_at_s03_16_a_codex_first_and_an_opencode_only_install_are_identical(tmp_path: Path) -> None:
    results = []
    for label in ("codex-first", "opencode-only"):
        root = tmp_path / label
        src = build_healme(root / "src" / "healme")
        (root / "stage").mkdir()
        staged = stage_skill(src, root / "stage" / "healme")
        results.append((staged.roots, (staged.stage_dir / OVERLAY_PATH).read_bytes()))
    assert results[0] == results[1]
    assert results[0][0].installed_sha256 != results[0][0].source_sha256


@pytest.mark.parametrize(
    ("line", "written"),
    [
        ("disable-model-invocation: true\n", True),
        ("disable-model-invocation: yes\n", True),
        ("disable-model-invocation: false\n", False),
        ("", False),
    ],
)
def test_at_s03_16_the_overlay_is_written_iff_the_skill_opts_out(
    line: str, written: bool, tmp_path: Path
) -> None:
    src = write_tree(tmp_path / "work" / "src" / "sw", {"SKILL.md": helpers.skill_md("sw", line)})
    (tmp_path / "stage").mkdir()
    staged = stage_skill(src, tmp_path / "stage" / "sw")
    assert (staged.stage_dir / OVERLAY_PATH).exists() is written
    assert staged.roots.identity is not written


def test_at_s03_16_a_skill_with_its_own_overlay_file_is_refused(tmp_path: Path) -> None:
    src = helpers.build_optout(tmp_path / "work", "mine", {OVERLAY_PATH: "mine: true\n"})
    (tmp_path / "stage").mkdir()
    with pytest.raises(InstallError) as caught:
        stage_skill(src, tmp_path / "stage" / "mine")
    assert caught.value.details["reason"] == "overlay_conflict"
    assert list((tmp_path / "stage").iterdir()) == []
    assert (src / OVERLAY_PATH).read_text() == "mine: true\n"
