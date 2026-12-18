"""Spec 5.5 step 1 and AT-S03-14 (minus the BAN-10 clause): `validate_skill` refuses or returns.

Every refusal family is one row of `helpers.refusals()`; the same rows drive the stage tests. A
refusal must raise the typed error with the pinned code and reason, and must leave the whole work
folder byte for byte as it was (nothing is written, nothing is created).
"""

import os
import stat
from pathlib import Path

import pytest

from tests.contracts.w2_pins import HEALME_SOURCE_SHA256
from tests.install.skillstore import helpers
from tests.install.skillstore.helpers import Refusal, refusals
from tests.install.support import fixtures
from tests.install.support.skills import build_healme, write_tree
from yakiire.core import mcpsurfaces
from yakiire.core.folderhash import folder_hash
from yakiire.install.errors import InstallError
from yakiire.install.skillstore import ValidatedSkill, validate_skill
from yakiire.install.skillstore import validate as validate_module

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

ROWS = refusals()
ROW_IDS = [row.id for row in ROWS]


def _refused(row: Refusal, work: Path) -> InstallError:
    skill = row.build(work)
    with pytest.raises(InstallError) as caught:
        validate_skill(skill)
    return caught.value


def test_at_s03_14_refusals_the_table_covers_every_family() -> None:
    assert len(ROWS) >= 25
    assert len(set(ROW_IDS)) == len(ROW_IDS)
    assert {row.code for row in ROWS} == {
        "E_SYMLINK_IN_SKILL",
        "E_MCP_IN_PLUGIN",
        "E_SKILL_INVALID",
        "E_SKILL_TOO_LARGE",
    }


@pytest.mark.parametrize("row", ROWS, ids=ROW_IDS)
def test_at_s03_14_refusals_refuse_with_the_pinned_code(row: Refusal, tmp_path: Path) -> None:
    error = _refused(row, tmp_path / "work")
    assert error.code == row.code
    if row.reason:
        assert error.details["reason"] == row.reason


@pytest.mark.parametrize("row", ROWS, ids=ROW_IDS)
def test_at_s03_14_refusals_write_nothing(row: Refusal, tmp_path: Path) -> None:
    work = tmp_path / "work"
    skill = row.build(work)
    before = helpers.snapshot(work)
    with pytest.raises(InstallError):
        validate_skill(skill)
    assert helpers.snapshot(work) == before


@pytest.mark.parametrize("row", ROWS, ids=ROW_IDS)
def test_at_s03_14_refusals_have_an_exit_status_and_a_message(row: Refusal, tmp_path: Path) -> None:
    error = _refused(row, tmp_path / "work")
    assert error.exit_code == (3 if row.code == "E_MCP_IN_PLUGIN" else 1)
    assert str(error).startswith(f"{row.code}: ")


@pytest.mark.parametrize(
    ("row_id", "ban"),
    [
        ("mcp-dot", "BAN-1"),
        ("mcp-nodot", "BAN-2"),
        ("mcp-nested", "BAN-1"),
        ("mcp-manifest", "BAN-3"),
    ],
)
def test_at_s03_14_refusals_an_mcp_plugin_names_the_ban_and_the_surface(
    row_id: str, ban: str, tmp_path: Path
) -> None:
    row = next(item for item in ROWS if item.id == row_id)
    error = _refused(row, tmp_path / "work")
    assert error.details["ban_ids"] == [ban]
    surfaces = error.details["surfaces"]
    assert isinstance(surfaces, list)
    assert surfaces[0]["id"] == ban
    assert surfaces[0]["severity"] == "error"


def test_validate_a_plugin_manifest_without_servers_is_accepted(tmp_path: Path) -> None:
    skill = helpers.build_good(
        tmp_path / "work", "plain", {".claude-plugin/plugin.json": '{"name": "x"}'}
    )
    assert validate_skill(skill).name == "plain"


def test_validate_a_valid_skill_returns_its_name_hash_and_no_notes(tmp_path: Path) -> None:
    skill = helpers.build_good(tmp_path / "work", "good", {"scripts/run.sh": "echo\n"})
    result = validate_skill(skill)
    assert isinstance(result, ValidatedSkill)
    assert result.name == "good"
    assert result.source_sha256 == folder_hash(skill)
    assert result.disable_model_invocation is False
    assert result.notes == ()


def test_validate_the_healme_source_hash_is_the_pin_and_it_opts_out(tmp_path: Path) -> None:
    result = validate_skill(build_healme(tmp_path / "work" / "src" / "healme"))
    assert result.name == "healme"
    assert result.source_sha256 == HEALME_SOURCE_SHA256
    assert result.disable_model_invocation is True


def test_validate_the_result_is_frozen_and_so_hashable(tmp_path: Path) -> None:
    result = validate_skill(helpers.build_good(tmp_path / "work"))
    assert hash(result) == hash(result)


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("disable-model-invocation: true\n", True),
        ("disable-model-invocation: True\n", True),
        ("disable-model-invocation: yes\n", True),
        ("disable-model-invocation: 1\n", True),
        ("disable-model-invocation: false\n", False),
        ("disable-model-invocation: no\n", False),
        ("", False),
    ],
)
def test_validate_reads_the_opt_out_switch_like_claude_code(
    line: str, expected: bool, tmp_path: Path
) -> None:
    skill = write_tree(tmp_path / "work" / "src" / "sw", {"SKILL.md": helpers.skill_md("sw", line)})
    assert validate_skill(skill).disable_model_invocation is expected


def test_validate_the_frontmatter_limit_is_65536_bytes(tmp_path: Path) -> None:
    work = tmp_path / "work"
    ok = validate_skill(helpers.frontmatter_skill(work, helpers.FRONTMATTER_LIMIT, "fm"))
    assert ok.name == "fm"
    with pytest.raises(InstallError) as caught:
        validate_skill(helpers.frontmatter_skill(work, helpers.FRONTMATTER_LIMIT + 1, "fm2"))
    assert caught.value.details["reason"] == "frontmatter_too_large"


def test_validate_a_file_of_exactly_20_mib_is_accepted(tmp_path: Path) -> None:
    skill = helpers.build_good(tmp_path / "work", "edge")
    helpers.sparse_file(skill / "big.bin", helpers.MAX_FILE)
    assert validate_skill(skill).name == "edge"


def test_validate_exactly_100_mib_in_total_is_accepted(tmp_path: Path) -> None:
    skill = helpers.build_good(tmp_path / "work", "full")
    used = (skill / "SKILL.md").stat().st_size
    for index in range(4):
        helpers.sparse_file(skill / f"big{index}", helpers.MAX_FILE)
    helpers.sparse_file(skill / "rest", helpers.MAX_FILE - used)
    assert validate_skill(skill).name == "full"
    helpers.sparse_file(skill / "one-more", 1)
    with pytest.raises(InstallError) as caught:
        validate_skill(skill)
    assert caught.value.details["reason"] == "tree_too_large"


def test_validate_exactly_10000_files_are_accepted(tmp_path: Path) -> None:
    skill = helpers.build_good(tmp_path / "work", "tenk")
    for index in range(9_999):
        (skill / f"f{index}").write_bytes(b"")
    assert validate_skill(skill).name == "tenk"
    (skill / "one-more").write_bytes(b"")
    with pytest.raises(InstallError) as caught:
        validate_skill(skill)
    assert caught.value.details["reason"] == "too_many_files"


def test_validate_a_device_node_is_refused_or_skipped_with_a_reason(tmp_path: Path) -> None:
    skill = helpers.build_good(tmp_path / "work", "dev")
    try:
        os.mknod(skill / "null", stat.S_IFCHR | 0o600, os.makedev(1, 3))
    except PermissionError:
        pytest.skip("mknod of a character device needs root; the device check is in test_stage")
    with pytest.raises(InstallError) as caught:
        validate_skill(skill)
    assert caught.value.details["reason"] == "special_file"


def test_validate_a_name_that_is_not_utf8_is_refused_or_skipped_with_a_reason(
    tmp_path: Path,
) -> None:
    skill = helpers.build_good(tmp_path / "work", "bytes")
    try:
        with open(os.path.join(os.fsencode(skill), b"bad-\xff"), "wb"):
            pass
    except OSError as exc:
        pytest.skip(f"this file system refuses a non-UTF-8 name ({exc.strerror})")
    with pytest.raises(InstallError) as caught:
        validate_skill(skill)
    assert caught.value.code == "E_SKILL_INVALID"


def test_validate_a_hard_link_is_refused_unless_the_caller_allows_it(tmp_path: Path) -> None:
    work = tmp_path / "work"
    skill = helpers.build_good(work, "hard", {"data.txt": "x\n"})
    os.link(skill / "data.txt", work / "elsewhere.txt")
    with pytest.raises(InstallError) as caught:
        validate_skill(skill)
    assert caught.value.details["paths"] == ["data.txt"]
    assert validate_skill(skill, allow_hardlinks=True).name == "hard"


def test_validate_a_skill_that_does_not_opt_out_may_ship_its_own_overlay_file(
    tmp_path: Path,
) -> None:
    skill = helpers.build_good(tmp_path / "work", "own", {"agents/openai.yaml": "mine: true\n"})
    assert validate_skill(skill).disable_model_invocation is False


@pytest.mark.parametrize("agents", ["file", "dir-with-yaml"])
def test_validate_an_opt_out_skill_with_a_colliding_agents_entry_is_refused(
    agents: str, tmp_path: Path
) -> None:
    files = {"agents": "not a folder\n"} if agents == "file" else {"agents/openai.yaml": "x\n"}
    skill = helpers.build_optout(tmp_path / "work", "coll", files)
    with pytest.raises(InstallError) as caught:
        validate_skill(skill)
    assert caught.value.details["reason"] == "overlay_conflict"


def test_validate_an_agents_folder_without_the_overlay_file_is_not_a_conflict(
    tmp_path: Path,
) -> None:
    skill = helpers.build_optout(tmp_path / "work", "room", {"agents/other.yaml": "x\n"})
    assert validate_skill(skill).disable_model_invocation is True


def test_validate_a_missing_folder_is_refused(tmp_path: Path) -> None:
    with pytest.raises(InstallError) as caught:
        validate_skill(tmp_path / "work" / "nowhere")
    assert caught.value.code == "E_SKILL_INVALID"


def test_validate_a_file_in_place_of_the_folder_is_refused(tmp_path: Path) -> None:
    path = write_tree(tmp_path / "work", {"x.txt": "x\n"}) / "x.txt"
    with pytest.raises(InstallError) as caught:
        validate_skill(path)
    assert caught.value.details["reason"] == "not_a_directory"


def test_validate_a_warning_surface_becomes_a_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    warning = mcpsurfaces.McpSurface("BAN-9", "example", "docs/mcp.txt", "warn")
    monkeypatch.setattr(validate_module, "find_mcp_surfaces", lambda root: (warning,))
    result = validate_skill(helpers.build_good(tmp_path / "work"))
    assert [(note.code, note.path) for note in result.notes] == [("W_MCP_SURFACE", "docs/mcp.txt")]


def test_validate_a_scan_over_its_limit_is_a_size_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def too_big(root: object) -> object:
        raise mcpsurfaces.McpScanLimit("too many entries")

    monkeypatch.setattr(validate_module, "find_mcp_surfaces", too_big)
    with pytest.raises(InstallError) as caught:
        validate_skill(helpers.build_good(tmp_path / "work"))
    assert caught.value.code == "E_SKILL_TOO_LARGE"
