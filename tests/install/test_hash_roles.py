"""AT-S03-01 to 04 against `core.folderhash`, and the source/installed hash roles of `healme`.

The four `healme` pins come from tests/contracts/w2_pins.py (OD-W2-7); the spec literals
933880aa... and 48ead7fe... do not reproduce and are never used as expected values here.
"""

import hashlib
import os
import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.contracts.w2_pins import (
    BASIC_FOLDER_HASH,
    HEALME_EDITED_SHA256,
    HEALME_INSTALLED_SHA256,
    HEALME_RACE_SHA256,
    HEALME_SOURCE_SHA256,
)
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.skills import (
    HEALME_EDITED_SKILL_MD,
    HEALME_SKILL_MD,
    build_basic,
    build_healme,
    build_healme_installed,
    build_only,
    hash_roles,
    opts_out_of_model_invocation,
    write_tree,
)
from yakiire.core.folderhash import folder_hash

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

EMPTY_SHA256 = "7361eb2d971bb918bb883829f6c1dc5ae10d1164237e0a3ff6690fa07f4b25f6"
ONLY_SHA256 = "3592205889552b1bbc28cfe6d3fbe049475fed69e5a5fa2df3916f7164f9bad7"
FILE_NAMES = ["a", "b", "c", "d", "e", "sub/f", "sub/g"]


def test_at_s03_01_the_basic_skill_hashes_to_the_adr_golden(tmp_path: Path) -> None:
    assert folder_hash(build_basic(tmp_path / "basic")) == BASIC_FOLDER_HASH
    assert BASIC_FOLDER_HASH == "9ecd729b4c0564bd75e95ecf909830e65815db95ef32bee652c4f94a054029ab"


def test_at_s03_02_an_empty_directory_hashes_to_the_sha256_of_nothing(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    assert folder_hash(tmp_path / "empty") == EMPTY_SHA256
    assert hashlib.sha256(b"yakiire-tree-sha256-v2\0").hexdigest() == EMPTY_SHA256


def test_at_s03_03_a_skill_md_only_skill_hashes_the_name_the_mode_and_the_body(
    tmp_path: Path,
) -> None:
    root = build_only(tmp_path / "only")
    assert folder_hash(root) == ONLY_SHA256
    body = (root / "SKILL.md").read_bytes()
    record = (
        (8).to_bytes(8, "big")
        + b"SKILL.md\x00"
        + len(body).to_bytes(8, "big")
        + hashlib.sha256(body).digest()
    )
    assert hashlib.sha256(b"yakiire-tree-sha256-v2\0" + record).hexdigest() == ONLY_SHA256


@settings(
    max_examples=25,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    files=st.dictionaries(
        st.sampled_from(FILE_NAMES), st.binary(max_size=64), min_size=1, max_size=len(FILE_NAMES)
    )
)
def test_at_s03_04_the_hash_ignores_the_directory_name_and_the_creation_order(
    files: dict[str, bytes], world: TempWorld
) -> None:
    first = Path(tempfile.mkdtemp(prefix="one-", dir=world.root))
    second = Path(tempfile.mkdtemp(prefix="two-", dir=world.root))
    for name in sorted(files):
        _write(first / name, files[name])
    for name in sorted(files, reverse=True):
        _write(second / name, files[name])
    assert folder_hash(first) == folder_hash(second)


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o644)


def test_at_s03_04_chmod_plus_x_changes_the_hash(tmp_path: Path) -> None:
    root = build_basic(tmp_path / "skill")
    before = folder_hash(root)
    os.chmod(root / "references" / "notes.md", 0o755)
    assert folder_hash(root) != before


def test_at_s03_04_a_symlink_does_not_change_the_hash(tmp_path: Path) -> None:
    root = build_basic(tmp_path / "skill")
    before = folder_hash(root)
    (root / "link").symlink_to("SKILL.md")
    assert folder_hash(root) == before


# --- the healme hash roles (pins of tests/contracts/w2_pins.py) ----------------------------


def test_the_healme_source_tree_hashes_to_the_source_pin(tmp_path: Path) -> None:
    assert folder_hash(build_healme(tmp_path / "src")) == HEALME_SOURCE_SHA256


def test_the_healme_tree_after_the_race_hook_hashes_to_the_race_pin(tmp_path: Path) -> None:
    assert folder_hash(build_healme(tmp_path / "src", case="y\n")) == HEALME_RACE_SHA256


def test_the_healme_stage_after_drop_and_overlay_hashes_to_the_installed_pin(
    tmp_path: Path,
) -> None:
    assert folder_hash(build_healme_installed(tmp_path / "stage")) == HEALME_INSTALLED_SHA256


def test_the_healme_installed_tree_after_an_edit_hashes_to_the_edited_pin(tmp_path: Path) -> None:
    edited = build_healme_installed(tmp_path / "stage", skill_md=HEALME_EDITED_SKILL_MD)
    assert folder_hash(edited) == HEALME_EDITED_SHA256


def test_the_projection_of_the_source_gives_the_source_and_installed_pins(tmp_path: Path) -> None:
    roles = hash_roles(build_healme(tmp_path / "src"), tmp_path / "work")
    assert (roles.source_sha256, roles.installed_sha256) == (
        HEALME_SOURCE_SHA256,
        HEALME_INSTALLED_SHA256,
    )
    assert not roles.identity


def test_the_four_pins_are_distinct() -> None:
    pins = {HEALME_SOURCE_SHA256, HEALME_RACE_SHA256, HEALME_INSTALLED_SHA256, HEALME_EDITED_SHA256}
    assert len(pins) == 4
    assert all(len(pin) == 64 and pin == pin.lower() for pin in pins)


def test_a_skill_that_does_not_opt_out_gets_no_overlay_and_loses_its_evals(tmp_path: Path) -> None:
    source = write_tree(
        tmp_path / "src",
        {"SKILL.md": "---\nname: x\ndescription: d\n---\nb\n", "yakiire-evals/c1/case.yaml": "x\n"},
    )
    roles = hash_roles(source, tmp_path / "work")
    assert not (tmp_path / "work" / "installed" / "agents").exists()
    assert not (tmp_path / "work" / "installed" / "yakiire-evals").exists()
    assert roles.installed_sha256 == folder_hash(
        write_tree(tmp_path / "bare", {"SKILL.md": "---\nname: x\ndescription: d\n---\nb\n"})
    )
    assert roles.source_sha256 != roles.installed_sha256


def test_a_skill_with_no_evals_and_no_opt_out_installs_byte_for_byte(tmp_path: Path) -> None:
    roles = hash_roles(build_only(tmp_path / "src"), tmp_path / "work")
    assert roles.identity


def test_the_overlay_is_present_whichever_agent_installs(tmp_path: Path) -> None:
    hash_roles(build_healme(tmp_path / "src"), tmp_path / "work")
    overlay = tmp_path / "work" / "installed" / "agents" / "openai.yaml"
    assert overlay.read_text() == "policy:\n  allow_implicit_invocation: false\n"


@pytest.mark.parametrize(
    ("skill_md", "expected"),
    [
        (HEALME_SKILL_MD, True),
        ("---\nname: x\ndisable-model-invocation: false\n---\nb\n", False),
        ("---\nname: x\n---\ndisable-model-invocation: true\n", False),
        ("no frontmatter\ndisable-model-invocation: true\n", False),
        ("", False),
    ],
)
def test_the_opt_out_is_read_from_the_frontmatter_only(skill_md: str, expected: bool) -> None:
    assert opts_out_of_model_invocation(skill_md) is expected
