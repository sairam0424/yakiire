"""The committed fixtures are byte-exact, and this file notices when one is not.

The folder hash includes each file's execute bit and its raw bytes, so a fixture that git
normalised (line endings), a tool re-saved (final newline) or a checkout made executable would
silently change every golden built on it. These tests pin, per file, the size and the sha256, and
restate the folder-hash formula independently of `yakiire.core.folderhash`.

Only the fixture folders named here are checked: other lanes add their own folders beside them.
"""

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from tests.support.goldens import (
    CHECKING_API_HEALTH_FILES,
    CHECKING_API_HEALTH_HASH,
    MINIMAL_PLUGIN_FILES,
    PLUG_SKILL_FILES,
    PLUG_SKILL_HASH,
    FixtureFile,
)
from tests.support.paths import FIXTURES

PLUG_SKILL_DIR = FIXTURES / "skills" / "plug-skill"
CHECKING_DIR = FIXTURES / "skills" / "checking-api-health"
MINIMAL_PLUGIN_DIR = FIXTURES / "plugins" / "minimal"

ALL_FILES = (*PLUG_SKILL_FILES, *CHECKING_API_HEALTH_FILES, *MINIMAL_PLUGIN_FILES)
FIXTURE_DIRS = (PLUG_SKILL_DIR, CHECKING_DIR, MINIMAL_PLUGIN_DIR)

PLUG_SKILL_LINES = 8
CHECKING_SKILL_LINES = 42
CHECKING_DESCRIPTION_CHARS = 184
MINIMAL_PLUGIN_KEYS = {"name", "version", "description"}


def _files_below(root: Path) -> list[str]:
    """Every file below `root` as a forward-slash path relative to FIXTURES, sorted."""
    found: list[str] = []
    for directory, _, names in os.walk(root):
        found.extend(Path(directory, name).relative_to(FIXTURES).as_posix() for name in names)
    return sorted(found)


def _expected(prefix: str) -> list[FixtureFile]:
    return sorted(entry for entry in ALL_FILES if entry[0].startswith(prefix))


def adr_hash(root: Path) -> str:
    """The adr-skill-sha256-v1 formula, restated: sorted relative paths, execute bit, raw bytes."""
    digest = hashlib.sha256()
    members = sorted(
        Path(directory, name).relative_to(root).as_posix()
        for directory, _, names in os.walk(root)
        for name in names
    )
    for rel in members:
        path = root / rel
        executable = bool(path.stat().st_mode & 0o111)
        digest.update(rel.encode() + b"\n" + (b"1" if executable else b"0") + b"\n")
        digest.update(path.read_bytes())
    return digest.hexdigest()


@pytest.mark.parametrize("fixture_dir", FIXTURE_DIRS, ids=lambda path: path.name)
def test_each_fixture_folder_holds_exactly_the_expected_files(fixture_dir: Path) -> None:
    prefix = fixture_dir.relative_to(FIXTURES).as_posix() + "/"
    assert _files_below(fixture_dir) == [entry[0] for entry in _expected(prefix)]


@pytest.mark.parametrize("entry", ALL_FILES, ids=lambda entry: entry[0])
def test_each_fixture_file_has_the_pinned_size_and_sha256(entry: FixtureFile) -> None:
    relative, size, sha256 = entry
    data = (FIXTURES / relative).read_bytes()
    assert len(data) == size
    assert hashlib.sha256(data).hexdigest() == sha256


@pytest.mark.parametrize("entry", ALL_FILES, ids=lambda entry: entry[0])
def test_each_fixture_file_is_a_plain_0644_file_with_unix_line_endings(entry: FixtureFile) -> None:
    """The execute bit is part of the folder hash, and a CR would change the bytes it covers."""
    path = FIXTURES / entry[0]
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode), "a fixture must be a regular file, not a link"
    assert stat.S_IMODE(info.st_mode) == 0o644
    assert b"\r" not in path.read_bytes()
    assert path.read_bytes().endswith(b"\n")


def test_no_fixture_folder_holds_a_symlink_or_an_empty_directory() -> None:
    for fixture_dir in FIXTURE_DIRS:
        for directory, subdirs, names in os.walk(fixture_dir):
            for name in [*subdirs, *names]:
                assert not Path(directory, name).is_symlink(), name
            if not subdirs and not names:
                pytest.fail(f"{directory} is an empty directory (git cannot hold it)")


def test_the_hashes_follow_from_the_pinned_files_by_the_independent_formula() -> None:
    assert adr_hash(PLUG_SKILL_DIR) == PLUG_SKILL_HASH
    assert adr_hash(CHECKING_DIR) == CHECKING_API_HEALTH_HASH
    assert adr_hash(MINIMAL_PLUGIN_DIR / "skills" / "plug-skill") == PLUG_SKILL_HASH


def test_the_plugin_copy_of_plug_skill_is_the_skill_fixture_byte_for_byte() -> None:
    copy = MINIMAL_PLUGIN_DIR / "skills" / "plug-skill" / "SKILL.md"
    assert copy.read_bytes() == (PLUG_SKILL_DIR / "SKILL.md").read_bytes()


def test_plug_skill_is_the_eight_line_probe_fixture() -> None:
    text = (PLUG_SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
    lines = text.split("\n")
    assert len(lines) - 1 == PLUG_SKILL_LINES
    assert lines[:2] == ["---", "name: plug-skill"]
    assert lines[3] == "---"
    assert lines[5] == "# Plug skill"


def test_checking_api_health_matches_the_numbers_the_spec_derived() -> None:
    text = (CHECKING_DIR / "SKILL.md").read_text(encoding="utf-8")
    lines = text.split("\n")
    assert len(lines) - 1 == CHECKING_SKILL_LINES
    assert lines[1] == "name: checking-api-health"
    description = lines[2].removeprefix("description: ")
    assert len(description) == CHECKING_DESCRIPTION_CHARS
    assert lines[3] == "---" and lines[4] == "" and lines[5] == "# Checking API health"
    for script in ("check_url.py", "smoke.py", "report.py"):
        assert (CHECKING_DIR / "scripts" / script).read_bytes() == b'print("ok")\n'
    endpoints = (CHECKING_DIR / "references" / "endpoints.md").read_bytes()
    assert endpoints == b"# Endpoints\n\n- /health\n- /smoke\n"


def test_the_minimal_plugin_manifest_has_the_three_spec_keys_and_nothing_that_installs() -> None:
    manifest = json.loads((MINIMAL_PLUGIN_DIR / ".claude-plugin" / "plugin.json").read_text())
    assert set(manifest) == MINIMAL_PLUGIN_KEYS
    assert manifest["name"] == "minimal"
    assert all(isinstance(value, str) and value for value in manifest.values())
