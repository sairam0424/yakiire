"""The two committed fixtures, `f01-clean` and `f02-curlbash`, are the trees the code builds.

Only these two are ever in git; every other fixture is built at test time (`fixtures.py`) because
hidden characters, tag characters, a 9 MiB file and a token never belong in a repository. The
drift guard here holds the committed files equal to the in-code builders, file by file and byte by
byte, so the one that a person reads (and the command line runs on) cannot differ from the one the
oracles check. The folder hash includes the execute bit: `scripts/install.sh` is 100755 in git,
and every other file 100644.
"""

import shutil
import subprocess
from collections.abc import Callable
from typing import Final

import pytest

from tests.security import fixtures
from tests.security.fixtures import Fixture
from tests.support.paths import FIXTURES, REPO_ROOT
from tests.support.trees import DEFAULT_FILE_MODE
from yakiire.core.folderhash import FolderHasher
from yakiire.security.scanner import scan_skill

COMMITTED: Final = FIXTURES / "security"
CASES: Final[dict[str, Callable[[], Fixture]]] = {
    "f01-clean": fixtures.f01,
    "f02-curlbash": fixtures.f02,
}
EXECUTE_BITS: Final = 0o111
INSTALL_SH: Final = "f02-curlbash/scripts/install.sh"
GIT_EXECUTABLE: Final = "100755"
GIT_REGULAR: Final = "100644"
GIT_FILE_MODES: Final = {GIT_EXECUTABLE, GIT_REGULAR}


def committed_files(name: str) -> dict[str, tuple[bytes, bool]]:
    """Every file of a committed fixture: its path, its bytes and whether it can be executed."""
    root = COMMITTED / name
    return {
        path.relative_to(root).as_posix(): (
            path.read_bytes(),
            bool(path.stat().st_mode & EXECUTE_BITS),
        )
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def built_files(fixture: Fixture) -> dict[str, tuple[bytes, bool]]:
    built: dict[str, tuple[bytes, bool]] = {}
    for rel, spec in fixture.files.items():
        data, mode = (spec, DEFAULT_FILE_MODE) if isinstance(spec, bytes) else spec
        built[rel] = (data, bool(mode & EXECUTE_BITS))
    return built


def in_git_checkout() -> bool:
    return shutil.which("git") is not None and (REPO_ROOT / ".git").exists()


def git_modes() -> dict[str, str]:
    """The mode git records for each committed fixture file, by its path below the fixtures."""
    listed = subprocess.run(
        ["git", "ls-files", "-s", "--", "tests/fixtures/security"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    prefix = "tests/fixtures/security/"
    return {
        line.split("\t", 1)[1].removeprefix(prefix): line.split(None, 1)[0]
        for line in listed.splitlines()
    }


def test_exactly_the_two_fixtures_are_committed() -> None:
    assert sorted(path.name for path in COMMITTED.iterdir()) == sorted(CASES)


@pytest.mark.parametrize("name", list(CASES))
def test_the_committed_tree_is_the_tree_the_code_builds(name: str) -> None:
    """The drift guard: same paths, same bytes, same execute bits."""
    assert committed_files(name) == built_files(CASES[name]())


@pytest.mark.parametrize("name", list(CASES))
def test_the_committed_files_are_plain_ascii_with_unix_line_ends(name: str) -> None:
    for rel, (data, _) in committed_files(name).items():
        assert data.isascii(), rel
        assert b"\r" not in data, rel
        assert data.endswith(b"\n"), rel


def test_only_the_install_script_can_be_executed() -> None:
    executable = {
        f"{name}/{rel}"
        for name in CASES
        for rel, (_, can_execute) in committed_files(name).items()
        if can_execute
    }
    assert executable == {INSTALL_SH}


@pytest.mark.parametrize(
    ("name", "folder_hash", "total_bytes", "file_count"),
    [
        ("f01-clean", fixtures.F01_HASH, 87, 1),
        ("f02-curlbash", fixtures.F02_HASH, 136, 2),
    ],
)
def test_the_committed_folders_have_the_hashes_and_sizes_of_the_spec(
    name: str, folder_hash: str, total_bytes: int, file_count: int
) -> None:
    manifest = FolderHasher().manifest(COMMITTED / name)
    assert manifest.folder_hash == folder_hash
    assert manifest.total_bytes == total_bytes
    assert len(manifest.files) == file_count


@pytest.mark.skipif(
    not in_git_checkout(), reason="not a git checkout: the mode git records cannot be read"
)
def test_git_records_the_install_script_as_100755_and_every_other_file_as_100644() -> None:
    modes = git_modes()
    assert modes[INSTALL_SH] == GIT_EXECUTABLE
    assert {mode for rel, mode in modes.items() if rel != INSTALL_SH} == {GIT_REGULAR}
    assert set(modes) == {f"{name}/{rel}" for name in CASES for rel in committed_files(name)}


@pytest.mark.parametrize("name", list(CASES))
def test_a_scan_of_the_committed_folder_says_what_the_oracle_of_the_fixture_says(
    name: str,
) -> None:
    fixture = CASES[name]()
    result = scan_skill(COMMITTED / name)
    assert result.risk.score == fixture.expect.score
    assert result.risk.recommendation is fixture.expect.recommendation
    assert result.risk.scan_status == fixture.expect.scan_status
    assert result.features.risk_class == fixture.expect.risk_class
    assert result.target.folder_hash == fixture.expect.folder_hash
    assert result.completeness.is_complete
    assert sorted((each.rule_id, each.file, each.line) for each in result.findings) == sorted(
        (rule_id, file, line) for rule_id, file, line, _, _ in fixture.expect.places
    )


def test_the_committed_script_is_not_changed_by_a_scan() -> None:
    before = committed_files("f02-curlbash")
    scan_skill(COMMITTED / "f02-curlbash")
    assert committed_files("f02-curlbash") == before
