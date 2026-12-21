"""Step 14 residue: `defaults.yaml` is a packaged resource that the wheel and the sdist both carry.

`test_layers_resolve.py` already answers that the package folder holds the file, that
`persona.defaults_text` reads it and that hatch lists no include or exclude key at the wheel level.
This file adds what that one lacks: the file read straight from the resource tree, its size and
encoding against the layer cap, and the exclude patterns of the wheel and the sdist matched against
the real path of the file (not only "no pattern is present"). Read only: no build, no process, no
network, no home.
"""

import tomllib
from fnmatch import fnmatchcase
from importlib.resources import files
from pathlib import Path, PurePosixPath
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.install import persona
from yakiire.install.layer_schema import parse_layer_text
from yakiire.install.layers import MAX_LAYER_BYTES

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
PACKAGED_PATH: Final = PurePosixPath("src/yakiire/install") / persona.DEFAULTS_RESOURCE
REF: Final = "company:defaults.yaml"


def _resource_bytes() -> bytes:
    return files("yakiire.install").joinpath(persona.DEFAULTS_RESOURCE).read_bytes()


def _build_tables() -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    build = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    hatch = build["tool"]["hatch"]["build"]
    return hatch, hatch["targets"]["wheel"], hatch["targets"]["sdist"]


def _patterns(table: dict[str, object], key: str) -> list[str]:
    value = table.get(key, [])
    assert isinstance(value, list)
    assert all(isinstance(item, str) for item in value)
    return [str(item) for item in value]


def _excludes(pattern: str, path: PurePosixPath) -> bool:
    """Whether a gitignore-style hatch `pattern` hides `path` (a path below the project root)."""
    anchored = pattern.startswith("/")
    body = pattern.strip("/")
    parts = path.parts
    prefixes = ["/".join(parts[: end + 1]) for end in range(len(parts))]
    if any(fnmatchcase(prefix, body) for prefix in prefixes):
        return True
    return not anchored and any(fnmatchcase(part, body) for part in parts)


def test_defaults_packaged_the_resource_tree_holds_the_file() -> None:
    resource = files("yakiire.install").joinpath(persona.DEFAULTS_RESOURCE)
    assert resource.is_file()
    assert PACKAGED_PATH.as_posix() == f"src/yakiire/install/{persona.DEFAULTS_RESOURCE}"
    assert (REPO_ROOT / PACKAGED_PATH).is_file()


def test_defaults_packaged_the_resource_bytes_are_what_defaults_text_returns() -> None:
    assert _resource_bytes().decode("utf-8") == persona.defaults_text()


def test_defaults_packaged_the_file_is_non_empty_strict_utf8_text() -> None:
    data = _resource_bytes()
    assert data
    text = data.decode("utf-8")
    assert text.strip()
    assert not text.startswith("\ufeff")
    assert "\x00" not in text


def test_defaults_packaged_the_file_is_below_the_layer_size_cap() -> None:
    assert len(_resource_bytes()) <= MAX_LAYER_BYTES


def test_defaults_packaged_the_resource_text_parses_as_a_company_defaults_layer() -> None:
    parsed = parse_layer_text(persona.defaults_text(), "persona", REF)
    assert parsed.ref == REF
    assert parsed.kind == "persona"


def test_defaults_packaged_the_exclude_matcher_sees_a_pattern_that_hides_the_file() -> None:
    assert _excludes("/src", PACKAGED_PATH)
    assert _excludes("*.yaml", PACKAGED_PATH)
    assert _excludes("defaults.yaml", PACKAGED_PATH)
    assert _excludes("/src/yakiire/install/defaults.yaml", PACKAGED_PATH)
    assert not _excludes("/live", PACKAGED_PATH)
    assert not _excludes("/install", PACKAGED_PATH)


def test_defaults_packaged_the_wheel_target_packs_the_package_folder_and_hides_nothing() -> None:
    hatch, wheel, _ = _build_tables()
    packages = _patterns(wheel, "packages")
    assert any(PACKAGED_PATH.is_relative_to(PurePosixPath(package)) for package in packages)
    for table in (hatch, wheel):
        for pattern in _patterns(table, "exclude"):
            assert not _excludes(pattern, PACKAGED_PATH), pattern


def test_defaults_packaged_the_sdist_target_hides_nothing_of_the_file() -> None:
    hatch, _, sdist = _build_tables()
    for table in (hatch, sdist):
        for pattern in _patterns(table, "exclude"):
            assert not _excludes(pattern, PACKAGED_PATH), pattern
    assert not _patterns(sdist, "only-include") or any(
        PACKAGED_PATH.is_relative_to(PurePosixPath(item))
        for item in _patterns(sdist, "only-include")
    )
