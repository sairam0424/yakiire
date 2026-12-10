"""IC-21 dependencies.

Contract text (plan, section D of the L3 behaviours):

    "IC-21 ruamel.yaml and markdown-it-py are direct requirements, pydantic is not;
    `uv lock --check` exits 0."

Reading. The direct requirements are what `pyproject.toml` lists under `[project]`
`dependencies`, and the project's own entry of `uv.lock` must say the same. Names are compared the
way pip does (PEP 503: runs of `-`, `_` and `.` are one `-`, case ignored), so `ruamel.yaml` is
written `ruamel-yaml` in both files. Pydantic is refused in every kind of requirement the file can
hold (dependencies, optional extras, dependency groups), not only in the main list, and no module of
the package may import it (decision D4: models are frozen dataclasses). It may appear in the lock as
somebody else's dependency; the contract is about what this project asks for itself.

`uv lock --check` runs offline, from a throw-away working folder, with HOME and the uv cache in
`tmp_path`, and must leave `uv.lock` byte for byte as it was. The test is skipped, with the reason
printed, when `uv` is not on PATH.
"""

import ast
import hashlib
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import as_list, as_object, as_text, parse_source, source_files
from tests.support.paths import REPO_ROOT

PYPROJECT: Final = REPO_ROOT / "pyproject.toml"
LOCKFILE: Final = REPO_ROOT / "uv.lock"
UV: Final = shutil.which("uv")
DIRECT_REQUIREMENTS: Final = ("ruamel.yaml", "markdown-it-py")
REFUSED_PREFIX: Final = "pydantic"
PROJECT_NAME: Final = "yakiire"
UV_TIMEOUT_S: Final = 120
_NAME: Final = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def normalise(name: str) -> str:
    """The name as pip compares it (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def requirement_name(requirement: str) -> str:
    found = _NAME.match(requirement)
    assert found is not None, f"not a requirement: {requirement!r}"
    return normalise(found.group(1))


def load_pyproject() -> dict[str, object]:
    return as_object(tomllib.loads(PYPROJECT.read_text(encoding="utf-8")))


def direct_names() -> set[str]:
    project = as_object(load_pyproject()["project"])
    return {requirement_name(as_text(each)) for each in as_list(project["dependencies"])}


def every_requirement_name() -> set[str]:
    """Names in `dependencies`, in every optional extra and in every dependency group."""
    document = load_pyproject()
    project = as_object(document["project"])
    requirements = [*as_list(project["dependencies"])]
    for extra in as_object(project.get("optional-dependencies", {})).values():
        requirements.extend(as_list(extra))
    for group in as_object(document.get("dependency-groups", {})).values():
        requirements.extend(as_list(group))
    return {requirement_name(each) for each in requirements if isinstance(each, str)}


def project_lock_entry() -> dict[str, object]:
    document = as_object(tomllib.loads(LOCKFILE.read_text(encoding="utf-8")))
    entries = [as_object(item) for item in as_list(document["package"])]
    (entry,) = (item for item in entries if as_text(item["name"]) == PROJECT_NAME)
    return entry


def names_in(entries: object) -> set[str]:
    return {normalise(as_text(as_object(item)["name"])) for item in as_list(entries)}


@pytest.mark.parametrize("library", DIRECT_REQUIREMENTS)
def test_the_two_libraries_are_direct_requirements(library: str) -> None:
    assert normalise(library) in direct_names()


@pytest.mark.parametrize("library", DIRECT_REQUIREMENTS)
def test_the_lock_records_the_two_libraries_as_requirements_of_the_project(library: str) -> None:
    entry = project_lock_entry()
    metadata = as_object(entry["metadata"])
    assert normalise(library) in names_in(entry["dependencies"])
    assert normalise(library) in names_in(metadata["requires-dist"])


def test_pydantic_is_not_a_requirement_of_any_kind() -> None:
    refused = {name for name in every_requirement_name() if name.startswith(REFUSED_PREFIX)}
    assert refused == set()


def test_the_lock_does_not_list_pydantic_as_a_requirement_of_the_project() -> None:
    entry = project_lock_entry()
    metadata = as_object(entry["metadata"])
    listed = names_in(entry["dependencies"]) | names_in(metadata["requires-dist"])
    for group in as_object(entry.get("dev-dependencies", {})).values():
        listed |= names_in(group)
    for group in as_object(metadata.get("requires-dev", {})).values():
        listed |= names_in(group)
    assert {name for name in listed if name.startswith(REFUSED_PREFIX)} == set()


def imported_roots(tree: ast.Module) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None and node.level == 0:
            found.add(node.module.split(".")[0])
    return found


def test_no_module_of_the_package_imports_pydantic() -> None:
    importers = [
        path.name for path in source_files() if REFUSED_PREFIX in imported_roots(parse_source(path))
    ]
    assert importers == []


def lock_digest() -> str:
    return hashlib.sha256(LOCKFILE.read_bytes()).hexdigest()


@pytest.mark.skipif(UV is None, reason="uv is not on PATH: `uv lock --check` was not run")
def test_the_lock_is_current_offline_and_is_not_rewritten(tmp_path: Path) -> None:
    assert UV is not None
    home = tmp_path / "home"
    home.mkdir()
    before = lock_digest()
    done = subprocess.run(
        [UV, "lock", "--check", "--offline", "--project", str(REPO_ROOT)],
        cwd=tmp_path,
        env={
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(home),
            "UV_CACHE_DIR": str(tmp_path / "uv-cache"),
        },
        capture_output=True,
        timeout=UV_TIMEOUT_S,
        check=False,
    )
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    assert lock_digest() == before
