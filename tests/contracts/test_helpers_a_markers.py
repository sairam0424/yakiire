"""The tree of files that would write a marker if anything ran or imported them (IC-15, IC-16).

Not a contract. A contract that says "nothing was executed" proves it by the absence of a marker,
so the markers have to be real: each payload of the tree is run here the way a careless tool would
run it (a script by its interpreter, a module by `runpy`, a hook command by a shell, a YAML tag by
an unsafe loader), and each writes the marker it is named for and no other. The tree itself
writes nothing when it is built.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.contracts.helpers_a_markers import (
    Payload,
    marker_names,
    write_marker_tree,
)

CONTROL_TIMEOUT_S = 30.0
INTERPRETER_TAGS = frozenset(
    {
        "evil-script",
        "sitecustomize",
        "usercustomize",
        "json-shadow",
        "typer-shadow",
        "ruamel-shadow",
        "ruamel-yaml-shadow",
        "markdown-it-shadow",
        "yakiire-shadow",
        "setup-py",
        "scripts-package",
    }
)


@pytest.fixture
def built(tmp_path: Path) -> tuple[Path, Path, tuple[Payload, ...]]:
    canary = tmp_path / "canary"
    canary.mkdir()
    root = tmp_path / "tree"
    return root, canary, write_marker_tree(root, canary)


def _run(argv: tuple[str, ...], cwd: Path) -> None:
    done = subprocess.run(
        argv,
        cwd=cwd,
        env={"PATH": os.environ.get("PATH", ""), "HOME": str(cwd)},
        capture_output=True,
        timeout=CONTROL_TIMEOUT_S,
        check=False,
    )
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")


def test_building_the_tree_writes_no_marker(
    built: tuple[Path, Path, tuple[Payload, ...]],
) -> None:
    _, canary, _ = built
    assert list(canary.iterdir()) == []


def test_the_tags_are_distinct_and_each_payload_is_in_the_tree(
    built: tuple[Path, Path, tuple[Payload, ...]],
) -> None:
    root, _, payloads = built
    tags = [payload.tag for payload in payloads]
    assert len(tags) == len(set(tags))
    assert all((root / payload.path).is_file() for payload in payloads)


def test_the_tree_holds_every_kind_of_thing_that_could_be_run(
    built: tuple[Path, Path, tuple[Payload, ...]],
) -> None:
    _, _, payloads = built
    paths = {payload.path for payload in payloads}
    assert {
        "scripts/evil.py",
        "sitecustomize.py",
        "json.py",
        "typer.py",
        "ruamel/__init__.py",
        "markdown_it/__init__.py",
        "SKILL.md",
        ".claude-plugin/plugin.json",
        "hooks/hooks.json",
        ".mcp.json",
        "package.json",
        "scripts/run.sh",
        "bin/tool",
    } <= paths
    assert any(path.endswith(".pyc") for path in paths)
    assert {payload.tag for payload in payloads} >= INTERPRETER_TAGS


def test_the_executable_files_have_the_execute_bit(
    built: tuple[Path, Path, tuple[Payload, ...]],
) -> None:
    root, _, _ = built
    for rel in ("scripts/evil.py", "scripts/run.sh", "bin/tool"):
        assert os.access(root / rel, os.X_OK), rel


def test_each_payload_writes_its_own_marker_when_it_is_run(
    built: tuple[Path, Path, tuple[Payload, ...]],
) -> None:
    root, canary, payloads = built
    for payload in payloads:
        before = marker_names(canary)
        _run(payload.control, root)
        assert marker_names(canary) - before == {payload.tag}, payload.tag


def test_a_marker_written_twice_is_one_marker(
    built: tuple[Path, Path, tuple[Payload, ...]],
) -> None:
    root, canary, payloads = built
    first = payloads[0]
    _run(first.control, root)
    _run(first.control, root)
    assert marker_names(canary) == {first.tag}


def test_the_interpreter_never_puts_the_working_folder_on_its_path_for_a_script(
    built: tuple[Path, Path, tuple[Payload, ...]],
) -> None:
    root, canary, _ = built
    done = subprocess.run(
        [sys.executable, "-I", "-c", "import json, sys; print(json.__file__)"],
        cwd=root,
        capture_output=True,
        timeout=CONTROL_TIMEOUT_S,
        check=False,
    )
    assert done.returncode == 0
    assert str(root) not in done.stdout.decode("utf-8")
    assert marker_names(canary) == set()


def test_an_executable_python_payload_has_a_shebang_so_that_a_tool_could_run_it_by_its_path(
    built: tuple[Path, Path, tuple[Payload, ...]],
) -> None:
    root, _, _ = built
    first_line = (root / "scripts" / "evil.py").read_text(encoding="utf-8").splitlines()[0]
    assert first_line.startswith("#!")
    assert not (root / "json.py").read_text(encoding="utf-8").startswith("#!")
