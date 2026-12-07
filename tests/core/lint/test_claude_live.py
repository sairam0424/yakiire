"""KU-S01-3, answered where `claude` is installed: what `claude plugin validate` really prints.

Every other test of the adapter runs a fake `claude`. These run the real one on a plugin of the
repository and on one built in a temporary folder, with an empty configuration folder of their own
(`CLAUDE_CONFIG_DIR`), no model call and no network use that the program does not make itself. They
say whether the shape the adapter reads (`success`, `manifest.errors`, `manifest.warnings`,
`contents`) is still the shape the installed program prints: a program that changed it makes these
fail, and the adapter then answers `skipped` for every plugin until it is taught the new shape.

Without a `claude` on the path the whole file is skipped, with the reason printed by `-rs`.
"""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.helpers import write_files
from tests.support.paths import FIXTURES
from yakiire.core.lint.claude_validate import run_validate

pytestmark = [
    pytest.mark.requires_claude,
    pytest.mark.skipif(
        shutil.which("claude") is None, reason="claude binary not on PATH: KU-S01-3 probe not run"
    ),
]

MINIMAL_PLUGIN: Final = FIXTURES / "plugins" / "minimal"
MANIFEST: Final = ".claude-plugin/plugin.json"
TIMEOUT_S: Final = 30
ENV_NAMES: Final = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
VERSION_RE: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


def _validate(root: Path, config: Path) -> subprocess.CompletedProcess[str]:
    """`claude plugin validate <root> --json` as the plan says, and nothing else."""
    config.mkdir()
    env = {name: os.environ[name] for name in ENV_NAMES if name in os.environ}
    env["CLAUDE_CONFIG_DIR"] = os.fspath(config)
    program = shutil.which("claude")
    assert program is not None
    return subprocess.run(
        [program, "plugin", "validate", os.fspath(root), "--json"],
        capture_output=True,
        text=True,
        timeout=TIMEOUT_S,
        env=env,
        cwd=config,
        stdin=subprocess.DEVNULL,
        check=False,
    )


def test_the_minimal_plugin_validates_with_exit_zero_and_success_true(tmp_path: Path) -> None:
    done = _validate(MINIMAL_PLUGIN, tmp_path / "config")
    assert done.returncode == 0, done.stderr
    document = json.loads(done.stdout)
    assert document["success"] is True


def test_the_json_has_the_keys_and_types_the_adapter_reads(tmp_path: Path) -> None:
    document = json.loads(_validate(MINIMAL_PLUGIN, tmp_path / "config").stdout)
    assert isinstance(document["success"], bool)
    assert isinstance(document["manifest"], dict)
    assert isinstance(document["manifest"]["errors"], list)
    assert isinstance(document["manifest"]["warnings"], list)
    assert isinstance(document["contents"], list)


def test_a_broken_manifest_exits_with_one_and_still_prints_json(tmp_path: Path) -> None:
    root = write_files(tmp_path / "broken", {MANIFEST: '{"name": "Bad Name", "version": 3}'})
    done = _validate(root, tmp_path / "config")
    assert done.returncode == 1, done.stderr
    document = json.loads(done.stdout)
    assert document["success"] is False
    assert document["manifest"]["errors"]


def test_the_adapter_reads_what_the_installed_program_prints_for_the_minimal_plugin() -> None:
    outcome = run_validate(MINIMAL_PLUGIN)
    assert outcome.status == "ok", outcome.reason
    assert outcome.reason is None
    assert outcome.version is not None
    assert VERSION_RE.fullmatch(outcome.version) is not None
    for found in outcome.findings:
        assert found.rule_id == "SK-EXT-001"
        assert found.source == "claude-plugin-validate"
        assert (found.line, found.col) == (1, 1)
        assert not found.file.startswith("/")
        assert ".." not in found.file.split("/")
        assert set(found.data) == {"code", "path"}


def test_the_adapter_finds_the_errors_of_a_broken_plugin_at_its_manifest(tmp_path: Path) -> None:
    root = write_files(tmp_path / "broken", {MANIFEST: '{"name": "Bad Name", "version": 3}'})
    outcome = run_validate(root)
    assert outcome.status == "ok", outcome.reason
    errors = [found for found in outcome.findings if found.severity == "error"]
    assert errors
    assert {found.file for found in errors} == {MANIFEST}
    assert {"name", "version"} <= {str(found.data["path"]) for found in errors}


def test_the_adapter_leaves_the_plugin_folder_as_it_found_it(tmp_path: Path) -> None:
    root = write_files(tmp_path / "broken", {MANIFEST: '{"name": "ok-name"}'})
    before = sorted(item.relative_to(root) for item in root.rglob("*"))
    run_validate(root)
    assert sorted(item.relative_to(root) for item in root.rglob("*")) == before
