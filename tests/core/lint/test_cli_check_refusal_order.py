"""Which refusal of `lint check` comes first when a command line deserves more than one.

Each usage error ends the run with `error: ...` on standard error and exit code 2, so a second
mistake is never seen: the first one the command finds is the only one it says. The order is the
one a user can follow without reading anything else: a path that starts with a hyphen (it could be
an option, so nothing else is done for it), then `--home` without `--record`, then the config
file, then the folders and the rule ids the engine looks at. A broken `yakiire-lint.toml` in the
working folder is the second mistake in every test below.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.cli_helpers import good_skill, lint

BROKEN_CONFIG: Final = 'tier = "nope"\n'
HYPHEN: Final = "error: a path must not start with a hyphen: -x"
HOME_WITHOUT_RECORD: Final = "error: --home is used only with --record"
CONFIG_MARK: Final = "yakiire-lint.toml: tier must be one of domain, core, always-on"


@pytest.fixture
def broken_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """`tmp_path` as the working folder, with a config file no run can read."""
    (tmp_path / "yakiire-lint.toml").write_text(BROKEN_CONFIG, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _only_error(stderr: str) -> str:
    lines = stderr.splitlines()
    assert len(lines) == 1, lines
    return lines[0]


def test_a_hyphen_path_is_refused_before_the_config_file_is_read(broken_config: Path) -> None:
    result = lint("check", "--", "-x")
    assert result.exit_code == 2 and result.stdout == ""
    assert _only_error(result.stderr) == HYPHEN


def test_a_hyphen_path_is_refused_before_home_without_record(broken_config: Path) -> None:
    result = lint("check", "--home", str(broken_config / "state"), "--", "-x")
    assert result.exit_code == 2 and result.stdout == ""
    assert _only_error(result.stderr) == HYPHEN


def test_a_hyphen_path_after_a_good_one_is_refused_too(broken_config: Path) -> None:
    good_skill(broken_config)
    result = lint("check", "checking-api-health", "--", "-x")
    assert result.exit_code == 2 and result.stdout == ""
    assert _only_error(result.stderr) == HYPHEN


def test_home_without_record_is_refused_before_the_config_file_is_read(
    broken_config: Path,
) -> None:
    good_skill(broken_config)
    result = lint("check", "checking-api-health", "--home", str(broken_config / "state"))
    assert result.exit_code == 2 and result.stdout == ""
    assert _only_error(result.stderr) == HOME_WITHOUT_RECORD


def test_the_config_file_is_read_before_the_folders_are_looked_at(broken_config: Path) -> None:
    result = lint("check", "nowhere")
    assert result.exit_code == 2 and result.stdout == ""
    line = _only_error(result.stderr)
    assert line.startswith("error: ") and line.endswith(CONFIG_MARK)


def test_the_config_file_is_read_before_the_rule_ids_are_looked_at(broken_config: Path) -> None:
    good_skill(broken_config)
    result = lint("check", "checking-api-health", "--select", "SK-NOPE")
    assert result.exit_code == 2 and result.stdout == ""
    line = _only_error(result.stderr)
    assert line.startswith("error: ") and line.endswith(CONFIG_MARK)


def test_without_a_config_file_the_rule_id_is_what_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    good_skill(tmp_path)
    result = lint("check", "checking-api-health", "--select", "SK-NOPE")
    assert result.exit_code == 2
    assert _only_error(result.stderr).startswith("error: unknown rule id or prefix 'SK-NOPE'")
