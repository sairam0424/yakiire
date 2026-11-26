"""State directory resolution."""

from pathlib import Path

import pytest

from yakiire.core.config import DB_FILENAME, db_path, home_dir
from yakiire.core.errors import ConfigError


def test_env_var_wins(tmp_path: Path) -> None:
    assert home_dir({"YAKIIRE_HOME": str(tmp_path)}) == tmp_path


def test_default_is_dot_yakiire_under_the_user_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    assert home_dir({}) == tmp_path / ".yakiire"


def test_empty_value_counts_as_unset(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    assert home_dir({"YAKIIRE_HOME": ""}) == tmp_path / ".yakiire"


def test_tilde_is_expanded(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    assert home_dir({"YAKIIRE_HOME": "~/state"}) == tmp_path / "state"


def test_relative_path_is_refused_with_exit_code_2() -> None:
    with pytest.raises(ConfigError, match="absolute") as caught:
        home_dir({"YAKIIRE_HOME": "relative/dir"})
    assert caught.value.exit_code == 2


def test_db_path(tmp_path: Path) -> None:
    assert db_path(tmp_path) == tmp_path / DB_FILENAME == tmp_path / "yakiire.db"
