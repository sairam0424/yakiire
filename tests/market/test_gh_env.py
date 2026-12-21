"""The `gh` child environment, the temporary state folder and `github_from_env` (W4M2-U15B).

Nothing here starts a process or opens a socket: the port is driven through the scripted
`FakeGhRunner`, and the rules of `core.proc` are asked of its vetting step, which only checks and
resolves, never starts. A token-shaped canary built from parts may appear only as the value of
GH_TOKEN in the environment mapping; every text (repr, str, error) is checked for it.

Mutation check (each turns a named test red): GIT_TERMINAL_PROMPT dropped from the environment,
`os.environ` inherited, the temporary folder left behind after an exception, a port returned when
offline, the token shown in a repr or an error text.
"""

import os
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market.support import fakegh, fixtures
from yakiire.core import proc
from yakiire.market.ci_model import CiEvent
from yakiire.market.gh_env import gh_env, github_from_env, temp_gh_config_dir
from yakiire.market.gh_port import GitHubPort
from yakiire.market.github import TOKEN_ENV_KEY, GhCliGitHub

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

TOKEN: Final = "".join(("gh", "p_", "Canary", "Y" * 30))
OTHER_TOKEN: Final = "".join(("gh", "p_", "Other", "Z" * 30))
SPACED_VALUE: Final = " ".join(("not", "one", "word"))
REPO: Final = "acme/market"
PULL: Final = 7
EXPECTED_NAMES: Final = frozenset(
    {
        "HOME",
        "GIT_CONFIG_GLOBAL",
        "GH_CONFIG_DIR",
        "PATH",
        "GH_TOKEN",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_TERMINAL_PROMPT",
        "GH_PROMPT_DISABLED",
        "NO_COLOR",
    }
)
PROC_REQUIRED: Final = (
    "HOME",
    "GIT_CONFIG_GLOBAL",
    "GH_CONFIG_DIR",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_TERMINAL_PROMPT",
)
CODEOWNERS_ARGV: Final = ("gh", "api", "--", f"repos/{REPO}/codeowners/errors")
PRIVATE_MODE: Final = 0o700


def _make_gh_binary(root: Path) -> Path:
    """A folder with an executable file named gh in it; the file is never run."""
    folder = root / "bin"
    folder.mkdir()
    program = folder / "gh"
    program.write_text("#!/bin/sh\n", encoding="utf-8")
    program.chmod(program.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return folder


def _env(
    root: Path, *, path: str | None = None, token: str = TOKEN, **places: Path
) -> dict[str, str]:
    given = {
        "home": root / "home",
        "config_global": root / "home" / "gitconfig",
        "config_dir": root / "home" / "gh",
        **places,
    }
    return gh_env(path=str(root / "bin") if path is None else path, token=token, **given)


class _Which:
    """A `which` that records what it was asked and answers a fixed value."""

    def __init__(self, found: str | None) -> None:
        self.found = found
        self.calls: list[tuple[str, str | None]] = []

    def __call__(self, cmd: str, *, path: str | None = None) -> str | None:
        self.calls.append((cmd, path))
        return self.found


def _port(
    root: Path,
    env_source: Mapping[str, str],
    *,
    runner: fakegh.FakeGhRunner | None = None,
    event: CiEvent = CiEvent.PULL_REQUEST,
    offline: bool = False,
    found: str | None = "/usr/bin/gh",
) -> GitHubPort | None:
    return github_from_env(
        env_source,
        runner=runner or fakegh.FakeGhRunner(),
        config_dir=root,
        event=event,
        offline=offline,
        which=_Which(found),
    )


def _source(root: Path, overrides: Mapping[str, str] | None = None) -> dict[str, str]:
    return {"PATH": str(root / "bin"), "GH_TOKEN": TOKEN, **(overrides or {})}


def _empty_reviews_runner() -> fakegh.FakeGhRunner:
    return fakegh.FakeGhRunner([fakegh.ok_reply(fakegh.slurped([]))])


class TestGhEnv:
    def test_exactly_the_pinned_names(self, tmp_path: Path) -> None:
        assert set(_env(tmp_path)) == EXPECTED_NAMES

    def test_values(self, tmp_path: Path) -> None:
        env = _env(tmp_path)
        assert env["HOME"] == str(tmp_path / "home")
        assert env["GIT_CONFIG_GLOBAL"] == str(tmp_path / "home" / "gitconfig")
        assert env["GH_CONFIG_DIR"] == str(tmp_path / "home" / "gh")
        assert env["PATH"] == str(tmp_path / "bin")
        assert env["GH_TOKEN"] == TOKEN
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        assert env["GH_PROMPT_DISABLED"] == "1"
        assert env["NO_COLOR"] == "1"

    def test_the_token_lives_under_the_name_the_port_uses(self, tmp_path: Path) -> None:
        assert _env(tmp_path)[TOKEN_ENV_KEY] == TOKEN

    def test_no_host_is_set(self, tmp_path: Path) -> None:
        assert not {name for name in _env(tmp_path) if "HOST" in name}

    def test_the_ambient_environment_is_not_inherited(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for name, value in (
            ("GH_HOST", "evil.example"),
            ("GITHUB_TOKEN", OTHER_TOKEN),
            ("GIT_DIR", "/elsewhere"),
            ("YAKIIRE_MODE", "x"),
            ("PYTHONPATH", "/hostile"),
        ):
            monkeypatch.setenv(name, value)
        env = _env(tmp_path)
        assert set(env) == EXPECTED_NAMES
        assert OTHER_TOKEN not in env.values()

    def test_each_call_returns_a_new_dict(self, tmp_path: Path) -> None:
        first = _env(tmp_path)
        second = _env(tmp_path)
        first["HOME"] = "/changed"
        assert second["HOME"] == str(tmp_path / "home")
        assert first is not second

    @pytest.mark.parametrize("name", ["home", "config_global", "config_dir"])
    def test_a_relative_place_is_refused(self, tmp_path: Path, name: str) -> None:
        place: dict[str, Any] = {name: Path("relative/place")}
        with pytest.raises(ValueError, match="absolute") as caught:
            _env(tmp_path, **place)
        assert TOKEN not in str(caught.value)

    @pytest.mark.parametrize(
        "path",
        ["", "relative", "/abs:relative", "/abs::/other", "/abs:"],
    )
    def test_a_path_with_a_relative_or_empty_folder_is_refused(
        self, tmp_path: Path, path: str
    ) -> None:
        with pytest.raises(ValueError, match="absolute folders") as caught:
            _env(tmp_path, path=path)
        assert TOKEN not in str(caught.value)

    @pytest.mark.parametrize("suffix", ["", " tail", "\ttail", "\ntail"])
    def test_a_bad_token_is_refused_without_showing_it(self, tmp_path: Path, suffix: str) -> None:
        bad = f"{TOKEN}{suffix}" if suffix else ""
        with pytest.raises(ValueError, match="token") as caught:
            _env(tmp_path, token=bad)
        assert TOKEN not in str(caught.value)
        assert TOKEN not in repr(caught.value)

    def test_the_rules_of_core_proc_accept_it(self, tmp_path: Path) -> None:
        folder = _make_gh_binary(tmp_path)
        env = _env(tmp_path, path=str(folder))
        vetted = proc._vet(CODEOWNERS_ARGV, env, ())
        assert vetted.program == "gh"
        assert vetted.env["GH_TOKEN"] == TOKEN

    @pytest.mark.parametrize("missing", PROC_REQUIRED)
    def test_core_proc_needs_each_pinned_name(self, tmp_path: Path, missing: str) -> None:
        folder = _make_gh_binary(tmp_path)
        env = _env(tmp_path, path=str(folder))
        assert missing in env
        del env[missing]
        with pytest.raises(proc.ProcRefused):
            proc._vet(CODEOWNERS_ARGV, env, ())


class TestTempConfigDir:
    def test_it_exists_empty_and_absolute_inside_the_block(self) -> None:
        with temp_gh_config_dir() as folder:
            assert folder.is_absolute()
            assert folder.is_dir()
            assert list(folder.iterdir()) == []

    def test_it_is_private(self) -> None:
        with temp_gh_config_dir() as folder:
            assert stat.S_IMODE(folder.stat().st_mode) == PRIVATE_MODE

    def test_it_is_gone_after_the_block_with_its_contents(self) -> None:
        with temp_gh_config_dir() as folder:
            nested = folder / "gh" / "hosts.yml"
            nested.parent.mkdir()
            nested.write_text("state", encoding="utf-8")
        assert not folder.exists()

    def test_it_is_gone_after_an_exception(self) -> None:
        kept: list[Path] = []
        with pytest.raises(RuntimeError, match="boom"), temp_gh_config_dir() as folder:
            kept.append(folder)
            raise RuntimeError("boom")
        assert kept
        assert not kept[0].exists()

    def test_each_block_gets_its_own_folder(self) -> None:
        with temp_gh_config_dir() as first, temp_gh_config_dir() as second:
            assert first != second

    def test_a_folder_the_body_removed_is_not_an_error(self) -> None:
        with temp_gh_config_dir() as folder:
            folder.rmdir()
        assert not folder.exists()


class TestGithubFromEnv:
    @pytest.mark.parametrize("event", [CiEvent.PULL_REQUEST, CiEvent.MERGE_GROUP, CiEvent.PUSH])
    def test_a_port_for_each_github_event(self, tmp_path: Path, event: CiEvent) -> None:
        port = _port(tmp_path, _source(tmp_path), event=event)
        assert isinstance(port, GitHubPort)
        assert isinstance(port, GhCliGitHub)

    def test_none_for_a_local_run(self, tmp_path: Path) -> None:
        assert _port(tmp_path, _source(tmp_path), event=CiEvent.LOCAL) is None

    def test_none_when_offline(self, tmp_path: Path) -> None:
        assert _port(tmp_path, _source(tmp_path), offline=True) is None

    def test_none_without_a_token(self, tmp_path: Path) -> None:
        assert _port(tmp_path, {"PATH": str(tmp_path / "bin")}) is None

    @pytest.mark.parametrize("value", ["", "   ", "\n"])
    def test_none_for_an_empty_token(self, tmp_path: Path, value: str) -> None:
        assert _port(tmp_path, _source(tmp_path, {"GH_TOKEN": value})) is None

    def test_none_for_a_token_with_a_space_inside(self, tmp_path: Path) -> None:
        assert _port(tmp_path, _source(tmp_path, {"GH_TOKEN": SPACED_VALUE})) is None

    def test_none_when_gh_is_not_found(self, tmp_path: Path) -> None:
        assert _port(tmp_path, _source(tmp_path), found=None) is None

    def test_none_without_a_path_or_with_relative_folders_only(self, tmp_path: Path) -> None:
        assert _port(tmp_path, {"GH_TOKEN": TOKEN}) is None
        assert _port(tmp_path, {"GH_TOKEN": TOKEN, "PATH": "bin:../bin"}) is None

    def test_the_default_which_finds_a_real_gh_file_and_misses_an_empty_folder(
        self, tmp_path: Path
    ) -> None:
        folder = _make_gh_binary(tmp_path)
        empty = tmp_path / "empty"
        empty.mkdir()

        def build(path: Path) -> GitHubPort | None:
            return github_from_env(
                _source(tmp_path, {"PATH": str(path)}),
                runner=fakegh.FakeGhRunner(),
                config_dir=tmp_path,
                event=CiEvent.PULL_REQUEST,
                offline=False,
            )

        assert build(folder) is not None
        assert build(empty) is None

    def test_which_is_asked_for_gh_on_the_absolute_folders_only(self, tmp_path: Path) -> None:
        which = _Which("/usr/bin/gh")
        path = f"{tmp_path / 'bin'}{os.pathsep}relative{os.pathsep}"
        github_from_env(
            _source(tmp_path, {"PATH": path}),
            runner=fakegh.FakeGhRunner(),
            config_dir=tmp_path,
            event=CiEvent.PULL_REQUEST,
            offline=False,
            which=which,
        )
        assert which.calls == [("gh", str(tmp_path / "bin"))]

    def test_the_ambient_environment_is_never_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("GH_TOKEN", TOKEN)
        monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
        monkeypatch.setenv("PATH", str(tmp_path / "bin"))
        assert _port(tmp_path, {}) is None

    def test_gh_token_wins_over_github_token(self, tmp_path: Path) -> None:
        runner = _empty_reviews_runner()
        port = _port(tmp_path, _source(tmp_path, {"GITHUB_TOKEN": OTHER_TOKEN}), runner=runner)
        assert port is not None
        assert port.list_reviews(REPO, PULL) == ()
        assert runner.calls[0].env["GH_TOKEN"] == TOKEN

    @pytest.mark.parametrize("empty", [None, "", "  "])
    def test_github_token_is_the_fallback(self, tmp_path: Path, empty: str | None) -> None:
        source = {"PATH": str(tmp_path / "bin"), "GITHUB_TOKEN": OTHER_TOKEN}
        if empty is not None:
            source["GH_TOKEN"] = empty
        runner = _empty_reviews_runner()
        port = _port(tmp_path, source, runner=runner)
        assert port is not None
        port.list_reviews(REPO, PULL)
        assert runner.calls[0].env["GH_TOKEN"] == OTHER_TOKEN

    def test_a_malformed_gh_token_does_not_fall_back_to_the_other(self, tmp_path: Path) -> None:
        source = _source(tmp_path, {"GH_TOKEN": SPACED_VALUE, "GITHUB_TOKEN": OTHER_TOKEN})
        assert _port(tmp_path, source) is None

    def test_a_token_with_edge_whitespace_is_trimmed(self, tmp_path: Path) -> None:
        runner = _empty_reviews_runner()
        port = _port(tmp_path, _source(tmp_path, {"GH_TOKEN": f"{TOKEN}\n"}), runner=runner)
        assert port is not None
        port.list_reviews(REPO, PULL)
        assert runner.calls[0].env["GH_TOKEN"] == TOKEN

    def test_the_runner_gets_the_whole_pinned_environment(self, tmp_path: Path) -> None:
        folder = _make_gh_binary(tmp_path)
        runner = _empty_reviews_runner()
        path = f"{folder}{os.pathsep}relative"
        port = _port(tmp_path, _source(tmp_path, {"PATH": path, "GH_HOST": "evil"}), runner=runner)
        assert port is not None
        port.list_reviews(REPO, PULL)
        env = runner.calls[0].env
        assert set(env) == EXPECTED_NAMES
        assert env["HOME"] == str(tmp_path)
        assert env["GH_CONFIG_DIR"] == str(tmp_path)
        assert Path(env["GIT_CONFIG_GLOBAL"]).parent == tmp_path
        assert env["PATH"] == str(folder)
        assert "GH_HOST" not in env
        # The same mapping is what core.proc accepts for a gh call.
        assert proc._vet(CODEOWNERS_ARGV, env, ()).program == "gh"

    def test_a_relative_config_dir_is_refused_without_the_token(self) -> None:
        with pytest.raises(ValueError, match="absolute") as caught:
            github_from_env(
                {"GH_TOKEN": TOKEN, "PATH": "/usr/bin"},
                runner=fakegh.FakeGhRunner(),
                config_dir=Path("relative"),
                event=CiEvent.PULL_REQUEST,
                offline=False,
                which=_Which("/usr/bin/gh"),
            )
        assert TOKEN not in str(caught.value)
        assert TOKEN not in repr(caught.value)

    def test_the_token_is_in_no_text_of_the_port(self, tmp_path: Path) -> None:
        port = _port(tmp_path, _source(tmp_path))
        assert port is not None
        for text in (repr(port), str(port), f"{port}", f"{port!r}"):
            assert TOKEN not in text
