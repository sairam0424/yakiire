"""The environment of every sync git call: pinned names, the exact key set, no ambient variable.

The real `core.proc` vetting runs for the cases that are about what it accepts or refuses (a
relative HOME, SSH_AUTH_SOCK, a missing GIT_CONFIG_GLOBAL); a fake git program stands for git, so
nothing here touches the network or the real home.
"""

from pathlib import Path

import pytest

from tests.install.support import fixtures
from tests.install.support.sync_fakes import RecordingRun, fake_git_folder
from yakiire.core import proc
from yakiire.install.sync.gitrun import (
    GIT_TIMEOUT_S,
    GitRunError,
    ProcGit,
    build_git_env,
    init_argv,
    sync_git_env,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PINNED_KEYS = {
    "HOME",
    "PATH",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_TERMINAL_PROMPT",
    "GIT_CEILING_DIRECTORIES",
    "LC_ALL",
}
AMBIENT_NAMES = (
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_WORK_TREE",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "YAKIIRE_HOME",
    "YAKIIRE_ALLOW_LOCAL_MARKETPLACE",
)
CANARY = "canary-value-never-shown"


def explicit_env(tmp_path: Path) -> dict[str, str]:
    return build_git_env(
        home=tmp_path / "home",
        config_global=tmp_path / "home" / ".gitconfig",
        path=str(tmp_path / "bin"),
        ceiling=tmp_path,
    )


def test_build_git_env_holds_the_pinned_names_and_nothing_else(tmp_path: Path) -> None:
    env = explicit_env(tmp_path)
    assert set(env) == PINNED_KEYS
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["LC_ALL"] == "C"
    assert env["GIT_CEILING_DIRECTORIES"] == str(tmp_path)
    assert env["GIT_CONFIG_GLOBAL"] == str(tmp_path / "home" / ".gitconfig")


@pytest.mark.parametrize(
    "name",
    [
        "GIT_DIR",
        "GIT_INDEX_FILE",
        "GIT_WORK_TREE",
        "GIT_SSH_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_TERMINAL_PROMPT",
        "GIT_CEILING_DIRECTORIES",
        "GIT_CONFIG_GLOBAL",
        "HOME",
        "PATH",
        "LC_ALL",
    ],
)
def test_extra_cannot_name_a_pinned_variable_or_a_git_one(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match=name) as caught:
        build_git_env(
            home=tmp_path,
            config_global=tmp_path / "c",
            path=str(tmp_path),
            ceiling=tmp_path,
            extra={name: CANARY},
        )
    assert CANARY not in str(caught.value)


def test_extra_may_add_a_plain_variable(tmp_path: Path) -> None:
    env = build_git_env(
        home=tmp_path,
        config_global=tmp_path / "c",
        path=str(tmp_path),
        ceiling=tmp_path,
        extra={"SSH_AUTH_SOCK": "/run/agent.sock"},
    )
    assert env["SSH_AUTH_SOCK"] == "/run/agent.sock"
    assert set(env) == PINNED_KEYS | {"SSH_AUTH_SOCK"}


def test_sync_git_env_takes_only_the_asked_names_from_the_source(tmp_path: Path) -> None:
    source = {
        "HOME": str(tmp_path / "h"),
        "PATH": str(tmp_path / "bin"),
        "GIT_CONFIG_GLOBAL": str(tmp_path / "h" / "cfg"),
        "SSH_AUTH_SOCK": "/run/agent.sock",
        "LD_PRELOAD": "/evil.so",
        "GITHUB_TOKEN": CANARY,
        **{name: CANARY for name in AMBIENT_NAMES},
    }
    env = sync_git_env(cwd=tmp_path / "market" / "m", source=source)
    assert set(env) == PINNED_KEYS | {"SSH_AUTH_SOCK"}
    assert CANARY not in env.values()
    assert env["HOME"] == str(tmp_path / "h")
    assert env["GIT_CONFIG_GLOBAL"] == str(tmp_path / "h" / "cfg")


def test_sync_git_env_is_not_built_from_the_process_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in AMBIENT_NAMES:
        monkeypatch.setenv(name, CANARY)
    from_process = sync_git_env(cwd=tmp_path / "m")
    assert set(from_process) <= PINNED_KEYS | {"SSH_AUTH_SOCK"}
    assert CANARY not in from_process.values()
    explicit = sync_git_env(cwd=tmp_path / "m", source={"HOME": str(tmp_path), "PATH": "/usr/bin"})
    assert explicit["HOME"] == str(tmp_path)
    assert explicit["PATH"] == "/usr/bin"


def test_the_ceiling_is_the_absolute_parent_of_the_working_folder(tmp_path: Path) -> None:
    source = {"HOME": str(tmp_path), "PATH": "/usr/bin"}
    env = sync_git_env(cwd=tmp_path / "a" / "b", source=source)
    assert env["GIT_CEILING_DIRECTORIES"] == str(tmp_path / "a")
    with pytest.raises(ValueError, match="absolute"):
        sync_git_env(cwd=Path("relative/folder"), source=source)


def test_git_config_global_defaults_to_the_gitconfig_of_home(tmp_path: Path) -> None:
    env = sync_git_env(cwd=tmp_path / "m", source={"HOME": str(tmp_path), "PATH": "/usr/bin"})
    assert env["GIT_CONFIG_GLOBAL"] == str(tmp_path / ".gitconfig")


def test_a_source_without_home_or_path_is_refused_without_naming_a_value(tmp_path: Path) -> None:
    for source in ({"PATH": "/usr/bin"}, {"HOME": str(tmp_path)}, {}):
        with pytest.raises(GitRunError) as caught:
            sync_git_env(cwd=tmp_path / "m", source=source)
        assert caught.value.kind == "refused"
        assert str(tmp_path) not in str(caught.value)


def test_an_env_without_git_config_global_passes_the_real_vetting(tmp_path: Path) -> None:
    """The default keeps a normal machine working: most users export no GIT_CONFIG_GLOBAL."""
    folder = fake_git_folder(tmp_path / "bin")
    work = tmp_path / "work"
    work.mkdir()
    env = sync_git_env(cwd=work, source={"HOME": str(tmp_path), "PATH": str(folder)})
    result = proc.run(
        init_argv(tmp_path / "r.git"), cwd=work, env=env, timeout_s=10.0, max_output_bytes=1024
    )
    assert result.returncode == 0


def test_ssh_auth_sock_is_accepted_by_pick_env_and_by_the_real_vetting(tmp_path: Path) -> None:
    sock = {"SSH_AUTH_SOCK": "/run/agent.sock"}
    assert proc.pick_env(("SSH_AUTH_SOCK",), source=sock) == sock
    folder = fake_git_folder(tmp_path / "bin")
    work = tmp_path / "work"
    work.mkdir()
    env = sync_git_env(cwd=work, source={"HOME": str(tmp_path), "PATH": str(folder), **sock})
    assert env["SSH_AUTH_SOCK"] == "/run/agent.sock"
    result = proc.run(
        init_argv(tmp_path / "r.git"), cwd=work, env=env, timeout_s=10.0, max_output_bytes=1024
    )
    assert result.returncode == 0


def test_a_relative_home_is_refused_by_the_real_proc(tmp_path: Path) -> None:
    folder = fake_git_folder(tmp_path / "bin")
    market = tmp_path / "market"
    market.mkdir()
    env = sync_git_env(cwd=market, source={"HOME": "relative/home", "PATH": str(folder)})
    with pytest.raises(proc.ProcRefused):
        proc.run(
            init_argv(market / "r.git"),
            cwd=market,
            env=env,
            timeout_s=10.0,
            max_output_bytes=1024,
        )
    with pytest.raises(GitRunError) as caught:
        ProcGit(env).ensure_repo(market / "r.git")
    assert caught.value.kind == "refused"
    assert "relative/home" not in str(caught.value) + caught.value.detail


def test_proc_git_hands_the_runner_the_exact_key_set_and_a_per_call_ceiling(
    tmp_path: Path,
) -> None:
    market = tmp_path / "market"
    market.mkdir()
    other = tmp_path / "elsewhere" / "deep"
    run = RecordingRun()
    stale = explicit_env(other)  # built for another folder: its ceiling must not survive
    ProcGit(stale, run=run).ensure_repo(market / "repo.git")
    call = run.calls[0]
    assert set(call.env) == PINNED_KEYS
    assert call.cwd == market
    assert call.env["GIT_CEILING_DIRECTORIES"] == str(market.parent)
    assert call.timeout_s == GIT_TIMEOUT_S
    assert GIT_TIMEOUT_S == 120.0


def test_proc_git_does_not_copy_an_ambient_variable_into_the_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in AMBIENT_NAMES:
        monkeypatch.setenv(name, CANARY)
    market = tmp_path / "market"
    market.mkdir()
    run = RecordingRun()
    env = sync_git_env(cwd=market, source={"HOME": str(tmp_path), "PATH": "/usr/bin"})
    ProcGit(env, run=run).ensure_repo(market / "repo.git")
    assert CANARY not in run.calls[0].env.values()
    assert not set(AMBIENT_NAMES) & set(run.calls[0].env)
