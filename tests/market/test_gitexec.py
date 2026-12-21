"""GitExec and the git environment: one process-start site, a built environment, quiet errors.

What is pinned here:

- `gitexec.py` reads `core.proc.run` exactly once and no other market file reads it; it starts no
  process in any other way.
- `git_env` and `default_git_env` carry the five pinned variables and nothing else. An ambient
  GIT_DIR, GIT_INDEX_FILE, GIT_WORK_TREE or YAKIIRE_* variable never reaches git, and a call may not
  replace a pinned variable or name GIT_DIR or GIT_WORK_TREE.
- The test repository builder ignores a global git configuration with another default branch and
  commit signing switched on (the control shows that configuration does bite when git reads it).
- Standard input reaches git, `env_extra` lives for one call, and the env mapping is copied.
- Every failure is `GitError('git <verb> failed (exit N)')` with no argument, ref, folder or HOME in
  the text; the first stderr line (or the text of the proc error) is on `detail` only. A refusal of
  proc, a missing program, a timeout and an output cap all end as GitError with exit -1.

Git is started by `core.proc` only. The tests that use a real repository carry the `git` marker.
"""

import os
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.market.support import fixtures, gitrepo, scan
from yakiire.core import proc
from yakiire.market.errors import ConfigError, GitError
from yakiire.market.gitexec import (
    DEFAULT_LIMITS,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_TIMEOUT_S,
    GitExec,
    GitLimits,
    default_git_env,
    git_env,
)

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PINNED_NAMES = {
    "HOME",
    "PATH",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_TERMINAL_PROMPT",
}
MARKER = "--end-of-options"
PAYLOAD = b"payload for the stdin test\n"
HOSTILE_CONFIG = (
    "[init]\n\tdefaultBranch = trunk\n[commit]\n\tgpgsign = true\n[tag]\n\tgpgsign = true\n"
    "[gpg]\n\tprogram = /nonexistent/gpg-for-the-test\n[user]\n\tsigningkey = DEADBEEF\n"
)


@pytest.fixture
def repo(tmp_path: Path) -> gitrepo.Repo:
    return gitrepo.make_repo(tmp_path)


# --- the one process-start site --------------------------------------------------------------


def test_gitexec_reads_proc_run_once_and_no_other_market_file_reads_it() -> None:
    gitexec = scan.MARKET_DIR / "gitexec.py"
    others = {
        path.name: scan.proc_run_calls(path)
        for path in scan.python_files(scan.MARKET_DIR)
        if path != gitexec
    }
    assert scan.proc_run_calls(gitexec) == 1
    assert others != {}
    assert set(others.values()) == {0}


def test_gitexec_starts_no_process_in_any_other_way() -> None:
    assert scan.process_starts(scan.MARKET_DIR / "gitexec.py") == []


# --- the environment -------------------------------------------------------------------------


def test_git_env_is_the_five_pinned_variables() -> None:
    env = git_env(home=Path("/h"), config_global=Path("/h/gitconfig"), path="/usr/bin:/bin")
    assert env == {
        "HOME": "/h",
        "PATH": "/usr/bin:/bin",
        "GIT_CONFIG_GLOBAL": "/h/gitconfig",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }


def test_git_env_adds_extra_variables_and_leaves_the_mapping_it_was_given_alone() -> None:
    extra = {"GIT_INDEX_FILE": "/tmp/index", "GIT_AUTHOR_NAME": "A"}
    env = git_env(home=Path("/h"), config_global=Path("/c"), path="/bin", extra=extra)
    assert set(env) == PINNED_NAMES | {"GIT_INDEX_FILE", "GIT_AUTHOR_NAME"}
    assert env["GIT_INDEX_FILE"] == "/tmp/index"
    assert extra == {"GIT_INDEX_FILE": "/tmp/index", "GIT_AUTHOR_NAME": "A"}


@pytest.mark.parametrize("name", [*sorted(PINNED_NAMES), "GIT_DIR", "GIT_WORK_TREE"])
def test_git_env_refuses_an_extra_variable_that_replaces_a_pin_or_names_another_repository(
    name: str,
) -> None:
    with pytest.raises(ValueError, match=name) as caught:
        git_env(
            home=Path("/h"), config_global=Path("/c"), path="/bin", extra={name: "secret-value"}
        )
    assert "secret-value" not in str(caught.value)


def test_default_git_env_takes_home_path_and_the_config_pin_from_the_source() -> None:
    source = {"HOME": "/home/u", "PATH": "/usr/bin", "GIT_CONFIG_GLOBAL": "/home/u/other"}
    assert default_git_env(source) == {
        "HOME": "/home/u",
        "PATH": "/usr/bin",
        "GIT_CONFIG_GLOBAL": "/home/u/other",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }


def test_default_git_env_points_the_config_at_home_dot_gitconfig_when_it_is_not_set() -> None:
    env = default_git_env({"HOME": "/home/u", "PATH": "/usr/bin"})
    assert env["GIT_CONFIG_GLOBAL"] == "/home/u/.gitconfig"


@pytest.mark.parametrize(
    "ambient",
    [
        "GIT_DIR",
        "GIT_INDEX_FILE",
        "GIT_WORK_TREE",
        "GIT_AUTHOR_NAME",
        "GIT_CONFIG_COUNT",
        "GIT_ALLOW_PROTOCOL",
        "YAKIIRE_HOME",
        "YAKIIRE_TOKEN",
        "PYTHONPATH",
    ],
)
def test_default_git_env_never_passes_an_ambient_variable(ambient: str) -> None:
    source = {"HOME": "/home/u", "PATH": "/usr/bin", ambient: "/ambient/value"}
    env = default_git_env(source)
    assert set(env) == PINNED_NAMES
    assert "/ambient/value" not in env.values()


@pytest.mark.parametrize(
    ("source", "missing"),
    [
        ({"PATH": "/private/bin"}, "HOME"),
        ({"HOME": "", "PATH": "/private/bin"}, "HOME"),
        ({"HOME": "/private/home"}, "PATH"),
        ({"HOME": "/private/home", "PATH": ""}, "PATH"),
    ],
)
def test_default_git_env_without_home_or_path_is_a_config_error_naming_the_key_only(
    source: dict[str, str], missing: str
) -> None:
    with pytest.raises(ConfigError) as caught:
        default_git_env(source)
    assert missing in str(caught.value)
    assert "/private" not in str(caught.value)


def test_git_limits_default_to_30_seconds_and_64_mib_and_refuse_nonsense() -> None:
    assert (DEFAULT_LIMITS.timeout_s, DEFAULT_LIMITS.max_output_bytes) == (30.0, 64 * 1024 * 1024)
    assert (DEFAULT_TIMEOUT_S, DEFAULT_MAX_OUTPUT_BYTES) == (30.0, 64 * 1024 * 1024)
    for bad in (0.0, -1.0, float("inf"), float("nan")):
        with pytest.raises(ValueError, match="timeout_s"):
            GitLimits(timeout_s=bad)
    with pytest.raises(ValueError, match="max_output_bytes"):
        GitLimits(max_output_bytes=0)


# --- real git: stdin, ambient variables, one-call extras -------------------------------------


@pytest.mark.git
def test_standard_input_reaches_git(repo: gitrepo.Repo) -> None:
    runner = GitExec(repo.git_dir, env=repo.env)
    printed = runner.run(["hash-object", "-w", "--stdin", "--no-filters"], stdin=PAYLOAD)
    assert printed == f"{gitrepo.oid_of('blob', PAYLOAD)}\n".encode()
    assert runner.run(["show", MARKER, gitrepo.oid_of("blob", PAYLOAD)]) == PAYLOAD


@pytest.mark.git
def test_ambient_git_variables_in_the_process_environment_never_reach_git(
    repo: gitrepo.Repo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ambient_index = tmp_path / "ambient-index"
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "no-such-repository"))
    monkeypatch.setenv("GIT_WORK_TREE", str(tmp_path / "no-such-tree"))
    monkeypatch.setenv("GIT_INDEX_FILE", str(ambient_index))
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / "yakiire-home"))
    monkeypatch.setenv("HOME", str(repo.home))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(repo.config))
    env = default_git_env()
    assert set(env) == PINNED_NAMES
    runner = GitExec(repo.git_dir, env=env)
    printed = runner.run(["rev-parse", "--git-dir"]).decode().strip()
    assert Path(printed).resolve() == repo.git_dir.resolve()
    runner.run(["read-tree", "--empty"])
    assert not ambient_index.exists()
    assert (repo.git_dir / "index").exists()


@pytest.mark.git
def test_env_extra_lives_for_one_call_and_cannot_replace_a_pin(
    repo: gitrepo.Repo, tmp_path: Path
) -> None:
    runner = GitExec(repo.git_dir, env=repo.env)
    temporary = tmp_path / "temporary-index"
    runner.run(["read-tree", "--empty"], env_extra={"GIT_INDEX_FILE": str(temporary)})
    assert temporary.exists()
    assert not (repo.git_dir / "index").exists()
    runner.run(["read-tree", "--empty"])
    assert (repo.git_dir / "index").exists()
    with pytest.raises(ValueError, match="HOME"):
        runner.run(["read-tree", "--empty"], env_extra={"HOME": str(tmp_path)})


@pytest.mark.git
def test_the_env_mapping_is_copied_when_the_runner_is_built(repo: gitrepo.Repo) -> None:
    env = dict(repo.env)
    runner = GitExec(repo.git_dir, env=env)
    env.clear()
    assert runner.run(["rev-parse", "--is-inside-work-tree"]) == b"false\n"


# --- the builder does not read the machine's git configuration --------------------------------


@pytest.mark.git
def test_a_global_gitconfig_with_another_branch_and_signing_does_not_break_the_builder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hostile_home = tmp_path / "hostile-home"
    hostile_home.mkdir()
    hostile_config = hostile_home / "gitconfig"
    hostile_config.write_text(HOSTILE_CONFIG, encoding="utf-8")
    hostile_env = {
        "HOME": str(hostile_home),
        "PATH": gitrepo.absolute_path_variable(),
        "GIT_CONFIG_GLOBAL": str(hostile_config),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    control = tmp_path / "control.git"
    control.mkdir()
    proc.run(
        ["git", "init", "--bare", "-q"],
        cwd=control,
        env=hostile_env,
        timeout_s=gitrepo.TIMEOUT_S,
        max_output_bytes=gitrepo.MAX_OUTPUT_BYTES,
    )
    assert (control / "HEAD").read_text(encoding="ascii") == "ref: refs/heads/trunk\n"

    monkeypatch.setenv("HOME", hostile_env["HOME"])
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", hostile_env["GIT_CONFIG_GLOBAL"])
    built_root = tmp_path / "built"
    built_root.mkdir()
    built = gitrepo.make_repo(built_root)
    when = datetime(2026, 3, 4, 5, 6, 7, tzinfo=UTC)
    data = b"data\n"
    commit = gitrepo.commit_files(built, {"f.txt": data}, "subject", when)

    tree = gitrepo.oid_of(
        "tree", gitrepo.tree_body({"f.txt": ("100644", gitrepo.oid_of("blob", data))})
    )
    expected = gitrepo.oid_of("commit", gitrepo.commit_body(tree, [], "subject", when))
    assert commit == expected
    assert (built.git_dir / "HEAD").read_text(encoding="ascii") == "ref: refs/heads/main\n"
    assert (built.git_dir / "refs" / "heads" / "main").read_text(encoding="ascii") == f"{commit}\n"


# --- the errors ------------------------------------------------------------------------------


@pytest.mark.git
def test_a_failing_git_call_is_a_git_error_whose_text_has_no_argument_and_no_path(
    repo: gitrepo.Repo,
) -> None:
    runner = GitExec(repo.git_dir, env=repo.env)
    with pytest.raises(GitError) as caught:
        runner.run(["rev-parse", "--verify", MARKER, "secret-ref-name-xyz^{commit}"])
    error = caught.value
    assert str(error) == "git rev-parse failed (exit 128)"
    assert (error.verb, error.returncode) == ("rev-parse", 128)
    assert error.detail != ""
    assert len(error.detail) <= 200
    assert "\n" not in error.detail
    for hidden in (str(repo.git_dir), str(repo.home), "secret-ref-name-xyz", "--verify", MARKER):
        assert hidden not in str(error)


@pytest.mark.git
def test_a_relative_git_dir_is_refused_by_proc_and_becomes_a_git_error(
    repo: gitrepo.Repo,
) -> None:
    runner = GitExec(Path("relative-dir.git"), env=repo.env, cwd=repo.git_dir)
    with pytest.raises(GitError) as caught:
        runner.run(["rev-parse", "--is-inside-work-tree"])
    error = caught.value
    assert str(error) == "git rev-parse failed (exit -1)"
    assert isinstance(error.__cause__, proc.ProcRefused)
    assert str(repo.home) not in str(error)
    assert str(repo.home) not in error.detail


@pytest.mark.git
def test_an_environment_without_the_nosystem_pin_is_refused_by_proc_and_becomes_a_git_error(
    repo: gitrepo.Repo,
) -> None:
    env = {name: value for name, value in repo.env.items() if name != "GIT_CONFIG_NOSYSTEM"}
    runner = GitExec(repo.git_dir, env=env)
    with pytest.raises(GitError) as caught:
        runner.run(["rev-parse", "--is-inside-work-tree"])
    assert str(caught.value) == "git rev-parse failed (exit -1)"
    assert isinstance(caught.value.__cause__, proc.ProcRefused)
    assert "GIT_CONFIG_NOSYSTEM" in caught.value.detail


@pytest.mark.git
@pytest.mark.parametrize(
    ("args", "text"),
    [
        (["not-a-subcommand"], "git not-a-subcommand failed (exit -1)"),
        (["--exec-path=/secret/place"], "git command failed (exit -1)"),
        (["/etc/passwd"], "git command failed (exit -1)"),
        ([], "git command failed (exit -1)"),
    ],
)
def test_the_verb_in_the_error_text_is_a_word_or_the_word_command(
    repo: gitrepo.Repo, args: list[str], text: str
) -> None:
    runner = GitExec(repo.git_dir, env=repo.env)
    with pytest.raises(GitError) as caught:
        runner.run(args)
    assert str(caught.value) == text


def test_a_missing_git_program_becomes_a_git_error(tmp_path: Path) -> None:
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir()
    env = git_env(home=tmp_path, config_global=tmp_path / "gitconfig", path=str(empty_bin))
    runner = GitExec(tmp_path, env=env)
    with pytest.raises(GitError) as caught:
        runner.run(["rev-parse", "--is-inside-work-tree"])
    assert str(caught.value) == "git rev-parse failed (exit -1)"
    assert isinstance(caught.value.__cause__, proc.ProgramNotFound)


def test_a_git_that_does_not_finish_in_time_becomes_a_git_error(tmp_path: Path) -> None:
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()
    fake_git = fake_bin / "git"
    fake_git.write_text("#!/bin/sh\nexec sleep 30\n", encoding="utf-8")
    fake_git.chmod(fake_git.stat().st_mode | stat.S_IXUSR)
    path = os.pathsep.join([str(fake_bin), gitrepo.absolute_path_variable()])
    env = git_env(home=tmp_path, config_global=tmp_path / "gitconfig", path=path)
    runner = GitExec(tmp_path, env=env, limits=GitLimits(timeout_s=0.5))
    with pytest.raises(GitError) as caught:
        runner.run(["rev-parse", "--is-inside-work-tree"])
    assert str(caught.value) == "git rev-parse failed (exit -1)"
    assert isinstance(caught.value.__cause__, proc.ProcTimeout)


@pytest.mark.git
def test_a_git_that_prints_more_than_the_cap_becomes_a_git_error(repo: gitrepo.Repo) -> None:
    runner = GitExec(repo.git_dir, env=repo.env, limits=GitLimits(max_output_bytes=1))
    with pytest.raises(GitError) as caught:
        runner.run(["hash-object", "-w", "--stdin", "--no-filters"], stdin=PAYLOAD)
    assert str(caught.value) == "git hash-object failed (exit -1)"
    assert isinstance(caught.value.__cause__, proc.OutputTooLarge)
