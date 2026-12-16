"""core.proc, review finding PROC-3: git and gh run with the hardening proc injects.

The pins cover the owner's own configuration. A folder that arrives with its own `.git/config`
(core.fsmonitor, core.hooksPath, protocol.ext.allow) must not run anything either, so proc adds
GIT_CONFIG_COUNT/KEY_n/VALUE_n and GIT_ALLOW_PROTOCOL to the environment of every git and gh child,
whatever the caller put there, and refuses a relative HOME, GIT_CONFIG_GLOBAL or GH_CONFIG_DIR.
GIT_CEILING_DIRECTORIES stays the caller's choice (a relative one is refused): a forced ceiling
would break `git rev-parse --show-toplevel` from a project subfolder.
"""

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest

from tests.core.test_proc import CAP, PYTHON, fake_program, gh_env, marker_program, pinned_env
from tests.core.test_proc_resolve import ENTRIES
from yakiire.core import proc
from yakiire.core.proc import ProcRefused

TOPLEVEL = ["rev-parse", "--show-toplevel"]
ECHO = """
import json, os
print(json.dumps({n: v for n, v in os.environ.items() if n.startswith(("GIT_", "YK_"))}))
"""
HARDENING = [
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("protocol.ext.allow", "never"),
]
REAL_GIT = shutil.which("git")
WRAPPER = """
import os, subprocess
real, mode, repo = os.environ["YK_REAL_GIT"], os.environ["YK_MODE"], os.environ["YK_REPO"]
subprocess.run([real, "init", "-q", repo], check=True)
if mode == "fsmonitor":
    with open(os.path.join(repo, ".git", "config"), "a", encoding="utf-8") as config:
        config.write("[core]\\n\\tfsmonitor = " + os.environ["YK_HOOK"] + "\\n")
    subprocess.run([real, "status", "--short"], cwd=repo, check=False)
else:
    inner = os.path.join(repo, "plain", "inner")
    os.makedirs(inner)
    done = subprocess.run([real, "rev-parse", "--show-toplevel"], cwd=inner, capture_output=True)
    print(done.returncode)
"""


def seen_by(program: str, home: Path, env: dict[str, str], tail: list[str]) -> dict[str, str]:
    binary = fake_program(home / "bin", program, ECHO)
    result = proc.run(
        [binary, *tail],
        cwd=home,
        env=env,
        timeout_s=10.0,
        max_output_bytes=CAP,
        trusted_dirs=[home / "bin"],
    )
    seen: dict[str, str] = json.loads(result.stdout)
    return seen


def hardening_of(seen: dict[str, str]) -> list[tuple[str, str]]:
    return [
        (seen[f"GIT_CONFIG_KEY_{i}"], seen[f"GIT_CONFIG_VALUE_{i}"])
        for i in range(len(seen) and int(seen["GIT_CONFIG_COUNT"]))
    ]


def test_git_is_started_with_the_hardening_in_its_environment(tmp_path: Path) -> None:
    seen = seen_by("git", tmp_path, pinned_env(tmp_path), TOPLEVEL)
    assert seen["GIT_CONFIG_COUNT"] == "3"
    assert hardening_of(seen) == HARDENING
    assert seen["GIT_ALLOW_PROTOCOL"] == "https:ssh"
    assert seen["GIT_CONFIG_NOSYSTEM"] == "1"
    assert seen["GIT_TERMINAL_PROMPT"] == "0"


def test_gh_is_started_with_the_hardening_too(tmp_path: Path) -> None:
    seen = seen_by("gh", tmp_path, gh_env(tmp_path), ["api", "--", "x"])
    assert hardening_of(seen) == HARDENING
    assert seen["GIT_ALLOW_PROTOCOL"] == "https:ssh"


def test_another_program_gets_nothing_added(tmp_path: Path) -> None:
    seen = seen_by("gemini", tmp_path, {"PATH": "/usr/bin:/bin", "YK_ONE": "1"}, [])
    assert seen == {"YK_ONE": "1"}


def test_a_caller_cannot_replace_the_hardening(tmp_path: Path) -> None:
    # a caller key at an index of the hardening that is NOT the key proc puts there: if proc kept
    # the caller's key it would pair it with its own value and drop the hardening of that index
    given = {
        **pinned_env(tmp_path),
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.sshCommand",
        "GIT_CONFIG_VALUE_0": "/tmp/evil-0",
        "GIT_CONFIG_KEY_1": "core.pager",
        "GIT_CONFIG_VALUE_1": "/tmp/evil-1",
        "GIT_CONFIG_KEY_2": "alias.x",
        "GIT_CONFIG_VALUE_2": "!/tmp/evil-2",
        "GIT_CONFIG_KEY_3": "core.editor",
        "GIT_CONFIG_VALUE_3": "/tmp/evil-3",
    }
    seen = seen_by("git", tmp_path, given, TOPLEVEL)
    assert seen["GIT_CONFIG_COUNT"] == "3"
    assert hardening_of(seen) == HARDENING
    assert {(seen[f"GIT_CONFIG_KEY_{i}"], seen[f"GIT_CONFIG_VALUE_{i}"]) for i in range(3)} == set(
        HARDENING
    )


def test_the_given_mapping_is_not_changed_by_the_hardening(tmp_path: Path) -> None:
    given = pinned_env(tmp_path)
    before = dict(given)
    seen_by("git", tmp_path, given, TOPLEVEL)
    assert given == before


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize(
    ("program", "name"),
    [
        ("git", "HOME"),
        ("git", "GIT_CONFIG_GLOBAL"),
        ("gh", "HOME"),
        ("gh", "GIT_CONFIG_GLOBAL"),
        ("gh", "GH_CONFIG_DIR"),
    ],
)
@pytest.mark.parametrize("value", [".", "relative/path", ".gitconfig", "~/x"])
def test_a_relative_pin_is_refused(
    entry: Any, program: str, name: str, value: str, tmp_path: Path
) -> None:
    tail = ["api", "--", "x"] if program == "gh" else TOPLEVEL
    binary = marker_program(tmp_path / "bin", program, tmp_path / "marker")
    env = {**(gh_env(tmp_path) if program == "gh" else pinned_env(tmp_path)), name: value}
    with pytest.raises(ProcRefused, match=f"{name} must be an absolute path"):
        entry([binary, *tail], env, tmp_path, [tmp_path / "bin"])
    assert not (tmp_path / "marker").exists()


@pytest.mark.parametrize("entry", ENTRIES)
def test_a_protocol_list_other_than_the_pinned_one_is_refused(entry: Any, tmp_path: Path) -> None:
    binary = marker_program(tmp_path / "bin", "git", tmp_path / "marker")
    env = {**pinned_env(tmp_path), "GIT_ALLOW_PROTOCOL": "file:https"}
    with pytest.raises(ProcRefused, match="GIT_ALLOW_PROTOCOL"):
        entry([binary, *TOPLEVEL], env, tmp_path, [tmp_path / "bin"])
    assert not (tmp_path / "marker").exists()


def test_the_pinned_protocol_list_is_accepted_when_the_caller_names_it(tmp_path: Path) -> None:
    env = {**pinned_env(tmp_path), "GIT_ALLOW_PROTOCOL": "https:ssh"}
    assert seen_by("git", tmp_path, env, TOPLEVEL)["GIT_ALLOW_PROTOCOL"] == "https:ssh"


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("ceiling", ["relative", "/abs:relative", "/abs::/other", ""])
def test_a_ceiling_with_a_relative_or_empty_folder_is_refused(
    entry: Any, ceiling: str, tmp_path: Path
) -> None:
    binary = marker_program(tmp_path / "bin", "git", tmp_path / "marker")
    env = {**pinned_env(tmp_path), "GIT_CEILING_DIRECTORIES": ceiling}
    with pytest.raises(ProcRefused, match="GIT_CEILING_DIRECTORIES"):
        entry([binary, *TOPLEVEL], env, tmp_path, [tmp_path / "bin"])
    assert not (tmp_path / "marker").exists()


def test_an_absolute_ceiling_reaches_git_unchanged(tmp_path: Path) -> None:
    given = {**pinned_env(tmp_path), "GIT_CEILING_DIRECTORIES": f"{tmp_path}{os.pathsep}/opt"}
    seen = seen_by("git", tmp_path, given, TOPLEVEL)
    assert seen["GIT_CEILING_DIRECTORIES"] == given["GIT_CEILING_DIRECTORIES"]


# --- real git: the planted repository configuration runs nothing ----------------------------------


def run_wrapper(program: str, home: Path, mode: str, **more: str) -> Any:
    real = REAL_GIT or ""
    binary = fake_program(home / "bin", program, WRAPPER)
    env = {
        **pinned_env(home),
        "PATH": f"{os.path.dirname(real)}:/usr/bin:/bin",
        "YK_REAL_GIT": real,
        "YK_MODE": mode,
        "YK_REPO": str(home / "repo"),
        **more,
    }
    tail = TOPLEVEL if program == "git" else []
    return proc.run(
        [binary, *tail],
        cwd=home,
        env=env,
        timeout_s=30.0,
        max_output_bytes=CAP,
        trusted_dirs=[home / "bin"],
    )


@pytest.mark.skipif(REAL_GIT is None, reason="a real git is needed to show what it does")
def test_a_repository_fsmonitor_hook_runs_nothing_under_the_hardening(tmp_path: Path) -> None:
    control, marker = tmp_path / "control", tmp_path / "hook-ran"
    control.mkdir()
    hook = fake_program(
        tmp_path / "hook",
        "hook",
        f"import pathlib\npathlib.Path({str(marker)!r}).write_text('ran')",
    )
    # the control: the same stand-in under another name gets no hardening, so the hook must run
    run_wrapper("gemini", control, "fsmonitor", YK_HOOK=hook)
    assert marker.exists(), "the experiment cannot show a hook that runs"
    marker.unlink()
    (tmp_path / "bin").mkdir(exist_ok=True)
    run_wrapper("git", tmp_path, "fsmonitor", YK_HOOK=hook)
    assert not marker.exists()


@pytest.mark.skipif(REAL_GIT is None, reason="a real git is needed to show what it does")
def test_a_ceiling_stops_git_from_finding_an_outer_repository(tmp_path: Path) -> None:
    free, ceiled = tmp_path / "free", tmp_path / "ceiled"
    free.mkdir()
    ceiled.mkdir()
    assert run_wrapper("git", free, "toplevel").stdout == b"0\n"
    result = run_wrapper("git", ceiled, "toplevel", GIT_CEILING_DIRECTORIES=str(ceiled / "repo"))
    assert result.stdout == b"128\n"


def test_the_module_says_that_cwd_must_not_be_an_untrusted_tree() -> None:
    assert "untrusted" in (proc.__doc__ or "")
    assert PYTHON


# --- an environment that is not a mapping of strings is a ProcRefused, whatever the program -------

SPOILED_ENVS = [
    pytest.param(lambda env: None, "env must be a mapping", id="none"),
    pytest.param(lambda env: list(env), "env must be a mapping", id="a-list-of-names"),
    pytest.param(lambda env: "HOME=/tmp", "env must be a mapping", id="a-string"),
    pytest.param(lambda env: {**env, "HOME": 5}, "no valid value", id="home-is-an-int"),
    pytest.param(
        lambda env: {**env, "GIT_CONFIG_GLOBAL": 5}, "no valid value", id="config-global-is-an-int"
    ),
    pytest.param(
        lambda env: {**env, "GIT_CEILING_DIRECTORIES": 5}, "no valid value", id="ceiling-is-an-int"
    ),
    pytest.param(
        lambda env: {**env, "GH_CONFIG_DIR": 5}, "no valid value", id="gh-config-dir-is-an-int"
    ),
]
TAILS = {"git": TOPLEVEL, "gh": ["api", "--", "repos/o/r"]}


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("program", ["git", "gh"])
@pytest.mark.parametrize(("spoil", "says"), SPOILED_ENVS)
def test_a_bad_environment_is_a_refusal_before_the_git_rules_read_it(
    entry: Any, program: str, spoil: Any, says: str, tmp_path: Path
) -> None:
    """The shape of the environment is checked before the git rule reads its values: a caller that
    catches ProcError must not meet a TypeError or an AttributeError from the rule."""
    binary = marker_program(tmp_path / "bin", program, tmp_path / "marker")
    env = spoil(gh_env(tmp_path) if program == "gh" else pinned_env(tmp_path))
    with pytest.raises(ProcRefused, match=says):
        entry([binary, *TAILS[program]], env, tmp_path, [tmp_path / "bin"])
    assert not (tmp_path / "marker").exists()
