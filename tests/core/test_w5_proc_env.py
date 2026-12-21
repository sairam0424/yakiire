"""W5-U13: the environment rules of `core.proc` that name variables (PROC-5, PROC-10).

PROC-5: `pick_env` used to hand over any valid name, so a caller that listed `LD_PRELOAD` or
`GIT_SSH_COMMAND` got the code-loading and program-naming variables of the real environment. It now
refuses a name of `core.proc_env` by its index, never by name, whether or not the source has it. The
mapping a caller builds itself and hands to `run` is not filtered (a decision, see "Known limits" in
`core/proc.py`).

PROC-10: `cosign` joins PROGRAM_NAMES with an environment rule of its own: HOME is set and absolute,
TUF_ROOT (when present) is absolute, and no COSIGN_* or SIGSTORE_* variable travels in the
environment (cosign takes its configuration in argv). Every cosign call below goes through the real
`proc.run` and a stub executable on an absolute PATH; a refusal is shown to have started nothing.
"""

import importlib
import json
import sys
from pathlib import Path
from typing import Final

import pytest

from yakiire.core import proc
from yakiire.core.proc import ProcRefused

TIMEOUT_S: Final = 30.0
CAP: Final = 1_048_576
LEAK: Final = "yk-w5-u13-value-4f2a"
# the literal minimum of PROC-5: the module list may hold more, never less
MINIMAL_DENIED: Final = (
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "BASH_ENV",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG_COUNT",
    "BASH_FUNC_x%%",
)
PREFIXED: Final = (
    "LD_AUDIT",
    "DYLD_FRAMEWORK_PATH",
    "BASH_FUNC_ls%%",
    "GIT_CONFIG_KEY_0",
    "GIT_CONFIG_VALUE_12",
)
PICKABLE: Final = ("PATH", "HOME", "GIT_CONFIG_GLOBAL", "GIT_OPTIONAL_LOCKS", "LC_ALL", "LDFLAGS")
STUB_ENV_DUMP: Final = """
import json, os
print(json.dumps({n: os.environ.get(n) for n in ("PYTHONPATH", "NODE_OPTIONS", "GIT_SSH_COMMAND")}))
"""


def stub(folder: Path, name: str, body: str) -> Path:
    """An executable called `name`, run by the running Python, in `folder` (an absolute folder)."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def marker_stub(folder: Path, name: str, marker: Path) -> None:
    stub(folder, name, f"import pathlib\npathlib.Path({str(marker)!r}).write_text('started')")


def run_program(argv: list[str], home: Path, env: dict[str, str]) -> proc.RunResult:
    return proc.run(argv, cwd=home, env=env, timeout_s=TIMEOUT_S, max_output_bytes=CAP)


# --- PROC-5: pick_env refuses a denied name by its index -----------------------------------------


@pytest.mark.parametrize("name", [*MINIMAL_DENIED, *PREFIXED])
def test_pick_env_refuses_a_denied_name_by_index_only(name: str) -> None:
    with pytest.raises(ProcRefused) as caught:
        proc.pick_env(["PATH", name], source={"PATH": "/usr/bin", name: LEAK})
    assert str(caught.value) == "environment variable name number 1 is not allowed"
    assert name not in str(caught.value)
    assert LEAK not in str(caught.value)


@pytest.mark.parametrize("name", [*MINIMAL_DENIED, *PREFIXED])
def test_pick_env_refuses_a_denied_name_the_source_does_not_have(name: str) -> None:
    with pytest.raises(ProcRefused, match="number 0 is not allowed"):
        proc.pick_env([name], source={})


def test_pick_env_still_picks_the_names_that_callers_need() -> None:
    source = {name: f"value-of-{name}" for name in PICKABLE}
    assert proc.pick_env(PICKABLE, source=source) == source


def test_pick_env_checks_the_real_environment_the_same_way(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTHONSTARTUP", LEAK)
    with pytest.raises(ProcRefused) as caught:
        proc.pick_env(["PYTHONSTARTUP"])
    assert LEAK not in str(caught.value)


def test_the_literal_minimum_is_inside_the_lists_of_proc_env() -> None:
    proc_env = importlib.import_module("yakiire.core.proc_env")
    assert isinstance(proc_env.DENIED_ENV_NAMES, frozenset)
    assert isinstance(proc_env.DENIED_ENV_PREFIXES, tuple)
    for name in MINIMAL_DENIED:
        listed = name in proc_env.DENIED_ENV_NAMES or name.startswith(proc_env.DENIED_ENV_PREFIXES)
        assert listed, "a name of the PROC-5 minimum is missing from the module lists"
        assert proc_env.is_denied_env_name(name)
    for name in PICKABLE:
        assert not proc_env.is_denied_env_name(name)


def test_run_does_not_filter_an_environment_the_caller_built(tmp_path: Path) -> None:
    folder = tmp_path / "bin"
    stub(folder, "codex", STUB_ENV_DUMP)
    env = {
        "PATH": str(folder),
        "HOME": str(tmp_path),
        "PYTHONPATH": "/nonexistent-yk-w5",
        "NODE_OPTIONS": "--no-warnings",
        "GIT_SSH_COMMAND": "ssh -q",
    }
    seen = json.loads(run_program(["codex"], tmp_path, env).stdout)
    assert seen == {
        "PYTHONPATH": "/nonexistent-yk-w5",
        "NODE_OPTIONS": "--no-warnings",
        "GIT_SSH_COMMAND": "ssh -q",
    }


# --- PROC-10: cosign is a program with an environment rule of its own ----------------------------


def test_cosign_is_one_of_the_programs() -> None:
    assert "cosign" in proc.PROGRAM_NAMES


def test_cosign_runs_with_an_absolute_home_and_an_absolute_tuf_root(tmp_path: Path) -> None:
    folder = tmp_path / "bin"
    stub(folder, "cosign", "print('cosign ran')")
    env = {"PATH": str(folder), "HOME": str(tmp_path), "TUF_ROOT": str(tmp_path / "tuf")}
    result = run_program(["cosign", "version"], tmp_path, env)
    assert result.returncode == 0
    assert result.stdout == b"cosign ran\n"


def test_cosign_runs_with_a_home_alone(tmp_path: Path) -> None:
    folder = tmp_path / "bin"
    stub(folder, "cosign", "print('cosign ran')")
    result = run_program(
        ["cosign", "version"], tmp_path, {"PATH": str(folder), "HOME": str(tmp_path)}
    )
    assert result.stdout == b"cosign ran\n"


ABSOLUTE: Final = "<an absolute folder>"  # replaced by a folder of the test
REFUSED_ENVS = [
    pytest.param({"HOME": "relative/home"}, id="relative-home"),
    pytest.param({"HOME": ""}, id="empty-home"),
    pytest.param({}, id="no-home"),
    pytest.param({"HOME": ABSOLUTE, "TUF_ROOT": "relative/tuf"}, id="relative-tuf-root"),
    pytest.param({"HOME": ABSOLUTE, "TUF_ROOT": ""}, id="empty-tuf-root"),
    pytest.param({"HOME": ABSOLUTE, "COSIGN_PASSWORD": LEAK}, id="cosign-variable"),
    pytest.param({"HOME": ABSOLUTE, "COSIGN_": LEAK}, id="bare-cosign-prefix"),
    pytest.param({"HOME": ABSOLUTE, "SIGSTORE_ID_TOKEN": LEAK}, id="sigstore-variable"),
]


@pytest.mark.parametrize("extra", REFUSED_ENVS)
def test_cosign_is_refused_by_rule_and_nothing_starts(
    tmp_path: Path, extra: dict[str, str]
) -> None:
    folder = tmp_path / "bin"
    marker = tmp_path / "started"
    marker_stub(folder, "cosign", marker)
    env = {"PATH": str(folder)}
    env.update({k: str(tmp_path) if v == ABSOLUTE else v for k, v in extra.items()})
    with pytest.raises(ProcRefused) as caught:
        run_program(["cosign", "version"], tmp_path, env)
    assert str(caught.value).startswith("cosign is refused: ")
    assert LEAK not in str(caught.value)
    assert not marker.exists()


def test_the_cosign_rule_does_not_apply_to_another_program(tmp_path: Path) -> None:
    folder = tmp_path / "bin"
    stub(folder, "codex", "print('codex ran')")
    env = {"PATH": str(folder), "HOME": "relative/home", "COSIGN_PASSWORD": LEAK, "TUF_ROOT": "x"}
    assert run_program(["codex"], tmp_path, env).stdout == b"codex ran\n"
