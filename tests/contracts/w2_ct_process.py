"""The child of the dynamic half of CT-01: run the lanes' surfaces under an audit hook.

Run as `python -I w2_ct_process.py SPEC`. The hook (PEP 578) is in place before the package is
imported. Of a start it keeps the program, the first words and some yes/no facts about the
environment; the environment itself is never written anywhere. It stands alone on purpose: with
`-I` nothing of the test suite is on its path.
"""

import json
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

CANARY = "YK_CT_CANARY"
# event -> where the words and the environment are among its arguments
STARTS = {"subprocess.Popen": (1, 3), "os.posix_spawn": (1, 2), "os.exec": (1, 2)}
SHELL_STARTS = ("os.system", "os.spawn", "os.startfile", "pty.spawn")


def facts(argv: Any, env: Any) -> dict[str, object]:
    words = [os.fsdecode(word) for word in argv]
    out: dict[str, object] = {
        "program": os.path.basename(words[0]),
        "words": words[1:4],
        "is_python": words[0] == sys.executable,
        "env_explicit": env is not None,
        "inherited": False,
        "git_pinned": False,
        "gh_pinned": False,
    }
    if env is None:
        return out
    held = {os.fsdecode(k): os.fsdecode(v) for k, v in env.items()}
    pinned = (
        held.get("GIT_CONFIG_NOSYSTEM") == "1"
        and held.get("GIT_TERMINAL_PROMPT") == "0"
        and all(os.path.isabs(held.get(name, "")) for name in ("HOME", "GIT_CONFIG_GLOBAL"))
    )
    out["inherited"] = CANARY in held
    out["git_pinned"] = pinned
    out["gh_pinned"] = pinned and os.path.isabs(held.get("GH_CONFIG_DIR", ""))
    return out


class Recorder:
    def __init__(self) -> None:
        self.surface = "<import>"
        self.events: list[dict[str, object]] = []

    def __call__(self, event: str, args: tuple[Any, ...]) -> None:
        if event in STARTS:
            words, env = STARTS[event]
            found = facts(args[words], args[env])
        elif event in SHELL_STARTS:
            found = {}
        else:
            return
        self.events.append({"surface": self.surface, "event": event, **found})


def run_cli(commands: list[list[str]]) -> list[dict[str, object]]:
    from typer.testing import CliRunner

    from yakiire.cli import app

    done = []
    for args in commands:
        result = CliRunner().invoke(app, args)
        crashed = result.exception is not None and not isinstance(result.exception, SystemExit)
        usage = "Usage:" in result.output and result.exit_code == 2
        done.append(
            {"args": args, "exit_code": result.exit_code, "crashed": crashed, "usage": usage}
        )
    return done


def run_install_engine(spec: dict[str, str]) -> None:
    """The install lane has no command on the root command line: call its program-starting
    pieces as they are built, with their own argv and environment builders."""
    from yakiire.core import proc
    from yakiire.install.runner import Runner
    from yakiire.install.skillstore import exclude_block
    from yakiire.install.sync.gitrun import ProcGit, sync_git_env
    from yakiire.install.sync.spawn import background_env, background_sync_argv

    repo, home = Path(spec["repo"]), Path(spec["home"])
    env = {"PATH": os.environ["PATH"], "HOME": str(home)}
    Runner(env=env, cwd=repo).run(["claude", "--version"])
    ProcGit(sync_git_env(cwd=repo)).ensure_repo(Path(spec["cache"]))
    getattr(exclude_block, spec["exclude_function"])(repo, ["demo"], home=home)
    pid = proc.spawn_detached(
        background_sync_argv(), cwd=repo, env=background_env(), log_path=Path(spec["log"])
    )
    os.waitpid(pid, 0)


def run_gh(spec: dict[str, str]) -> None:
    """The GitHub adapter is called as it is built: it makes the arguments and the environment,
    and the runner handed to it starts the program through `core.proc`."""
    from yakiire.core import proc
    from yakiire.market.ci_model import CiEvent
    from yakiire.market.gh_env import github_from_env, temp_gh_config_dir
    from yakiire.market.github import GhReply

    def runner(
        args: Sequence[str], *, env: Mapping[str, str], timeout_s: float, max_output_bytes: int
    ) -> GhReply:
        done = proc.run(
            ["gh", *args],
            cwd=spec["cwd"],
            env=env,
            timeout_s=timeout_s,
            max_output_bytes=max_output_bytes,
        )
        return GhReply(done.returncode, done.stdout.decode(), done.stderr.decode())

    ambient = {"PATH": os.environ["PATH"], "GH_TOKEN": "stand-in"}
    with temp_gh_config_dir() as config_dir:
        port = github_from_env(
            ambient, runner=runner, config_dir=config_dir, event=CiEvent.PUSH, offline=False
        )
        assert port is not None, "no `gh` on the PATH of the sandbox"
        assert port.codeowners_errors("owner/name", "a" * 40) == ()


def main(path: str) -> int:
    spec = json.loads(Path(path).read_text(encoding="utf-8"))
    os.environ[CANARY] = "1"
    recorder = Recorder()
    sys.addaudithook(recorder)
    runs: dict[str, list[dict[str, object]]] = {}
    for surface, commands in spec["cli"].items():
        recorder.surface = surface
        runs[surface] = run_cli(commands)
    recorder.surface = "install"
    run_install_engine(spec["install"])
    recorder.surface = "gh"
    run_gh(spec["gh"])
    sys.stdout.write(json.dumps({"runs": runs, "events": recorder.events}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
