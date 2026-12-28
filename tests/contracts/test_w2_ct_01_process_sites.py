"""CT-01: the places that start a program, read in the source; some surfaces are also watched at
run time."""

import ast
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Final

import pytest

from tests.contracts.helpers_b import parse_source, relative_source, source_files
from tests.contracts.starters_b import Starters, collect
from yakiire.core import proc
from yakiire.telemetry.cli import app as telemetry_app

REPO: Final = Path(__file__).resolve().parents[2]
PROBE: Final = Path(__file__).with_name("w2_ct_process.py")
PROC: Final = "core/proc.py"
CLAUDE_VALIDATE: Final = "core/lint/claude_validate.py"
LEGACY: Final = "telemetry/cli.py"
PROC_STARTERS: Final = ("run", "spawn_detached", "exec_replace")
PIPELINE: Final = (
    ("init",),
    ("enable",),
    ("ingest", "--spool"),
    ("rollup",),
    ("leaders",),
    ("doctor",),
    ("prune",),
)
SHELLS: Final = frozenset({"sh", "bash", "zsh", "dash", "cmd.exe"})
# everything the scanner files outside `core/proc.py`, as (file, function, what): a start it
# sees through `asyncio`, `multiprocessing` or `webbrowser` is one entry more.
# `telemetry/transcripts.py` reads transcripts in worker processes.
LISTED_OUTSIDE_PROC: Final = frozenset(
    {
        (CLAUDE_VALIDATE, "<module>", "import subprocess"),
        (CLAUDE_VALIDATE, "_execute", "subprocess.Popen"),
        (CLAUDE_VALIDATE, "_end_group", "subprocess.Popen"),
        (LEGACY, "<module>", "import subprocess"),
        (LEGACY, "check_hook", "subprocess.run"),
        (
            "telemetry/transcripts.py",
            "<module>",
            "from concurrent.futures import ProcessPoolExecutor",
        ),
        (
            "telemetry/transcripts.py",
            "<module>",
            "from concurrent.futures.process import BrokenProcessPool",
        ),
        ("telemetry/transcripts.py", "_scan_all", "concurrent.futures.ProcessPoolExecutor"),
    }
)
# what the scanner files inside `core/proc.py`
USES_OF_PROC: Final = frozenset({"import subprocess", "subprocess.Popen", "os.execvpe"})


def scans() -> dict[str, Starters]:
    return {
        relative_source(p): collect(relative_source(p), parse_source(p)) for p in source_files()
    }


def start_sites() -> list[tuple[str, str]]:
    """(file, function) of every call of a `subprocess` starter and every use of an `os` one."""
    sites = []
    for name, found in scans().items():
        sites += [(name, function) for _, function, _ in found.calls]
        sites += [(name, function) for _, function, what in found.uses if what.startswith("os.")]
    return sorted(sites)


def filed() -> set[tuple[str, str, str]]:
    """(file, function, what) of every use and every call the scanner files, of any kind."""
    return {entry for found in scans().values() for entry in (*found.uses, *found.calls)}


def functions_of(relative: str) -> dict[str, set[str]]:
    """Each top-level or method function of a module with the names it calls."""
    tree = parse_source(next(p for p in source_files() if relative_source(p) == relative))
    found: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            names = {
                getattr(call.func, "id", getattr(call.func, "attr", ""))
                for call in ast.walk(node)
                if isinstance(call, ast.Call)
            }
            found[node.name] = names
    return found


def reached_from(relative: str, target: str) -> set[str]:
    """The functions of the module that lead to `target`, itself included."""
    calls = functions_of(relative)
    reached = {target}
    while grown := {name for name, made in calls.items() if made & reached} - reached:
        reached |= grown
    return reached


def test_programs_start_only_at_the_listed_sites() -> None:
    sites = start_sites()
    legacy = [site for site in sites if site[0] == LEGACY]
    others = {site for site in sites if site[0] not in (PROC, LEGACY)}
    in_proc = {function for name, function in sites if name == PROC}
    entries = filed()

    assert {entry for entry in entries if entry[0] != PROC} == LISTED_OUTSIDE_PROC
    assert {what for name, _, what in entries if name == PROC} == USES_OF_PROC
    assert others == {(CLAUDE_VALIDATE, "_execute")}
    assert len(legacy) == 1, legacy
    reaching = {
        public
        for function in in_proc
        for public in reached_from(PROC, function)
        if not public.startswith("_")
    }
    assert reaching == set(PROC_STARTERS)


def test_the_one_legacy_call_of_telemetry_is_reached_by_hooks_alone() -> None:
    [(_, function)] = [site for site in start_sites() if site[0] == LEGACY]
    reached = reached_from(LEGACY, function)
    commands = {
        info.name
        for info in telemetry_app.registered_commands
        if info.callback is not None and info.callback.__name__ in reached
    }

    assert commands == {"hooks"}


def test_every_module_that_uses_a_starter_takes_it_from_core_proc() -> None:
    users = []
    for path in source_files():
        name = relative_source(path)
        if name == PROC:
            continue
        tree = parse_source(path)
        bound = {
            alias.asname or alias.name: f"{node.module}.{alias.name}"
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module
            for alias in node.names
        }
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Attribute) and node.attr in PROC_STARTERS):
                continue
            if isinstance(node.value, ast.Name) and node.value.id == "proc":
                users.append(name)
                assert bound.get("proc") == "yakiire.core.proc", name
        for local, origin in bound.items():
            if local in PROC_STARTERS[1:] and origin.endswith(f".{local}"):
                assert origin == f"yakiire.core.proc.{local}", name
    assert users, "no module starts a program: the check sees nothing"


def git(cwd: Path, env: dict[str, str], *words: str) -> None:
    subprocess.run(["git", *words], cwd=cwd, env=env, check=True, capture_output=True, timeout=60)


def stand_in(folder: Path, name: str, line: str) -> None:
    script = folder / name
    script.write_text(f"#!/bin/sh\n{line}\n", encoding="utf-8")
    script.chmod(0o700)


@pytest.fixture(scope="module")
def watched(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """One child that runs every surface in a sandbox; what it ran and what it started."""
    base = tmp_path_factory.mktemp("ct01").resolve()
    for name in ("home", "yhome", "bin", "tmp", "out"):
        (base / name).mkdir(mode=0o700)
    stand_in(base / "bin", "claude", "echo 2.1.0")
    stand_in(base / "bin", "skillspector", "exit 0")
    stand_in(base / "bin", "gh", "echo '{\"errors\": []}'")
    (base / "yhome" / "config.yaml").write_text(
        "scanner:\n  skillspector:\n    enabled: true\n    osv_ack: true\n", encoding="utf-8"
    )
    real_git = shutil.which("git")
    assert real_git is not None
    env = {
        "PATH": os.pathsep.join(
            [str(base / "bin"), str(Path(real_git).parent), "/usr/bin", "/bin"]
        ),
        "HOME": str(base / "home"),
        "YAKIIRE_HOME": str(base / "yhome"),
        "TMPDIR": str(base / "tmp"),
    }
    repo = base / "market"
    shutil.copytree(REPO / "tests" / "market" / "fixtures" / "market-min", repo)
    git_env = {**env, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    git(repo, git_env, "init", "-q", "-b", "main")
    git(repo, git_env, "add", "-A")
    git(
        repo,
        git_env,
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.invalid",
        "commit",
        "-q",
        "-m",
        "seed",
    )
    skill = base / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "---\nname: skill\ndescription: Says hello.\n---\nSay hello.\n", encoding="utf-8"
    )
    spec = {
        "cli": {
            "market": [
                ["market", "release", "plan", "--root", str(repo), "--dry-run"],
                ["market", "index", "--root", str(repo), "--check"],
                ["market", "sync", "--path", str(repo), "--home", str(base / "yhome")],
                ["market", "ci", "--root", str(repo), "--event", "local", "--base", "HEAD"],
            ],
            "scan": [
                ["scan", "skill", str(skill), "--skillspector", "--home", str(base / "yhome")],
                ["lock", "status"],
                ["lock", "check", str(skill)],
                ["lock", "add", str(skill)],
                ["lock", "verify", "--root", str(base)],
            ],
            "pipeline": [
                *[["telemetry", *words, "--home", str(base / "yhome")] for words in PIPELINE],
                ["telemetry", "measures", "demo", "--home", str(base / "yhome")],
                ["dash", "build", "--home", str(base / "yhome"), "--out", str(base / "out/d")],
                ["doctor"],
            ],
        },
        "gh": {"cwd": str(repo)},
        "install": {
            "repo": str(repo),
            "home": str(base / "home"),
            "cache": str(base / "tmp" / "cache.git"),
            "log": str(base / "tmp" / "sync.log"),
            "exclude_function": exclude_function(),
        },
    }
    (base / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
    done = subprocess.run(
        [sys.executable, "-I", str(PROBE), str(base / "spec.json")],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-3000:]
    report: dict[str, Any] = json.loads(done.stdout)
    return report


def exclude_function() -> str:
    """The function of the exclude block that takes a runner: found, so a rename keeps working."""
    path = next(
        p for p in source_files() if relative_source(p) == "install/skillstore/exclude_block.py"
    )
    for node in parse_source(path).body:
        if isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
            names = [a.arg for a in node.args.args + node.args.kwonlyargs]
            if names[:2] == ["scope_root", "names"] and "run" in names:
                return node.name
    raise AssertionError("no public function takes a scope root, names and a runner")


def test_each_watched_surface_that_should_start_a_program_is_seen_doing_so(
    watched: dict[str, Any],
) -> None:
    started: dict[str, set[str]] = {}
    for event in watched["events"]:
        started.setdefault(event["surface"], set()).add(event.get("program", event["event"]))

    assert "git" in started.get("market", set()), watched
    assert {"claude", "git"} <= started.get("install", set()), watched
    assert "skillspector" in started.get("scan", set()), watched
    assert "gh" in started.get("gh", set()), watched
    assert "pipeline" not in started and "<import>" not in started, started
    ran = [run for runs in watched["runs"].values() for run in runs]
    assert not [run for run in ran if run["crashed"] or run["usage"]], ran
    refused = [run for run in watched["runs"]["pipeline"] if run["exit_code"] not in (0, 1)]
    assert refused == [], "the pipeline surface has to do its work, or it shows nothing"


def test_every_watched_start_keeps_the_rules_checked_here(watched: dict[str, Any]) -> None:
    broken = []
    for event in watched["events"]:
        program = event.get("program", "")
        isolated = event.get("is_python") and event.get("words", [""])[:1] == ["-I"]
        rules = {
            "no shell": program not in SHELLS and "program" in event,
            "a listed program": program in proc.PROGRAM_NAMES or bool(isolated),
            "an explicit environment": event.get("env_explicit") is True,
            "nothing inherited": event.get("inherited") is False,
            "git configuration pinned": program != "git" or event.get("git_pinned") is True,
            "gh configuration pinned": program != "gh" or event.get("gh_pinned") is True,
        }
        broken += [(event["surface"], program, rule) for rule, kept in rules.items() if not kept]

    assert watched["events"]
    assert broken == []
