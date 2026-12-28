"""CT-15: commands stay inside the folders they own, and what they start gets a temporary HOME.

Every folder variable points below a temporary tree. The commands run in one child process under
an audit hook (`w2_ct_write_boundary.py`); the read-only and dry-run ones must leave the empty
home empty, and the real runs may write only where their lane says they write.
"""

import json
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market.support import injections, prworld
from tests.support.paths import SRC

CHILD: Final = SRC.parent / "tests" / "contracts" / "w2_ct_write_boundary.py"
PIN_VALUES: Final = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
SKILL: Final = "---\nname: meeting-notes\ndescription: Tidy the notes of a meeting.\n---\nRead.\n"


@dataclass(frozen=True, slots=True)
class Box:
    """The temporary tree: `home` starts empty, `state` (inside it) is where state may go."""

    root: Path
    home: Path
    state: Path
    work: Path
    market: Path
    scratch: Path


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Box:
    prworld.clean_ambient(monkeypatch)
    for name in ("GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(name, raising=False)
    root = tmp_path.resolve()
    home, work, scratch = root / "home", root / "work", root / "scratch"
    for folder in (home, work, scratch, work / "meeting-notes"):
        folder.mkdir(mode=0o700)
    (work / "meeting-notes" / "SKILL.md").write_text(SKILL, encoding="utf-8")
    world = injections.clean_world(root / "world")
    shutil.copytree(world.repo.git_dir, world.root / ".git")
    (world.root / ".git" / "HEAD").write_text("ref: refs/heads/head\n", encoding="ascii")
    state = home / ".yakiire"
    folders = {
        "HOME": home,
        "YAKIIRE_HOME": state,
        "XDG_CONFIG_HOME": home / ".config",
        "XDG_DATA_HOME": home / ".local" / "share",
        "XDG_STATE_HOME": home / ".local" / "state",
        "XDG_CACHE_HOME": home / ".cache",
        "CLAUDE_CONFIG_DIR": home / ".claude",
        "CODEX_HOME": home / ".codex",
        "GEMINI_CLI_HOME": home / ".gemini",
        "CURSOR_CONFIG_DIR": home / ".cursor",
        "TMPDIR": scratch,
    }
    for name, folder in folders.items():
        monkeypatch.setenv(name, str(folder))
    return Box(root, home, state, work, world.root, scratch)


def _run(
    box: Box, commands: Sequence[Sequence[str]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    spec = box.root / "commands.json"
    listed = [list(command) for command in commands]
    spec.write_text(json.dumps({"root": str(box.root), "commands": listed}), encoding="utf-8")
    done = subprocess.run(
        [sys.executable, "-I", "-B", str(CHILD), str(spec)],
        cwd=box.work,
        capture_output=True,
        text=True,
        timeout=50,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    report = json.loads(done.stdout)
    return report["runs"], report["starts"]


def _read_only(box: Box) -> list[list[str]]:
    market = ["--root", str(box.market)]
    return [
        ["doctor", "--json"],
        ["lock", "status", "--json"],
        ["lock", "check", "meeting-notes", "--json"],
        ["lock", "verify", "--json"],
        ["lock", "diff", "meeting-notes", "--json"],
        ["scan", "plugin", str(box.market / "plugins/domain/data/data-analyst"), "--json"],
        ["lock", "ledger", "show", "--json"],
        ["lock", "ledger", "verify", "--json"],
        ["lock", "policy", "show", "--json"],
        ["market", "ci", *market, "--event", "local", "--all", "--claude-validate", "never"],
        ["market", "gates", "--all", *market, "--json"],
        ["market", "status", *market, "--json"],
        ["market", "codeowners", *market, "--check"],
        ["scan", "skill", "meeting-notes", "--json"],
        ["telemetry", "measures", "meeting-notes", "--json"],
        ["telemetry", "leaders", "--json"],
        ["telemetry", "prune", "--dry-run", "--json"],
        ["telemetry", "status"],
    ]


def _outside(paths: Sequence[str], allowed: Sequence[Path]) -> list[str]:
    return [p for p in paths if not any(Path(p).is_relative_to(root) for root in allowed)]


def test_read_only_and_dry_run_commands_leave_an_empty_home_empty(box: Box) -> None:
    runs, _ = _run(box, _read_only(box))

    assert [(r["args"][:3], r["crash"]) for r in runs if r["crash"]] == []
    # A policy "ask" (3) and "nothing there yet" (2) are answers; a usage error did not run.
    assert [(r["args"][:3], r["exit"]) for r in runs if r["exit"] not in (0, 1, 2, 3)] == []
    assert [r["args"][:3] for r in runs if "Usage:" in r["stderr"]] == []
    assert sorted(str(p.relative_to(box.home)) for p in box.home.rglob("*")) == []
    assert [(r["args"][:2], r["outside"]) for r in runs if r["outside"]] == []
    stray = {" ".join(r["args"][:2]): _outside(r["changed"], [box.scratch]) for r in runs}
    assert {name: paths for name, paths in stray.items() if paths} == {}


def test_real_runs_write_only_where_their_lane_says(box: Box) -> None:
    report = box.work / "report.json"
    owners = box.market / ".github" / "CODEOWNERS"
    cases = [
        (
            ["scan", "skill", "meeting-notes", "--record", "--output", str(report)],
            [box.state, report],
        ),
        (
            ["lock", "revoke", "--hash", "ab" * 32, "--reason", "replaced", "--as", "alice"],
            [box.state],
        ),
        (["market", "codeowners", "--root", str(box.market), "--write"], [box.market]),
        (
            ["market", "index", "--root", str(box.market), "--out", str(box.market / "i.json")],
            [box.market],
        ),
        (["telemetry", "init"], [box.state]),
        (["telemetry", "rollup", "--json"], [box.state]),
    ]

    runs, _ = _run(box, [args for args, _ in cases])

    assert [(r["args"][:3], r["exit"], r["stderr"]) for r in runs if r["exit"] != 0] == []
    for run, (args, allowed) in zip(runs, cases, strict=True):
        assert run["outside"] == [], args[:3]
        assert _outside(run["changed"], [*allowed, box.scratch]) == [], args[:3]
    assert report.is_file() and owners.is_file() and (box.state / "yakiire.db").is_file()
    assert [p.name for p in box.home.iterdir()] == [box.state.name]


def test_every_program_started_has_a_temporary_home_and_git_is_pinned(box: Box) -> None:
    _, starts = _run(box, _read_only(box))

    git = [start for start in starts if start["program"] == "git"]
    assert git, "no git child was seen, so nothing was judged"
    for start in starts:
        home = start["env"].get("HOME")
        assert home and Path(home).is_relative_to(box.root), start["program"]
    for start in git:
        env = start["env"]
        assert {name: env[name] for name in PIN_VALUES} == PIN_VALUES
        assert env["GIT_CONFIG_GLOBAL"], "git would read a config nobody named"
        assert Path(env["GIT_CONFIG_GLOBAL"]).is_relative_to(box.root)
