"""The free end-to-end smoke of wave 2: the installed `yakiire` command, from authoring a
marketplace to the hashes of the installed skills.

Each step is a `yakiire` process with an environment built here from nothing: a temporary home,
state folder, author checkout and project. Stand-ins replace two things and no other:

- the agent programs: shell scripts that note their arguments and print a version;
- the network: an `ssh` script that serves one local bare repository. git is limited to https and
  ssh, so a local path cannot be the remote.

Nothing else is replaced.
Not covered: Claude's native plugin install (`--mode skills-dir` is used), the Claude validator of
`market ci` (`--claude-validate never`) and any run of a model.

The hashes follow S03 5.5: `scan hash` of an installed skill is the recorded `installed_sha256`. It
equals `source_sha256` only when the install drops no file (`yakiire-evals/`) and writes no overlay
(`agents/openai.yaml`).
"""

import json
import os
import subprocess
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest

pytestmark = [
    pytest.mark.skipif(sys.platform == "win32", reason="the stand-in programs are shell scripts"),
    pytest.mark.git,
]

HOST: Final = "marketplace.invalid"
REMOTE: Final = f"ssh://{HOST}/market.git"
PLAIN: Final = "change-summary"
WITH_EVALS: Final = "release-notes"
WITH_OVERLAY: Final = "sprint-recap"
PLUGINS: Final = (PLAIN, WITH_EVALS, WITH_OVERLAY)
AGENT_PROGRAMS: Final = ("claude", "codex", "opencode", "cursor-agent", "agent", "gemini")
AGENTS: Final = ("claude-code", "codex", "opencode", "cursor", "gemini")
OVERLAY: Final = "agents/openai.yaml"
EVAL_NOTE: Final = "yakiire-evals/note.md"


@dataclass(frozen=True)
class World:
    base: Path
    home: Path
    state: Path
    author: Path
    project: Path
    bare: Path
    agent_calls: Path
    remote_calls: Path
    env: Mapping[str, str]

    def run(self, *argv: str, cwd: Path) -> str:
        """The standard output of a program that has to exit 0."""
        done = subprocess.run(
            argv,
            cwd=cwd,
            env=dict(self.env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert done.returncode == 0, (argv, done.returncode, done.stdout, done.stderr)
        return done.stdout

    def yakiire(self, *args: str, cwd: Path | None = None) -> str:
        """The console script installed beside the interpreter that runs this test."""
        program = Path(sys.executable).parent / "yakiire"
        assert program.is_file(), "the yakiire command is not installed beside the interpreter"
        return self.run(str(program), *args, cwd=cwd or self.project)

    def git(self, *args: str, cwd: Path) -> str:
        return self.run("git", *args, cwd=cwd).strip()


def _script(path: Path, body: str) -> None:
    path.write_text(f"#!/bin/sh\n{body}", encoding="utf-8")
    path.chmod(0o755)


def _stand_ins(folder: Path, bare: Path, agent_calls: Path, remote_calls: Path) -> None:
    folder.mkdir()
    for name in AGENT_PROGRAMS:
        _script(folder / name, f'echo "{name} $*" >> "{agent_calls}"\necho "2.1.0 (Claude Code)"\n')
    _script(
        folder / "ssh",
        'while [ "$1" = "-o" ]; do shift 2; done\n'
        f'[ "$1" = "{HOST}" ] || exit 255\n'
        f'echo "$2" >> "{remote_calls}"\n'
        'case "$2" in\n'
        f'  "git-upload-pack \'/market.git\'") exec git upload-pack "{bare}" ;;\n'
        f'  "git-receive-pack \'/market.git\'") exec git receive-pack "{bare}" ;;\n'
        "esac\nexit 255\n",
    )


@pytest.fixture
def owner_only_writes() -> Iterator[None]:
    """yakiire refuses a folder that others can write, so the folders made here are not such."""
    previous = os.umask(0o022)
    yield
    os.umask(previous)


@pytest.fixture
def world(tmp_path: Path, owner_only_writes: None) -> World:
    base = tmp_path.resolve()
    home, state, author, project = (base / n for n in ("home", "state", "author", "project"))
    for folder in (home, author, project, base / "tmp"):
        folder.mkdir()
    state.mkdir(mode=0o700)
    bare, agent_calls, remote_calls = base / "market.git", base / "agents.log", base / "ssh.log"
    _stand_ins(base / "bin", bare, agent_calls, remote_calls)
    (home / ".gitconfig").write_text("", encoding="utf-8")
    env = {
        "HOME": str(home),
        "PATH": f"{base / 'bin'}:/usr/bin:/bin",
        "YAKIIRE_HOME": str(state),
        "TMPDIR": str(base / "tmp"),
        "LANG": "C",
        "GIT_CONFIG_GLOBAL": str(home / ".gitconfig"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Example",
        "GIT_AUTHOR_EMAIL": "author@example.com",
        "GIT_COMMITTER_NAME": "Example",
        "GIT_COMMITTER_EMAIL": "author@example.com",
    }
    made = World(base, home, state, author, project, bare, agent_calls, remote_calls, env)
    made.git("init", "--bare", "--quiet", str(bare), cwd=base)
    made.git("init", "--quiet", cwd=project)
    return made


def _plugin_folder(world: World, name: str) -> Path:
    return world.author / "plugins" / "domain" / "data" / name


def _source_skill(world: World, name: str) -> Path:
    return _plugin_folder(world, name) / "skills" / name


def _files(folder: Path) -> dict[str, bytes]:
    return {
        path.relative_to(folder).as_posix(): path.read_bytes()
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


def _author(world: World) -> None:
    """A marketplace of three plugins, committed. One skill carries eval cases and one asks not to
    be invoked by the model."""
    at = ("--root", str(world.author))
    spec = "git+https://github.com/acme/yakiire.git@" + "a" * 40
    owners = ("--owner-name", "Acme", "--platform", "@acme/platform")
    world.yakiire("market", "init", "--name", "acme-skills", "--yakiire-spec", spec, *owners, *at)
    world.yakiire("market", "new-area", "data", "--reviewer", "@acme/data", *at)
    for name in PLUGINS:
        world.yakiire("market", "new-plugin", name, "--area", "data", *at)
    note = _source_skill(world, WITH_EVALS) / EVAL_NOTE
    note.parent.mkdir()
    note.write_text("An authoring note, not for installing.\n", encoding="utf-8")
    skill = _source_skill(world, WITH_OVERLAY) / "SKILL.md"
    head = f"name: {WITH_OVERLAY}\n"
    text = skill.read_text(encoding="utf-8")
    assert head in text
    skill.write_text(text.replace(head, head + "disable-model-invocation: true\n"), "utf-8")
    _lint(world)
    world.yakiire("market", "codeowners", "--write", *at)
    world.git("init", "--quiet", cwd=world.author)
    world.git("add", "--all", cwd=world.author)
    world.git("commit", "--quiet", "--message", "market", cwd=world.author)


def _lint(world: World) -> None:
    """Two plugins are lint-clean. The third asks not to be invoked by the model, a key not every
    agent reads, and gets that one warning."""
    found: dict[str, list[str]] = {}
    for name in PLUGINS:
        at = (str(_plugin_folder(world, name)), "--tier", "domain", "--format", "json")
        report = json.loads(world.yakiire("lint", "check", *at))
        found[name] = [f["rule_id"] for skill in report["skills"] for f in skill["findings"]]
    assert found == {PLAIN: [], WITH_EVALS: [], WITH_OVERLAY: ["SK-PORT-001"]}


def _check_and_publish(world: World) -> str:
    """`market ci`, then the release to the bare repository; the released commit."""
    at = ("--root", str(world.author))
    local = ("--event", "local", "--all", "--claude-validate", "never", "--report", "-")
    report = json.loads(world.yakiire("market", "ci", *local, *at))
    assert sorted(plugin["name"] for plugin in report["changed_plugins"]) == sorted(PLUGINS)
    (flagged,) = [c for c in report["checks"] if c["severity"] in ("error", "warn")]
    assert (flagged["id"], flagged["severity"]) == ("MK-007", "warn")
    assert WITH_OVERLAY in json.dumps(flagged)
    published = world.yakiire("market", "release", "publish", "--remote", REMOTE, *at)
    released = world.git("rev-parse", "refs/heads/release", cwd=world.bare)
    assert f"release commit: {released}" in published
    tags = world.git("tag", "--list", cwd=world.bare).splitlines()
    assert sorted(tags) == sorted(f"{name}--v0.1.0" for name in PLUGINS)
    return released


def _sync(world: World, released: str) -> None:
    """`market sync` stores the release, then the client `sync` fetches it."""
    stored = world.yakiire("market", "sync", "--remote", REMOTE)
    assert f"{len(PLUGINS)} new versions" in stored
    (world.state / "local.yaml").write_text(
        f"version: 1\nmarketplace:\n  name: acme-skills\n  url: {REMOTE}\n  max_tier: domain\n",
        encoding="utf-8",
    )
    security = world.state / "security"
    security.mkdir(mode=0o700, exist_ok=True)
    # the opt-in for domain items, which these plugins are (D-4)
    (security / "policy.json").write_text('{"min_provenance": {"domain": 0}}', encoding="utf-8")
    (synced,) = json.loads(world.yakiire("sync", "--json"))["syncs"]
    assert (synced["status"], synced["to_sha"]) == ("ok", released)


def _listed(world: World) -> list[Any]:
    items: list[Any] = json.loads(world.yakiire("plugin", "list", "--json"))["items"]
    return items


def _install(world: World) -> None:
    """A dry run that leaves the agent folders and the record empty, then the install."""
    wanted = [f"plugin:{name}" for name in PLUGINS]
    how = ("--mode", "skills-dir", "--yes", "--no-sync")
    plan = json.loads(world.yakiire("install", *wanted, *how, "--dry-run", "--json"))
    pairs = sorted((agent, name) for agent in AGENTS for name in PLUGINS)
    assert sorted((item["agent"], item["name"]) for item in plan["items"]) == pairs
    assert {item["op"] for item in plan["items"]} == {"install"}
    for root in (world.home, world.project):
        assert not (root / ".agents").exists() and not (root / ".claude").exists()
    assert _listed(world) == []

    world.yakiire("install", *wanted, *how)
    listed = _listed(world)
    assert sorted((item["agent"], item["name"]) for item in listed) == pairs
    assert {item["status"] for item in listed} == {"installed"}


def _scan_hash(world: World, folder: Path) -> str:
    report = json.loads(world.yakiire("scan", "hash", str(folder), "--json"))
    found: str = report["folder_hash"]
    return found


def _check_hashes(world: World) -> None:
    """`scan hash` against the record of the install, for every skill and agent."""
    record = world.state / "state" / "install-state.json"
    rows = json.loads(record.read_text(encoding="utf-8"))["rows"]
    keys = {name: f"{name}:{name}" for name in PLUGINS}
    assert sorted((row["agent"], row["skill_key"]) for row in rows) == sorted(
        (agent, key) for agent in AGENTS for key in keys.values()
    )
    for name in PLUGINS:
        installed = world.home / ".agents" / "skills" / name
        link = world.home / ".claude" / "skills" / name
        assert link.is_symlink() and link.resolve() == installed
        installed_hash = _scan_hash(world, installed)
        source_hash = _scan_hash(world, _source_skill(world, name))
        of_skill = [row for row in rows if row["skill_key"] == keys[name]]
        assert {row["installed_sha256"] for row in of_skill} == {installed_hash}, name
        assert {row["source_sha256"] for row in of_skill} == {source_hash}, name
        assert (installed_hash == source_hash) is (name == PLAIN), name


def _check_installed_files(world: World) -> None:
    """What the two hashes differ by: the eval cases are dropped, the overlay is added."""
    source = {name: _files(_source_skill(world, name)) for name in PLUGINS}
    installed = {name: _files(world.home / ".agents" / "skills" / name) for name in PLUGINS}
    assert installed[PLAIN] == source[PLAIN]
    assert EVAL_NOTE in source[WITH_EVALS]
    kept = {rel: data for rel, data in source[WITH_EVALS].items() if rel != EVAL_NOTE}
    assert installed[WITH_EVALS] == kept
    assert OVERLAY not in source[WITH_OVERLAY]
    added = dict(installed[WITH_OVERLAY])
    assert added.pop(OVERLAY)
    assert added == source[WITH_OVERLAY]


def test_wave2_free_smoke(world: World) -> None:
    _author(world)
    released = _check_and_publish(world)
    _sync(world, released)
    _install(world)
    _check_hashes(world)
    _check_installed_files(world)

    # Every call the stand-ins recorded asks for a version: none hands over a prompt.
    calls = world.agent_calls.read_text(encoding="utf-8").splitlines()
    assert calls and {line.split(" ", 1)[1] for line in calls} == {"--version"}
    served = world.remote_calls.read_text(encoding="utf-8").splitlines()
    assert "git-receive-pack '/market.git'" in served
    assert set(served) == {"git-receive-pack '/market.git'", "git-upload-pack '/market.git'"}
