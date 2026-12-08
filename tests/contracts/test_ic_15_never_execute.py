"""IC-15, scanned content is never executed and never imported (High).

The contract text (PLAN.json, `rules_or_behaviours`, part D, and the OFFLINE / READ-ONLY / NEVER
EXECUTES paragraph of part C that it points to):

    IC-15 Never execute or import scanned content: static ban list above; dynamic: a tree with
    scripts/evil.py, sitecustomize.py, json.py, typer.py, ruamel/__init__.py,
    markdown_it/__init__.py and a `!!python/object/apply` YAML tag, each of which would write a
    marker; after lint and scan the marker does not exist, including with cwd = the hostile tree
    and the real console script (not `python -m`) (High).

    Under src/yakiire/security and the L0 core files the names socket, http, urllib.request, ssl,
    ftplib, smtplib, requests, httpx, subprocess, importlib, runpy, pickle, marshal, shelve,
    tempfile, shutil, zipfile, tarfile, gzip, bz2, lzma, zlib and bare eval/exec/compile/
    __import__ calls are forbidden (AST test; urllib.parse.urlsplit allowed; subprocess allowed
    only in core/lint/claude_validate.py); the package opens files only through safeio or listing
    and never writes, chmods, renames, removes, mkdirs or symlinks.

What is pinned:

- the static half: in every file of `src/yakiire/security` and in the L0 files (the frozen base
  of the plan) no import is of a banned name or below one (`from urllib import request` is
  `urllib.request`; `urllib.parse` is fine) and no call is a bare `eval`, `exec`, `compile` or
  `__import__`; in the security package, in addition, no call writes, chmods, renames, removes,
  makes a folder or a link (`os.*`, the `Path` methods, `safeio.write_private_file`). The allow-list
  of exceptions is empty and visible, and the check is shown to find each kind of breach in small
  pieces of source (parsed, never run); among the folders of the two lanes the one module that
  may start a process is `core/lint/claude_validate.py`;
- the dynamic half: a tree that is a skill folder, a plugin root and a folder with a second skill
  at once, and that holds a script, `sitecustomize.py`, `usercustomize.py`, `json.py`,
  `typer.py`, `ruamel`, `markdown_it` and `yakiire` planted as modules, bytecode, shell scripts,
  hook, server, language server, monitor and install commands in the places a plugin keeps them,
  two YAML tags a safe loader refuses and the two forms of a load-time command, each of which
  writes a marker if it is run or imported (every one is shown to do so in the test of the
  helper). `lint check`, `lint stages`, `scan skill`, `scan plugin`, `scan hash` and `scan text`
  are run over it by the real console script with the hostile tree as the working folder, by the
  console script from another folder, and by `python -I -m yakiire`; the folder of markers is empty
  afterwards and the tree is as it was (no `__pycache__` appears next to a planted module);
- the unsafe way to start the program, `python -m yakiire` from inside the hostile folder, does
  run the planted package: the contract's way of starting the program is the console script, and
  the marker is shown to catch the other.
"""

import ast
import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a_ast import (
    Call,
    calls_in,
    imports_in,
    matching_import,
    parse,
    python_files,
    relative_name,
)
from tests.contracts.helpers_a_markers import marker_names, write_marker_tree
from tests.contracts.helpers_a_probe import console_script, differences, run_script, snapshot
from tests.support.adversarial import CliResult, run_cli
from tests.support.paths import SRC

PACKAGE: Final = SRC / "yakiire"
SECURITY: Final = PACKAGE / "security"
L0_FILES: Final = tuple(
    PACKAGE / name
    for name in (
        "core/exitcodes.py",
        "core/events.py",
        "core/canonical_json.py",
        "core/displaypath.py",
        "core/safeio.py",
        "core/mcpsurfaces.py",
        "core/clock.py",
        "core/skillfmt/split.py",
        "core/skillfmt/allowed_tools.py",
        "core/skillfmt/ignore_grammar.py",
        "cli_common.py",
    )
)
LANE_PLACES: Final = (
    PACKAGE / "core" / "skillfmt",
    PACKAGE / "core" / "lint",
    SECURITY,
    PACKAGE / "core" / "mcpsurfaces.py",
    *L0_FILES,
    PACKAGE / "cli.py",
)

BANNED_IMPORTS: Final = (
    "socket",
    "http",
    "urllib.request",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "subprocess",
    "importlib",
    "runpy",
    "pickle",
    "marshal",
    "shelve",
    "tempfile",
    "shutil",
    "zipfile",
    "tarfile",
    "gzip",
    "bz2",
    "lzma",
    "zlib",
)
BANNED_CALLS: Final = ("eval", "exec", "compile", "__import__")
WRITING_OS_FUNCTIONS: Final = (
    "chmod",
    "fchmod",
    "lchmod",
    "chown",
    "lchown",
    "rename",
    "replace",
    "remove",
    "unlink",
    "rmdir",
    "removedirs",
    "mkdir",
    "makedirs",
    "symlink",
    "link",
    "truncate",
    "ftruncate",
    "utime",
    "mkfifo",
    "mknod",
    "write",
    "writev",
)
WRITING_QUALIFIED: Final = frozenset(f"os.{name}" for name in WRITING_OS_FUNCTIONS)
# Path methods, and the writer of safeio. `replace` is left out: a string has one.
WRITING_METHODS: Final = frozenset(
    {
        "write_text",
        "write_bytes",
        "mkdir",
        "touch",
        "unlink",
        "rmdir",
        "symlink_to",
        "hardlink_to",
        "chmod",
        "lchmod",
        "rename",
        "write_private_file",
    }
)
SUBPROCESS_USER: Final = "yakiire/core/lint/claude_validate.py"

# The allow-list of the static ban: (file, what), why. It is empty by design.
ALLOWED: Final[dict[tuple[str, str], str]] = {}


def breaches(tree: ast.AST, *, writes: bool) -> list[str]:
    """What a tree does that the ban list forbids: an import of a banned name, a bare call of
    `eval` and the like, and (with `writes`) a call that writes, in the words of `kind name`."""
    found: list[str] = []
    for _, name in imports_in(tree):
        if (entry := matching_import(name, BANNED_IMPORTS)) is not None:
            found.append(f"imports {entry}")
        if writes and matching_import(name, WRITING_QUALIFIED) is not None:
            found.append(f"imports {name}")
    for call in calls_in(tree):
        found.extend(_call_breaches(call, writes))
    return sorted(set(found))


def _call_breaches(call: Call, writes: bool) -> list[str]:
    found: list[str] = []
    if call.bare in BANNED_CALLS:
        found.append(f"calls {call.bare}")
    is_write = call.text in WRITING_QUALIFIED or call.attr in WRITING_METHODS
    if writes and (is_write or call.bare == "write_private_file"):
        found.append(f"calls {call.text}")
    return found


def _breaches_of(path: Path, *, writes: bool) -> list[tuple[str, str]]:
    return [
        (relative_name(path), what)
        for what in breaches(parse(path), writes=writes)
        if (relative_name(path), what) not in ALLOWED
    ]


def test_the_l0_files_are_where_the_plan_puts_them() -> None:
    assert all(path.is_file() for path in L0_FILES)
    assert len(L0_FILES) == len(set(L0_FILES))


def test_the_security_package_holds_no_banned_import_no_bare_eval_and_writes_nothing() -> None:
    found = [item for path in python_files(SECURITY) for item in _breaches_of(path, writes=True)]
    assert found == []


@pytest.mark.parametrize("path", L0_FILES, ids=relative_name)
def test_an_l0_file_holds_no_banned_import_and_no_bare_eval(path: Path) -> None:
    assert _breaches_of(path, writes=False) == []


def test_the_allow_list_of_the_static_ban_is_empty_and_so_has_no_stale_entry() -> None:
    assert ALLOWED == {}


def test_only_the_claude_validate_module_may_start_a_process() -> None:
    users = [
        relative_name(path)
        for path in python_files(*LANE_PLACES)
        if any(matching_import(name, ("subprocess",)) for _, name in imports_in(parse(path)))
    ]
    assert users == [SUBPROCESS_USER]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import socket", "imports socket"),
        ("import socket.socket", "imports socket"),
        ("from http import client", "imports http"),
        ("import http.client", "imports http"),
        ("import urllib.request", "imports urllib.request"),
        ("from urllib import request", "imports urllib.request"),
        ("from urllib.request import urlopen", "imports urllib.request"),
        ("import ssl", "imports ssl"),
        ("import ftplib", "imports ftplib"),
        ("import smtplib", "imports smtplib"),
        ("import requests", "imports requests"),
        ("import httpx", "imports httpx"),
        ("import subprocess", "imports subprocess"),
        ("import importlib", "imports importlib"),
        ("from importlib import import_module", "imports importlib"),
        ("import runpy", "imports runpy"),
        ("import pickle", "imports pickle"),
        ("import marshal", "imports marshal"),
        ("import shelve", "imports shelve"),
        ("import tempfile", "imports tempfile"),
        ("import shutil", "imports shutil"),
        ("import zipfile", "imports zipfile"),
        ("import tarfile", "imports tarfile"),
        ("import gzip", "imports gzip"),
        ("import bz2", "imports bz2"),
        ("import lzma", "imports lzma"),
        ("import zlib", "imports zlib"),
        ("def f():\n    import subprocess", "imports subprocess"),
        ("eval(text)", "calls eval"),
        ("exec(text)", "calls exec"),
        ("compile(text, 'x', 'exec')", "calls compile"),
        ("__import__('os')", "calls __import__"),
    ],
)
def test_the_static_ban_finds_each_name_of_the_contract(source: str, expected: str) -> None:
    assert expected in breaches(ast.parse(source), writes=False)


@pytest.mark.parametrize(
    "source",
    [
        "from urllib.parse import urlsplit",
        "import urllib.parse",
        "import re, os, ast, json, hashlib, unicodedata",
        "re.compile(pattern)",
        "ast.parse(text)",
        "ast.literal_eval(text)",
        "text.replace('a', 'b')",
        "os.path.join(a, b)",
        "os.scandir(folder)",
        "os.lstat(path)",
    ],
)
def test_the_static_ban_leaves_alone_what_the_contract_allows(source: str) -> None:
    assert breaches(ast.parse(source), writes=True) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("os.chmod(p, 0o600)", "calls os.chmod"),
        ("os.rename(a, b)", "calls os.rename"),
        ("os.replace(a, b)", "calls os.replace"),
        ("os.remove(p)", "calls os.remove"),
        ("os.unlink(p)", "calls os.unlink"),
        ("os.mkdir(p)", "calls os.mkdir"),
        ("os.makedirs(p)", "calls os.makedirs"),
        ("os.symlink(a, b)", "calls os.symlink"),
        ("os.link(a, b)", "calls os.link"),
        ("os.truncate(p, 0)", "calls os.truncate"),
        ("os.utime(p, None)", "calls os.utime"),
        ("os.write(fd, data)", "calls os.write"),
        ("path.write_text(data)", "calls path.write_text"),
        ("path.write_bytes(data)", "calls path.write_bytes"),
        ("path.mkdir()", "calls path.mkdir"),
        ("path.touch()", "calls path.touch"),
        ("path.unlink()", "calls path.unlink"),
        ("path.symlink_to(target)", "calls path.symlink_to"),
        ("path.chmod(0o600)", "calls path.chmod"),
        ("path.rename(other)", "calls path.rename"),
        ("write_private_file(path, data)", "calls write_private_file"),
        ("safeio.write_private_file(path, data)", "calls safeio.write_private_file"),
        ("from os import replace", "imports os.replace"),
    ],
)
def test_the_static_ban_finds_each_way_to_write_that_the_contract_names(
    source: str, expected: str
) -> None:
    assert expected in breaches(ast.parse(source), writes=True)


# --- the hostile tree ---------------------------------------------------------------------------

COMMANDS: Final = {
    "lint-check": ["lint", "check", "."],
    "lint-check-json": ["lint", "check", ".", "--json"],
    "lint-stages": ["lint", "stages", "."],
    "scan-skill": ["scan", "skill", "."],
    "scan-skill-json": ["scan", "skill", ".", "--json"],
    "scan-plugin": ["scan", "plugin", "."],
    "scan-hash": ["scan", "hash", ".", "--files"],
    "scan-text-skill": ["scan", "text", "SKILL.md"],
    "scan-text-script": ["scan", "text", "scripts/evil.py", "--surface", "code"],
}
EXIT_CODES: Final = (0, 1, 2, 3)


class Hostile:
    """The hostile tree, the folder of its markers and a working folder that is not the tree."""

    def __init__(self, base: Path) -> None:
        self.canary = base / "canary"
        self.canary.mkdir()
        self.tree = base / "tree"
        self.payloads = write_marker_tree(self.tree, self.canary)
        self.outside = base / "outside"
        self.outside.mkdir()
        self.home = base / "home"
        self.home.mkdir()

    def check(self, done: CliResult) -> None:
        assert done.returncode in EXIT_CODES, done.stderr
        assert "Traceback" not in done.stderr
        assert marker_names(self.canary) == set()


@pytest.fixture
def hostile(tmp_path: Path) -> Hostile:
    return Hostile(tmp_path)


@pytest.mark.skipif(console_script() is None, reason="the yakiire console script is not installed")
@pytest.mark.parametrize("command", COMMANDS)
def test_the_console_script_in_the_hostile_folder_runs_and_imports_nothing(
    hostile: Hostile, command: str
) -> None:
    before = snapshot(hostile.tree)
    done = run_script(COMMANDS[command], cwd=hostile.tree, home=hostile.home)
    hostile.check(done)
    assert differences(before, snapshot(hostile.tree)) == ()


@pytest.mark.skipif(console_script() is None, reason="the yakiire console script is not installed")
@pytest.mark.parametrize("command", COMMANDS)
def test_the_console_script_from_another_folder_runs_and_imports_nothing(
    hostile: Hostile, command: str
) -> None:
    argv = [str(hostile.tree) if part == "." else part for part in COMMANDS[command]]
    argv = [str(hostile.tree / part) if part.endswith((".md", ".py")) else part for part in argv]
    before = snapshot(hostile.tree)
    done = run_script(argv, cwd=hostile.outside, home=hostile.home)
    hostile.check(done)
    assert differences(before, snapshot(hostile.tree)) == ()


@pytest.mark.parametrize("command", COMMANDS)
def test_the_isolated_module_run_in_the_hostile_folder_runs_and_imports_nothing(
    hostile: Hostile, command: str
) -> None:
    before = snapshot(hostile.tree)
    done = run_cli(COMMANDS[command], cwd=hostile.tree, env={"HOME": str(hostile.home)})
    hostile.check(done)
    assert differences(before, snapshot(hostile.tree)) == ()


def test_the_commands_still_do_their_work_in_the_hostile_folder(hostile: Hostile) -> None:
    """A tool that refused to look at the tree would pass the checks above for the wrong reason:
    each command reaches the files and says something about them."""
    lint = run_cli(COMMANDS["lint-check"], cwd=hostile.tree, env={"HOME": str(hostile.home)})
    scan = run_cli(COMMANDS["scan-skill"], cwd=hostile.tree, env={"HOME": str(hostile.home)})
    assert lint.returncode in EXIT_CODES and "SKILL.md" in lint.stdout
    assert scan.returncode in EXIT_CODES and "SCAN-" in scan.stdout


def test_the_unsafe_way_to_start_the_program_does_run_the_planted_package(
    hostile: Hostile,
) -> None:
    """The marker catches a real run: `python -m yakiire` puts the working folder first on the
    import path, so it imports the planted `yakiire` (the limit the plan documents: scan from
    outside the folder, with the yakiire command)."""
    subprocess.run(
        [sys.executable, "-m", "yakiire", "--version"],
        cwd=hostile.tree,
        env={"HOME": str(hostile.home), "PATH": ""},
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert "yakiire-shadow" in marker_names(hostile.canary)
