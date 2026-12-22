"""Who may name the sync spawner and the process starter: an ast scan of a CLOSED, NAMED file set.

The set is the W9 modules by name, never the glob `install/cli*.py`: W10 builds `cli_sync.py` in
parallel and must stay out of this rule (it may name `maybe_spawn_sync`, so it is allowed ahead of
time, but it is not scanned). A file that does not exist yet is skipped; a W9 module added under a
name that is not listed here must be added to `SCANNED`. The scan reads names (variables,
attributes, imports, parameters, keywords, definitions and exact string constants such as a
`getattr` argument), never docstrings or comments, and it does not read the whole tests/install
tree.
"""

import ast
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

INSTALL_DIR: Final = Path(__file__).resolve().parents[2] / "src" / "yakiire" / "install"
POLICY_TEST: Final = Path(__file__).resolve().parent / "test_auto_sync_policy.py"
SCANNED: Final = (
    "auto_sync.py",
    "cli_agent.py",
    "cli_apps.py",
    "cli_args.py",
    "cli_ask.py",
    "cli_config.py",
    "cli_deps.py",
    "cli_exit.py",
    "cli_help.py",
    "cli_install.py",
    "cli_out.py",
    "cli_persona.py",
    "cli_plugin.py",
    "cli_skill.py",
    "doctor_checks.py",
    "persona_edit.py",
    "run_items.py",
)
SPAWNER: Final = "maybe_spawn_sync"
STARTER: Final = "spawn_detached"
# cli_sync.py is W10's file: allowed to call the spawner ahead of time, and not scanned here.
SPAWNER_HOLDERS: Final = frozenset(
    {"cli_install.py", "cli_agent.py", "auto_sync.py", "cli_sync.py"}
)
STARTER_HOLDERS: Final = frozenset({"auto_sync.py"})
FORBIDDEN_OS_PREFIXES: Final = ("exec", "spawn", "posix_spawn", "fork", "popen", "system", "kill")


def used_names(source: str) -> set[str]:
    """Every name the code uses or defines, with dotted module names split into their parts."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        match node:
            case ast.Name(id=name) | ast.Attribute(attr=name) | ast.arg(arg=name):
                found.add(name)
            case ast.keyword(arg=str() as name):
                found.add(name)
            case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name):
                found.add(name)
            case ast.ClassDef(name=name):
                found.add(name)
            case ast.alias(name=name, asname=alias):
                found.update(name.split("."))
                if alias is not None:
                    found.add(alias)
            case ast.ImportFrom(module=str() as module):
                found.update(module.split("."))
            case ast.Constant(value=str() as text) if text.isidentifier():
                found.add(text)
    return found


def os_calls(source: str) -> set[str]:
    """The attributes taken from a name `os` or from `subprocess`, as `os.exec...` would be."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id in {"os", "subprocess"}
        ):
            found.add(f"{node.value.id}.{node.attr}")
    return found


def scanned_files() -> Iterator[tuple[str, str]]:
    for name in SCANNED:
        path = INSTALL_DIR / name
        if path.is_file():
            yield name, path.read_text(encoding="utf-8")


def test_the_file_set_is_closed_and_named() -> None:
    assert all("/" not in name and "*" not in name for name in SCANNED)
    assert "cli_sync.py" not in SCANNED
    assert len(set(SCANNED)) == len(SCANNED)
    assert (INSTALL_DIR / "auto_sync.py").is_file()
    assert (INSTALL_DIR / "cli_deps.py").is_file()


@pytest.mark.parametrize(
    "sample",
    [
        "from yakiire.install.auto_sync import maybe_spawn_sync\n",
        "from yakiire.install import auto_sync\nauto_sync.maybe_spawn_sync()\n",
        "import yakiire.install.auto_sync as a\ngetattr(a, 'maybe_spawn_sync')\n",
        "def maybe_spawn_sync():\n    pass\n",
        "f(maybe_spawn_sync=1)\n",
        "def g(maybe_spawn_sync):\n    return 1\n",
    ],
)
def test_the_scanner_sees_a_spawner_reference_of_every_shape(sample: str) -> None:
    assert SPAWNER in used_names(sample)


@pytest.mark.parametrize(
    "sample",
    [
        "from yakiire.core.proc import spawn_detached\n",
        "from yakiire.core import proc\nproc.spawn_detached(argv)\n",
        "import yakiire.core.spawn_detached\n",
        "f(spawn_detached=x)\n",
        "def g(spawn_detached):\n    return 1\n",
        "x = 'spawn_detached'\n",
    ],
)
def test_the_scanner_sees_a_starter_reference_of_every_shape(sample: str) -> None:
    assert STARTER in used_names(sample)


def test_the_scanner_ignores_docstrings_comments_and_longer_names() -> None:
    sample = (
        '"""maybe_spawn_sync and spawn_detached"""\n# spawn_detached\nmaybe_spawn_sync_policy = 1\n'
    )
    assert not {SPAWNER, STARTER} & used_names(sample)


def test_the_os_scan_sees_a_starter_of_every_shape() -> None:
    sample = "import os, subprocess\nos.execvpe(a, b, c)\nsubprocess.run(x)\nos.posix_spawn(a)\n"
    assert os_calls(sample) == {"os.execvpe", "subprocess.run", "os.posix_spawn"}


def test_the_spawner_is_named_only_by_its_callers() -> None:
    holders = {name for name, source in scanned_files() if SPAWNER in used_names(source)}
    assert "auto_sync.py" in holders
    assert holders <= SPAWNER_HOLDERS, sorted(holders - SPAWNER_HOLDERS)


def test_the_process_starter_is_named_only_in_the_policy_module_and_its_test() -> None:
    holders = {name for name, source in scanned_files() if STARTER in used_names(source)}
    assert holders == STARTER_HOLDERS
    assert STARTER in used_names(POLICY_TEST.read_text(encoding="utf-8"))


def test_the_policy_module_starts_nothing_itself() -> None:
    source = (INSTALL_DIR / "auto_sync.py").read_text(encoding="utf-8")
    assert "subprocess" not in used_names(source)
    forbidden = sorted(
        call
        for call in os_calls(source)
        if call.startswith("subprocess.") or call.split(".", 1)[1].startswith(FORBIDDEN_OS_PREFIXES)
    )
    assert forbidden == []
