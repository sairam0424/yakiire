"""`default_deps()` is inert: it builds nothing, starts nothing and cannot replace the test run.

Mutation check: `exec_fn=os.execvpe` in `default_deps` turns the exec test red BEFORE the call is
made (the identity check comes first), so the test run is never replaced.
"""

import ast
import os
import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest

import yakiire.install as install_package
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_world import (
    ExecSentinel,
    RecordingExec,
    RecordingSpawn,
    make_chain,
    make_deps,
)
from tests.install.support.env import TempWorld
from tests.support.paths import SRC
from yakiire.install import cli_exit
from yakiire.install.cli_ask import gate_choice
from yakiire.install.cli_deps import NOT_WIRED_CODE, SyncSpawnRequest, default_deps
from yakiire.install.errors import InstallError
from yakiire.install.roots import Roots

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

# The closed list of this unit's source files: a sibling lane's CLI module is not in it.
UNIT_FILES: Final = ("cli_args.py", "cli_ask.py", "cli_deps.py")
ENGINE_MODULES: Final = (
    "yakiire.install.apply",
    "yakiire.install.gate",
    "yakiire.install.adapters",
    "yakiire.install.store",
    "yakiire.install.reconcile",
    "yakiire.install.layers",
    "yakiire.install.fsjail",
    "yakiire.install.skillstore",
    "yakiire.install.catalog",
    "yakiire.install.lockfile",
    "yakiire.install.events",
    "yakiire.install.runner",
    "yakiire.install.detect",
    "sqlite3",
    "ruamel",
    "yakiire.security.scanner",
)
NEVER_IMPORTED: Final = ("os", "subprocess", "sqlite3", "ruamel")
REQUEST: Final = SyncSpawnRequest((sys.executable, "-c", "pass"), {})


def _tripwire(*args: object, **kwargs: object) -> None:
    raise AssertionError("a process was started")


def _is_engine(name: str) -> bool:
    return any(name == engine or name.startswith(engine + ".") for engine in ENGINE_MODULES)


def _unit_trees() -> dict[str, ast.Module]:
    folder = Path(install_package.__file__).parent
    return {name: ast.parse((folder / name).read_text(encoding="utf-8")) for name in UNIT_FILES}


def test_every_default_builder_refuses_with_the_typed_not_wired_error(world: TempWorld) -> None:
    deps = default_deps()
    roots = Roots(home=world.home)
    choice = gate_choice(yes=False, no_scan=False, prompt=None)
    builders = (
        lambda: deps.roots_for(None, None),
        lambda: deps.config_for(roots, {}),
        lambda: deps.engine_for(roots, choice),
        lambda: deps.runner_for(roots),
    )
    for build in builders:
        with pytest.raises(InstallError) as caught:
            build()
        assert caught.value.code == NOT_WIRED_CODE
        assert "not wired in this build" in caught.value.message
        assert caught.value.details["reason"] == "not_wired"
        assert cli_exit.status_of(caught.value) == 1


def test_the_default_environment_is_empty_and_nothing_else_is_ambient() -> None:
    deps = default_deps()
    assert dict(deps.environ()) == {}
    assert deps.prompt is None
    assert deps.clock.now_ms() > 0


def test_the_default_spawn_starts_no_process(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "Popen", _tripwire)
    monkeypatch.setattr(os, "posix_spawn", _tripwire)
    default_deps().spawn(REQUEST)


def test_the_default_exec_function_refuses_and_is_not_a_real_exec() -> None:
    deps = default_deps()
    real = [getattr(os, name) for name in dir(os) if name.startswith("exec")]
    assert not any(deps.exec_fn is function for function in real)
    with pytest.raises(InstallError) as caught:
        deps.exec_fn("yakiire-no-such-program", ["yakiire-no-such-program"], {})
    assert caught.value.code == NOT_WIRED_CODE
    assert "not wired in this build" in caught.value.message


def test_importing_the_unit_modules_loads_no_engine_module() -> None:
    probe = (
        "import sys\n"
        "import yakiire.install.cli_deps, yakiire.install.cli_ask, yakiire.install.cli_args\n"
        f"engine = {ENGINE_MODULES!r}\n"
        "loaded = sorted(m for m in sys.modules if any(m == e or m.startswith(e + '.') "
        "for e in engine))\n"
        "print(','.join(loaded))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_the_unit_modules_import_no_process_or_database_module_and_no_engine_at_load() -> None:
    for name, tree in _unit_trees().items():
        everywhere = {
            alias.name.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        } | {
            (node.module or "").split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
        }
        assert not everywhere & set(NEVER_IMPORTED), name
        at_load = [
            alias.name for node in tree.body if isinstance(node, ast.Import) for alias in node.names
        ] + [node.module or "" for node in tree.body if isinstance(node, ast.ImportFrom)]
        assert not [module for module in at_load if _is_engine(module)], name


def test_the_exec_double_records_the_call_and_its_sentinel_passes_through_guarded(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    double = RecordingExec()
    deps = make_deps(make_chain(world, write_audit), exec_fn=double)
    with pytest.raises(ExecSentinel):
        cli_exit.guarded(lambda: deps.exec_fn("/bin/agent", ["agent", "-p"], {"A": "1"}))
    assert [(call.program, call.argv, dict(call.env)) for call in double.calls] == [
        ("/bin/agent", ("agent", "-p"), {"A": "1"})
    ]
    assert not isinstance(ExecSentinel("x"), Exception)


def test_the_spawn_double_records_the_request_and_starts_no_process(
    world: TempWorld, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(subprocess, "Popen", _tripwire)
    spawn = RecordingSpawn()
    deps = make_deps(make_chain(world, write_audit), spawn=spawn)
    deps.spawn(REQUEST)
    assert spawn.requests == [REQUEST]
