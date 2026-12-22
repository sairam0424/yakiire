"""Static rules of the W9 installer apps: ast walkers over a CLOSED, NAMED file set (U10).

The files are listed by name in `tests.install.support.cli_modules`, never globbed: W10 builds
`cli_sync.py` in a parallel worktree and must stay out of these rules, and the first test below
fails when a listed file is missing, so a rename cannot hide a module from the scan. Each rule is
a function over source text with failing synthetic samples (the scanner sees the violation) and
clean ones (it does not cry wolf), then it runs over the real files. The walkers read names, calls
and imports, never docstrings or comments, and import no guard module.

Rules: (R-2) no raw `typer.echo`, `click.echo`, `print` or `sys.stdout/stderr` outside `cli_out.py`;
no module-level import of an install engine module, SQLite, the YAML library or the scanner (a
`TYPE_CHECKING` block is not a module-level import); no import of `subprocess` and no `os.exec*`
or `os.spawn*`; none of `candidate_of`, `skill_item`, `plugin_item` (the capped catalog readers) or
`purge_scope` (it removes a whole scope); the string `--yes` or the name `yes` never inside an
expression that builds an override; no conftest.py; no W9 test or support module names
`os.execvpe`, `os.execv` or `os.execve`.
"""

import ast
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import cli_modules, fixtures

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

OUTPUT_FILE: Final = "cli_out.py"
OUTPUT_FUNCTIONS: Final = frozenset({"echo", "secho"})
PROCESS_PREFIXES: Final = ("exec", "spawn", "posix_spawn", "fork", "popen", "system", "kill")
CAPPED_READERS: Final = frozenset({"candidate_of", "skill_item", "plugin_item", "purge_scope"})
EXEC_NAMES: Final = frozenset(
    {"execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe"}
)
PACKAGE: Final = "yakiire.install"
# run_items.py is the engine facade of the commands: it imports apply and reconcile at module level
# and is itself loaded only inside function bodies. Its two allowances are named here, so a third
# engine import there still fails, and no other W9 module may import it at module level.
EAGER_ENGINE: Final = {
    "run_items.py": frozenset({"yakiire.install.apply", "yakiire.install.reconcile"})
}
ENGINE_FACADE: Final = "yakiire.install.run_items"


def source_of(name: str) -> str:
    return (cli_modules.INSTALL_DIR / name).read_text(encoding="utf-8")


def test_the_file_sets_are_closed_named_and_present() -> None:
    sources = cli_modules.W9_SOURCE_FILES
    tests = cli_modules.W9_TEST_FILES
    for name in (*sources, *tests):
        assert "*" not in name and ".." not in name, name
    assert len(set(sources)) == len(sources)
    assert len(set(tests)) == len(tests)
    assert "cli_sync.py" not in sources
    assert not [name for name in sources if not (cli_modules.INSTALL_DIR / name).is_file()]
    assert not [name for name in tests if not (cli_modules.TESTS_DIR / name).is_file()]
    assert OUTPUT_FILE in sources


# --- R-2: one printing module -------------------------------------------------------------------


def raw_output(source: str) -> list[str]:
    """Every use of a raw printing function: typer.echo, click.echo, print, sys.stdout/stderr."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        match node:
            case ast.Name(id="print", ctx=ast.Load()):
                found.append("print")
            case ast.Attribute(attr="echo" | "secho", value=ast.Name(id="typer" | "click")):
                found.append(ast.unparse(node))
            case ast.Attribute(attr="stdout" | "stderr", value=ast.Name(id="sys")):
                found.append(ast.unparse(node))
            case ast.ImportFrom(module="typer" | "click", names=aliases):
                found += [a.name for a in aliases if a.name in OUTPUT_FUNCTIONS]
    return found


@pytest.mark.parametrize(
    "sample",
    [
        "print('x')\n",
        "def f():\n    typer.echo('x')\n",
        "import click\nclick.secho('x')\n",
        "from typer import echo\n",
        "import sys\nsys.stderr.write('x')\n",
        "import sys\nout = sys.stdout\n",
        "emit = print\n",
    ],
)
def test_the_output_scanner_sees_every_raw_printing_shape(sample: str) -> None:
    assert raw_output(sample)


def test_the_output_scanner_ignores_text_and_the_say_functions() -> None:
    assert not raw_output("'print'\n# typer.echo('x')\ndef f():\n    say('x')\n")


@pytest.mark.parametrize("name", [n for n in cli_modules.W9_SOURCE_FILES if n != OUTPUT_FILE])
def test_no_module_but_the_output_module_prints_raw(name: str) -> None:
    assert raw_output(source_of(name)) == []


def test_the_output_module_is_the_one_that_prints() -> None:
    assert raw_output(source_of(OUTPUT_FILE))


# --- IC-13: no module-level import of an engine module ------------------------------------------


def _is_type_checking(test: ast.expr) -> bool:
    match test:
        case ast.Name(id="TYPE_CHECKING") | ast.Attribute(attr="TYPE_CHECKING"):
            return True
    return False


def _module_level(body: list[ast.stmt]) -> Iterator[ast.Import | ast.ImportFrom]:
    for stmt in body:
        match stmt:
            case ast.Import() | ast.ImportFrom():
                yield stmt
            case ast.If(test=test, body=inner, orelse=other):
                if not _is_type_checking(test):
                    yield from _module_level(inner)
                yield from _module_level(other)
            case ast.Try() | ast.TryStar():
                for block in (stmt.body, stmt.orelse, stmt.finalbody):
                    yield from _module_level(block)
                for handler in stmt.handlers:
                    yield from _module_level(handler.body)
            case ast.With(body=inner) | ast.ClassDef(body=inner):
                yield from _module_level(inner)


def _named_modules(stmt: ast.Import | ast.ImportFrom) -> list[str]:
    match stmt:
        case ast.Import(names=aliases):
            return [alias.name for alias in aliases]
        case ast.ImportFrom(module=module, names=aliases, level=level):
            parts = PACKAGE.split(".")[: len(PACKAGE.split(".")) - max(level - 1, 0)]
            base = ".".join(
                [*parts, module] if level and module else parts if level else [module or ""]
            )
            return [base, *(f"{base}.{alias.name}" for alias in aliases)]
    return []


def engine_imports(
    source: str,
    roots: tuple[str, ...] = cli_modules.ENGINE_MODULES,
    allowed: frozenset[str] = frozenset(),
) -> list[str]:
    """The `roots` modules imported at module level, except those below a name in `allowed`."""
    found: list[str] = []
    for stmt in _module_level(ast.parse(source).body):
        found += [
            name
            for name in _named_modules(stmt)
            if cli_modules.is_named(name, roots) and not cli_modules.is_named(name, allowed)
        ]
    return found


@pytest.mark.parametrize(
    "sample",
    [
        "from yakiire.install.apply import apply_plan\n",
        "import sqlite3\n",
        "from yakiire.install import apply\n",
        "from . import gate\n",
        "from .adapters.claude import X\n",
        "import ruamel.yaml\n",
        "try:\n    import yakiire.security.scanner\nexcept ImportError:\n    pass\n",
        "if True:\n    from yakiire.install.store import Store\n",
        "class K:\n    from yakiire.install.layers import load\n",
    ],
)
def test_the_engine_scanner_sees_a_module_level_import_of_every_shape(sample: str) -> None:
    assert engine_imports(sample)


@pytest.mark.parametrize(
    "sample",
    [
        "def f():\n    from yakiire.install.apply import apply_plan\n",
        "if TYPE_CHECKING:\n    from yakiire.install.gate import X\n",
        "from yakiire.install.layer_schema import LayerDoc\n",
        "from yakiire.install.gate_plan import gate_plan\n",
        "from yakiire.install.catalog_model import Catalog\n",
    ],
)
def test_the_engine_scanner_lets_lazy_type_only_and_neighbour_imports_pass(sample: str) -> None:
    assert engine_imports(sample) == []


def test_an_allowance_covers_only_the_module_it_names() -> None:
    sample = (
        "from yakiire.install.apply import apply_plan\nfrom yakiire.install.store import Store\n"
    )
    flagged = engine_imports(sample, allowed=frozenset({"yakiire.install.apply"}))
    assert flagged == ["yakiire.install.store", "yakiire.install.store.Store"]


@pytest.mark.parametrize("name", cli_modules.W9_SOURCE_FILES)
def test_no_w9_module_imports_an_engine_module_at_module_level(name: str) -> None:
    allowed = EAGER_ENGINE.get(name, frozenset())
    assert engine_imports(source_of(name), allowed=allowed) == []


@pytest.mark.parametrize("name", [n for n in cli_modules.W9_SOURCE_FILES if n not in EAGER_ENGINE])
def test_no_other_w9_module_imports_the_engine_facade_at_module_level(name: str) -> None:
    assert engine_imports(source_of(name), roots=(ENGINE_FACADE,)) == []


# --- IC-30: no process start of our own ---------------------------------------------------------


def process_starters(source: str) -> list[str]:
    """Imports of `subprocess` and uses of `os.exec*`, `os.spawn*` and their relatives."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        match node:
            case ast.Import(names=aliases):
                found += [a.name for a in aliases if a.name.split(".")[0] == "subprocess"]
            case ast.ImportFrom(module=str() as module, names=aliases):
                if module.split(".")[0] == "subprocess":
                    found.append(module)
                if module == "os":
                    found += [
                        f"os.{a.name}" for a in aliases if a.name.startswith(PROCESS_PREFIXES)
                    ]
            case ast.Attribute(attr=attr, value=ast.Name(id="os")) if attr.startswith(
                PROCESS_PREFIXES
            ):
                found.append(f"os.{attr}")
            case ast.Attribute(value=ast.Name(id="subprocess")):
                found.append(ast.unparse(node))
    return found


@pytest.mark.parametrize(
    "sample",
    [
        "import subprocess\n",
        "def f():\n    import subprocess as sp\n",
        "from subprocess import run\n",
        "import os\nos.execvpe('a', [], {})\n",
        "import os\nos.spawnv(0, 'a', [])\n",
        "from os import execv\n",
        "import os\nos.fork()\n",
    ],
)
def test_the_process_scanner_sees_every_starter_shape(sample: str) -> None:
    assert process_starters(sample)


def test_the_process_scanner_lets_ordinary_os_use_pass() -> None:
    assert process_starters("import os\nos.path.join('a', 'b')\nos.environ\n'subprocess'\n") == []


@pytest.mark.parametrize("name", cli_modules.W9_SOURCE_FILES)
def test_no_w9_module_starts_a_process_on_its_own(name: str) -> None:
    assert process_starters(source_of(name)) == []


# --- item scope: the capped catalog readers and the whole-scope purge ---------------------------


def references(source: str, names: frozenset[str]) -> set[str]:
    """Which of `names` the code uses, defines, imports or hands to getattr as a string."""
    seen: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        match node:
            case (
                ast.Name(id=name)
                | ast.Attribute(attr=name)
                | ast.arg(arg=name)
                | ast.FunctionDef(name=name)
                | ast.AsyncFunctionDef(name=name)
                | ast.ClassDef(name=name)
            ):
                seen.add(name)
            case ast.keyword(arg=str() as name):
                seen.add(name)
            case ast.alias(name=name, asname=alias):
                seen.update(name.split("."))
                if alias is not None:
                    seen.add(alias)
            case ast.ImportFrom(module=str() as module):
                seen.update(module.split("."))
            case ast.Constant(value=str() as text):
                seen.add(text)
    return seen & names


@pytest.mark.parametrize(
    "sample",
    [
        "from yakiire.install.tiers import candidate_of\n",
        "x = catalog.skill_item(1)\n",
        "plugin_item(1)\n",
        "import yakiire.install.remove as r\nr.purge_scope(1)\n",
        "getattr(mod, 'purge_scope')\n",
        "def purge_scope():\n    pass\n",
    ],
)
def test_the_reader_scanner_sees_every_reference_shape(sample: str) -> None:
    assert references(sample, CAPPED_READERS)


def test_the_reader_scanner_ignores_prose() -> None:
    assert not references(
        '"""It never calls purge_scope or candidate_of."""\n# skill_item\n', CAPPED_READERS
    )


@pytest.mark.parametrize("name", cli_modules.W9_SOURCE_FILES)
def test_no_w9_module_uses_the_capped_readers_or_the_whole_scope_purge(name: str) -> None:
    assert references(source_of(name), CAPPED_READERS) == set()


# --- R-6: --yes never answers an override -------------------------------------------------------


def _name_of(node: ast.AST) -> str:
    match node:
        case ast.Name(id=name) | ast.Attribute(attr=name):
            return name
    return ""


def yes_in_override(source: str) -> list[int]:
    """Lines where `yes` or the string `--yes` sits inside an expression that builds an override."""
    suspects: list[ast.AST] = []
    for node in ast.walk(ast.parse(source)):
        match node:
            case ast.keyword(arg=str() as arg, value=value) if "override" in arg:
                suspects.append(value)
            case ast.Assign(targets=targets, value=value) if any(
                "override" in _name_of(target) for target in targets
            ):
                suspects.append(value)
            case ast.AnnAssign(target=target, value=value) if value is not None and (
                "override" in _name_of(target)
            ):
                suspects.append(value)
            case ast.Call(func=func) if "override" in _name_of(func):
                suspects.append(node)
            case ast.FunctionDef(name=name) if "override" in name:
                suspects.append(node)
    lines: list[int] = []
    for suspect in suspects:
        for inner in ast.walk(suspect):
            match inner:
                case (
                    ast.Name(id="yes")
                    | ast.Attribute(attr="yes")
                    | ast.Constant(value="--yes" | "yes")
                ):
                    lines.append(inner.lineno)
    return lines


@pytest.mark.parametrize(
    "sample",
    [
        "choice = make(asker=a, override=lambda ask: yes)\n",
        "override = make_asker(yes)\n",
        "override: object = '--yes' in argv\n",
        "x = build_override(options.yes)\n",
        "def override_asker(ask):\n    return yes\n",
        "self.override = a if yes else b\n",
    ],
)
def test_the_override_scanner_sees_yes_in_every_override_shape(sample: str) -> None:
    assert yes_in_override(sample)


@pytest.mark.parametrize(
    "sample",
    [
        "choice = make(asker=make_asker(yes), override=ask_through(prompt))\n",
        "override = None if prompt is None else prompt_override(prompt)\n",
        "def override_asker(prompt):\n    return prompt\n",
        "help_text = 'Use --yes to answer the ordinary asks'\n",
    ],
)
def test_the_override_scanner_lets_yes_stay_in_the_ordinary_asker(sample: str) -> None:
    assert yes_in_override(sample) == []


@pytest.mark.parametrize("name", cli_modules.W9_SOURCE_FILES)
def test_no_w9_module_builds_an_override_from_yes(name: str) -> None:
    assert yes_in_override(source_of(name)) == []


# --- judge hygiene: no conftest, no real exec in a test ------------------------------------------


def named_execs(source: str) -> list[str]:
    """Uses of `os.exec*` by name: an attribute of os, an import from os, or a getattr string."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        match node:
            case ast.Attribute(attr=attr, value=ast.Name(id="os" | "posix")) if attr in EXEC_NAMES:
                found.append(f"os.{attr}")
            case ast.ImportFrom(module="os" | "posix", names=aliases):
                found += [a.name for a in aliases if a.name in EXEC_NAMES]
            case ast.Call(
                func=ast.Name(id="getattr"), args=[_, ast.Constant(value=str() as text), *_]
            ) if text in EXEC_NAMES:
                found.append(text)
    return found


def _is_autouse(decorator: ast.expr) -> bool:
    match decorator:
        case ast.Call(keywords=keywords):
            return any(
                keyword.arg == "autouse"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in keywords
            )
    return False


def _patches_os(node: ast.AST) -> bool:
    for call in ast.walk(node):
        match call:
            case ast.Call(func=ast.Attribute(attr="setattr"), args=[ast.Name(id="os"), *_]):
                return True
    return False


def has_exec_guard(source: str) -> bool:
    """True when an autouse fixture replaces functions of `os`, so a real exec can not run."""
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.FunctionDef)
            and any(_is_autouse(decorator) for decorator in node.decorator_list)
            and _patches_os(node)
        ):
            return True
    return False


def unguarded_execs(source: str) -> list[str]:
    """The real exec names a module uses without installing the autouse guard of `os`."""
    names = named_execs(source)
    return [] if has_exec_guard(source) else names


@pytest.mark.parametrize(
    "sample",
    [
        "import os\nrun(execvpe=os.execvpe)\n",
        "import os\nos.execv('a', [])\n",
        "from os import execve\n",
        "import os\ngetattr(os, 'execvpe')\n",
    ],
)
def test_the_exec_scanner_sees_every_naming_shape(sample: str) -> None:
    assert named_execs(sample)
    assert unguarded_execs(sample)


@pytest.mark.parametrize(
    "sample",
    [
        "import os\n@pytest.fixture\ndef g(monkeypatch):\n"
        "    monkeypatch.setattr(os, 'x', f)\nos.execvpe\n",
        "import os\n@pytest.fixture(autouse=True)\ndef g(monkeypatch):\n"
        "    monkeypatch.setattr(t, 'x', f)\nos.execvpe\n",
    ],
)
def test_a_fixture_that_is_not_the_autouse_os_guard_does_not_excuse_a_real_exec(
    sample: str,
) -> None:
    assert unguarded_execs(sample)


def test_an_autouse_fixture_that_replaces_the_os_functions_excuses_the_name() -> None:
    guarded = (
        "import os\n@pytest.fixture(autouse=True)\ndef g(monkeypatch):\n"
        "    for n in NAMES:\n        monkeypatch.setattr(os, n, refuse)\n"
        "def test_it():\n    os.execvpe\n"
    )
    assert named_execs(guarded)
    assert unguarded_execs(guarded) == []


def test_the_exec_scanner_lets_a_double_named_execvpe_pass() -> None:
    assert named_execs("run(execvpe=double)\ndef execvpe(a):\n    pass\n") == []


@pytest.mark.parametrize("name", cli_modules.W9_TEST_FILES)
def test_no_w9_test_module_names_a_real_exec_without_the_guard(name: str) -> None:
    path: Path = cli_modules.TESTS_DIR / name
    assert unguarded_execs(path.read_text(encoding="utf-8")) == []


def test_no_conftest_exists_in_the_install_tests_or_sources() -> None:
    assert sorted(cli_modules.TESTS_DIR.rglob("conftest.py")) == []
    assert sorted(cli_modules.INSTALL_DIR.rglob("conftest.py")) == []
