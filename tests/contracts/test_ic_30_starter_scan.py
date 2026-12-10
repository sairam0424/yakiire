"""IC-30, the static scan tested on its own.

Contract text (plan, section D of the L3 behaviours):

    "IC-30 The only subprocess in wave A is `claude plugin validate`, argv list, shell=False, 30 s,
    fresh CLAUDE_CONFIG_DIR, env allow-list; a path starting with '-' is rejected before any
    subprocess."

The static part of the contract (test_ic_30_only_subprocess.py) says "no module of the package
starts a process except one call site". That is only as good as the scan that looks for the
places that start one, so the scan has its own tests: a piece of source text for each way a
process can be started, and for each one the scan must file a use under the name of the starter,
whatever name the code gave the module or the function: `import os as x`, `from os import system`,
`from asyncio import create_subprocess_exec as go`, a module copied into a variable, a module
named by a string, a star import, `eval`.

The starters and the modules are spelled out here, not read from the scan's own tables: a name
that falls out of a table of the scan must turn a test red.

What a static scan does not see, and is named here so that nobody believes it does: a name built
at run time (`getattr(os, name)` with a `name` that is computed), and a program started through
code that is read from a file. The package has no such call (the lazy loaders of the packages
`core.lint`, `core.skillfmt` and `security` take `getattr(import_module(...), name)` of their own
submodules); a reviewer reads any new one.

The snippets are text for `ast.parse`: nothing here imports or runs any of them.
"""

import ast

import pytest

from tests.contracts.starters_b import SNIPPET_FILE, collect, uses_in_source

OS_STARTERS = (
    "system",
    "popen",
    "fork",
    "forkpty",
    "execl",
    "execv",
    "execve",
    "execvp",
    "spawnl",
    "spawnv",
    "spawnlp",
    "spawnvpe",
    "posix_spawn",
    "posix_spawnp",
)
SUBPROCESS_STARTERS = (
    "Popen",
    "run",
    "call",
    "check_call",
    "check_output",
    "getoutput",
    "getstatusoutput",
)
LOOP_STARTERS = (
    "create_subprocess_exec",
    "create_subprocess_shell",
    "subprocess_exec",
    "subprocess_shell",
)
MODULE_STARTERS = tuple(("os", name) for name in OS_STARTERS) + tuple(
    ("subprocess", name) for name in SUBPROCESS_STARTERS
)

# how the code can come to hold a starter of a module: `{m}` the module, `{n}` the starter
MODULE_FORMS = {
    "plain": "import {m}\n{m}.{n}('x')\n",
    "module under another name": "import {m} as _m\n_m.{n}('x')\n",
    "name imported": "from {m} import {n}\n{n}('x')\n",
    "name imported under another name": "from {m} import {n} as _f\n_f('x')\n",
    "module copied to a variable": "import {m}\n_m = {m}\n_m.{n}('x')\n",
    "module copied to a variable of a function": (
        "import {m}\ndef f():\n    _m = {m}\n    _m.{n}('x')\n"
    ),
    "module copied to a variable with a type": "import {m}\n_m: object = {m}\n_m.{n}('x')\n",
    "module copied to two variables at once": "import {m}\n_a = _m = {m}\n_m.{n}('x')\n",
    "copy of a copy": "import {m}\n_a = {m}\n_m = _a\n_m.{n}('x')\n",
    "copy of a copy, written the other way round": "import {m}\n_m = _a\n_a = {m}\n_m.{n}('x')\n",
    "copy of a copy of a copy, written the other way round": (
        "import {m}\n_m = _b\n_b = _a\n_a = {m}\n_m.{n}('x')\n"
    ),
    "module imported inside a function": "def f():\n    import {m} as _m\n    _m.{n}('x')\n",
}
# the starters of the event loop: methods of any object, and functions of asyncio
LOOP_FORMS = {
    "method of an object": "loop.{n}('x')\n",
    "function of asyncio": "import asyncio\nasyncio.{n}('x')\n",
    "asyncio under another name": "import asyncio as _a\n_a.{n}('x')\n",
    "name imported": "from asyncio import {n}\n{n}('x')\n",
    "name imported under another name": "from asyncio import {n} as _g\n_g('x')\n",
    "name imported from the submodule": "from asyncio.subprocess import {n} as _g\n_g('x')\n",
    "submodule under another name": "from asyncio import subprocess as _s\n_s.{n}('x')\n",
    "submodule imported whole": "import asyncio.subprocess\nasyncio.subprocess.{n}('x')\n",
    "asyncio copied to a variable": "import asyncio\n_a = asyncio\n_a.{n}('x')\n",
    "name nothing was bound to": "{n}('x')\n",
}


def seen(source: str) -> set[str]:
    return {what for _, _, what in uses_in_source(source)}


@pytest.mark.parametrize(("module", "name"), MODULE_STARTERS)
@pytest.mark.parametrize("form", MODULE_FORMS.values(), ids=list(MODULE_FORMS))
def test_a_starter_of_a_module_is_seen_by_whatever_name_the_code_holds_it(
    module: str, name: str, form: str
) -> None:
    assert f"{module}.{name}" in seen(form.format(m=module, n=name))


@pytest.mark.parametrize("name", LOOP_STARTERS)
@pytest.mark.parametrize("form", LOOP_FORMS.values(), ids=list(LOOP_FORMS))
def test_a_starter_of_the_event_loop_is_seen_by_whatever_name_the_code_holds_it(
    name: str, form: str
) -> None:
    assert name in seen(form.format(n=name))


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import subprocess\n", "import subprocess"),
        ("import subprocess as sp\n", "import subprocess as sp"),
        ("import pty\n", "import pty"),
        ("import multiprocessing.pool\n", "import multiprocessing.pool"),
        ("import _posixsubprocess\n", "import _posixsubprocess"),
        ("from subprocess import run\n", "from subprocess import run"),
        ("from pty import spawn\n", "from pty import spawn"),
        ("from pty import spawn as go\n", "from pty import spawn"),
        ("from subprocess import run, call\n", "from subprocess import run, call"),
        ("from multiprocessing.pool import Pool\n", "from multiprocessing.pool import Pool"),
        ("from _posixsubprocess import fork_exec\n", "from _posixsubprocess import fork_exec"),
        ("x = 'subprocess'\n", "the string 'subprocess'"),
        ("x = 'pty'\n", "the string 'pty'"),
        ("x = 'multiprocessing'\n", "the string 'multiprocessing'"),
        ("x = '_posixsubprocess'\n", "the string '_posixsubprocess'"),
    ],
)
def test_importing_a_module_that_starts_processes_is_a_use(source: str, expected: str) -> None:
    assert expected in seen(source)


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("__import__('os')\n", "the module 'os' imported by name"),
        ("__import__('os').system('x')\n", "the module 'os' imported by name"),
        ("import_module('os').system('x')\n", "the module 'os' imported by name"),
        ("importlib.import_module('asyncio')\n", "the module 'asyncio' imported by name"),
        ("importlib.import_module('os.path')\n", "the module 'os.path' imported by name"),
        ("import_module(name='os')\n", "the module 'os' imported by name"),
        ("__import__(name='asyncio')\n", "the module 'asyncio' imported by name"),
        ("importlib.import_module(name='pty')\n", "the module 'pty' imported by name"),
        ("__import__('subprocess')\n", "the module 'subprocess' imported by name"),
        (
            "import_module('multiprocessing.pool')\n",
            "the module 'multiprocessing.pool' imported by name",
        ),
        ("eval('1')\n", "a use of eval"),
        ("exec('x = 1')\n", "a use of exec"),
        ("run_it = eval\n", "a use of eval"),
        ("loader = __import__\n", "a use of __import__"),
        ("import os\ngetattr(os, 'system')('x')\n", "os.system"),
        ("import os as _o\ngetattr(_o, 'execv')\n", "os.execv"),
        ("import subprocess\ngetattr(subprocess, 'run')\n", "subprocess.run"),
        ("import asyncio\ngetattr(asyncio, 'create_subprocess_exec')\n", "create_subprocess_exec"),
        ("from os import *\n", "from os import *"),
        ("from asyncio import *\n", "from asyncio import *"),
        ("from asyncio.subprocess import *\n", "from asyncio.subprocess import *"),
    ],
)
def test_the_ways_to_reach_a_starter_without_naming_it_are_uses_too(
    source: str, expected: str
) -> None:
    assert expected in seen(source)


@pytest.mark.parametrize(
    "source",
    [
        "import os\nos.path.join('a', 'b')\nos.environ.get('X')\nos.getcwd()\nos.fspath('x')\n",
        "import os\nos.get_exec_path()\nos.open('x', 0)\nos.fdopen(1)\nos.killpg(1, 9)\n",
        "from os import path, getcwd, environ, PathLike, fspath, get_exec_path\n",
        "import os as _o\n_o.getcwd()\n_o.path.exists('x')\n",
        "import asyncio\nasyncio.run(main())\nasyncio.sleep(1)\nasyncio.create_task(x)\n",
        "from asyncio import run, sleep, create_task\n",
        "executor.run(x)\nthing.system\nself.spawn()\njob.fork()\nparser.exec_path\n",
        "def run():\n    pass\nrun()\nsystem = 3\nexecv = 4\n",
        "import ast\nast.literal_eval('1')\nregex.compile('x')\nloader.exec_module(m)\n",
        "importlib.import_module('yakiire.core.lint.claude_validate')\nimport_module(name)\n",
        "getattr(import_module(f'{_PACKAGE}.{submodule}'), name)\n",
        "import os\ngetattr(os, 'O_NOFOLLOW', 0)\ngetattr(os, name)\ngetattr(other, 'system')\n",
        "importlib.import_module('json')\nimport_module(name='json')\nimport_module(other=1)\n",
        "from .os import system\nfrom . import create_subprocess_exec\nfrom .asyncio import *\n",
        "from json import *\nfrom os.path import *\nfrom os import path as p\n",
        "subprocess_shell = 1\ncreate_subprocess_exec = None\ndef f(execv=None): ...\n",
        "PLATFORM = 'os'\nKEY = 'asyncio'\nWORD = 'system'\n",
        '"""Starts a subprocess and a pty, and says so."""\n',
    ],
    ids=[
        "os helpers that start nothing",
        "os names that only look like starters",
        "names imported from os that start nothing",
        "os under another name, harmless calls",
        "asyncio calls that start nothing",
        "names imported from asyncio that start nothing",
        "methods of other objects with the same names",
        "plain names with the same words",
        "eval-like names that are not eval",
        "importing a module by a name that is not a starter's",
        "the lazy loader of a package",
        "getattr of names that start nothing",
        "importing a module by name that holds no starter",
        "relative imports that only look like starters",
        "star imports of modules that start nothing",
        "names that are only assigned or taken as parameters",
        "strings that are only words",
        "a docstring that talks about processes",
    ],
)
def test_the_scan_leaves_code_that_starts_nothing_alone(source: str) -> None:
    assert uses_in_source(source) == []


def test_a_use_is_filed_under_the_function_it_is_in() -> None:
    source = (
        "import os\n"
        "def outer():\n"
        "    def inner():\n"
        "        os.system('x')\n"
        "    return inner\n"
        "class Holder:\n"
        "    attribute = os.forkpty()\n"
        "    def method(self):\n"
        "        os.popen('x')\n"
        "async def waiter():\n"
        "    await loop.subprocess_exec('x')\n"
        "os.fork()\n"
    )
    assert uses_in_source(source) == [
        (SNIPPET_FILE, "inner", "os.system"),
        (SNIPPET_FILE, "Holder", "os.forkpty"),
        (SNIPPET_FILE, "method", "os.popen"),
        (SNIPPET_FILE, "waiter", "subprocess_exec"),
        (SNIPPET_FILE, "<module>", "os.fork"),
    ]


@pytest.mark.parametrize(
    "source",
    [
        "import subprocess\nsubprocess.run(['x'])\n",
        "import subprocess as sp\nsp.run(['x'])\n",
        "from subprocess import run\nrun(['x'])\n",
        "from subprocess import run as go\ngo(['x'])\n",
        "import subprocess\n_s = subprocess\n_s.run(['x'])\n",
    ],
    ids=["plain", "module under another name", "name imported", "name renamed", "module copied"],
)
def test_a_call_of_a_subprocess_starter_is_listed_as_a_call_whatever_it_is_called(
    source: str,
) -> None:
    assert collect(SNIPPET_FILE, ast.parse(source)).calls == [
        (SNIPPET_FILE, "<module>", "subprocess.run")
    ]


def test_naming_the_type_of_a_process_is_a_use_and_no_call() -> None:
    source = "import subprocess\ndef end(process: subprocess.Popen[bytes]) -> None: ...\n"
    found = collect(SNIPPET_FILE, ast.parse(source))
    assert (SNIPPET_FILE, "end", "subprocess.Popen") in found.uses
    assert found.calls == []


def test_the_calls_of_the_operating_system_are_uses_and_no_subprocess_call() -> None:
    found = collect(SNIPPET_FILE, ast.parse("import os\nos.system('x')\n"))
    assert found.uses == [(SNIPPET_FILE, "<module>", "os.system")]
    assert found.calls == []


def test_the_starters_of_the_event_loop_are_uses_and_no_subprocess_call() -> None:
    source = "import asyncio\nasyncio.create_subprocess_exec('x')\nloop.subprocess_shell('x')\n"
    found = collect(SNIPPET_FILE, ast.parse(source))
    assert [what for _, _, what in found.uses] == ["create_subprocess_exec", "subprocess_shell"]
    assert found.calls == []


def test_a_chain_of_eight_copies_written_the_other_way_round_is_followed() -> None:
    """The longest chain the scan follows; a longer one is cut off (an arbitrary bound, named
    MAX_COPY_PASSES in the scan, that no code of the package comes near)."""
    copies = "".join(f"_v{depth} = _v{depth - 1}\n" for depth in range(8, 1, -1))
    assert "os.system" in seen(f"import os\n{copies}_v1 = os\n_v8.system('x')\n")
