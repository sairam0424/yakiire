"""IC-30, the static scan tested on its own, part two: the starters of the standard library that
are neither `subprocess` nor a plain `os` call.

Contract text (plan, section D of the L3 behaviours):

    "IC-30 The only subprocess in wave A is `claude plugin validate`, argv list, shell=False, 30 s,
    fresh CLAUDE_CONFIG_DIR, env allow-list; a path starting with '-' is rejected before any
    subprocess."

The first part (test_ic_30_starter_scan.py) pins the starters of `subprocess`, `pty`,
`multiprocessing`, `os` and the event loop. An independent check mutated the package with four more
ways to start a process, and the scan filed none of them, so the contract could be broken without
turning red:

* the module `posix` (`os` is built on it, and `posix.system` is `os.system`);
* `ctypes` (a function loaded from the C library, `ctypes.CDLL(None).system(b"true")`);
* `webbrowser` (`webbrowser.open` starts the browser as a process);
* `concurrent.futures.ProcessPoolExecutor`, under whatever name the code holds it.

Their siblings are pinned with them: `nt` and `_winapi` (the Windows twins of `posix`),
`os.startfile`, `_ctypes`, `venv` (it runs `ensurepip` as a process) and `pipes` (a shell pipeline).
The scan files the import of such a module, because nothing the package needs lives there, and it
files `ProcessPoolExecutor` by its name, because `ThreadPoolExecutor` of the same package is fine.

The modules and the names are spelled out here, not read from the scan's own tables: a name that
falls out of a table of the scan must turn a test red. The snippets are text for `ast.parse`:
nothing here imports or runs any of them.
"""

import pytest

from tests.contracts.starters_b import uses_in_source
from tests.contracts.test_ic_30_starter_scan import MODULE_FORMS

POOL: str = "ProcessPoolExecutor"
POOL_MODULE: str = "concurrent.futures"
POOL_USE: str = "concurrent.futures.ProcessPoolExecutor"

# a module whose import alone is a use, and what the use is called
IMPORTS = (
    ("import posix\n", "import posix"),
    ("import posix as _p\n", "import posix as _p"),
    ("from posix import system\n", "from posix import system"),
    ("from posix import fork as go\n", "from posix import fork"),
    ("import nt\n", "import nt"),
    ("from nt import startfile\n", "from nt import startfile"),
    ("import _winapi\n", "import _winapi"),
    ("import ctypes\n", "import ctypes"),
    ("import ctypes as _c\n", "import ctypes as _c"),
    ("import ctypes.util\n", "import ctypes.util"),
    ("from ctypes import CDLL\n", "from ctypes import CDLL"),
    ("from ctypes.util import find_library\n", "from ctypes.util import find_library"),
    ("import _ctypes\n", "import _ctypes"),
    ("import webbrowser\n", "import webbrowser"),
    ("import webbrowser as _w\n", "import webbrowser as _w"),
    ("from webbrowser import open as go\n", "from webbrowser import open"),
    ("import venv\n", "import venv"),
    ("from venv import EnvBuilder\n", "from venv import EnvBuilder"),
    ("import pipes\n", "import pipes"),
    ("from pipes import Template\n", "from pipes import Template"),
    ("import concurrent.futures.process\n", "import concurrent.futures.process"),
    (
        "from concurrent.futures.process import ProcessPoolExecutor\n",
        "from concurrent.futures.process import ProcessPoolExecutor",
    ),
    (
        "from concurrent.futures.process import BrokenProcessPool\n",
        "from concurrent.futures.process import BrokenProcessPool",
    ),
    (
        "from concurrent.futures.process import ProcessPoolExecutor, BrokenProcessPool\n",
        "from concurrent.futures.process import ProcessPoolExecutor, BrokenProcessPool",
    ),
    ("from concurrent.futures import process\n", "from concurrent.futures import process"),
    ("from concurrent.futures import process as _p\n", "from concurrent.futures import process"),
)

# a module named by a string, and what the use is called
BY_NAME = (
    ("__import__('posix')\n", "the module 'posix' imported by name"),
    ("importlib.import_module('nt')\n", "the module 'nt' imported by name"),
    ("import_module('_winapi')\n", "the module '_winapi' imported by name"),
    ("__import__('ctypes')\n", "the module 'ctypes' imported by name"),
    ("import_module('ctypes.util')\n", "the module 'ctypes.util' imported by name"),
    ("importlib.import_module('_ctypes')\n", "the module '_ctypes' imported by name"),
    ("import_module('webbrowser').open('x')\n", "the module 'webbrowser' imported by name"),
    ("import_module(name='venv')\n", "the module 'venv' imported by name"),
    ("__import__(name='pipes')\n", "the module 'pipes' imported by name"),
    (
        "importlib.import_module('concurrent.futures')\n",
        "the module 'concurrent.futures' imported by name",
    ),
    (
        "import_module('concurrent.futures.process')\n",
        "the module 'concurrent.futures.process' imported by name",
    ),
)

# a bare string that equals the name of one of the modules is a use too (a variable can hold it)
BARE_STRINGS = (
    ("x = 'posix'\n", "the string 'posix'"),
    ("x = 'nt'\n", "the string 'nt'"),
    ("x = '_winapi'\n", "the string '_winapi'"),
    ("x = 'ctypes'\n", "the string 'ctypes'"),
    ("x = '_ctypes'\n", "the string '_ctypes'"),
    ("x = 'webbrowser'\n", "the string 'webbrowser'"),
    ("x = 'venv'\n", "the string 'venv'"),
    ("x = 'pipes'\n", "the string 'pipes'"),
    ("import sys\nsys.modules['posix'].system('x')\n", "the string 'posix'"),
)

# starters that are found by the name of the thing and not by an import
OTHER_FORMS = (
    ("from concurrent import futures\nfutures.ProcessPoolExecutor(2)\n", POOL_USE),
    ("import concurrent.futures as _c\ngetattr(_c, 'ProcessPoolExecutor')\n", POOL_USE),
    ("from concurrent.futures import ProcessPoolExecutor as _p\n_p(2)\n", POOL_USE),
    ("from concurrent.futures import *\n", "from concurrent.futures import *"),
    ("from os import system\n", "from os import system"),
    ("from os import execv as _e\n", "from os import execv"),
    ("from os import startfile\n", "from os import startfile"),
    ("from asyncio import create_subprocess_exec\n", "from asyncio import create_subprocess_exec"),
    (
        "from concurrent.futures import ProcessPoolExecutor\n",
        "from concurrent.futures import ProcessPoolExecutor",
    ),
    ("from concurrent.futures import process\nprocess.ProcessPoolExecutor(2)\n", POOL_USE),
    ("import concurrent.futures\nconcurrent.futures.process.ProcessPoolExecutor(2)\n", POOL_USE),
    ("pool = concurrent.futures.ProcessPoolExecutor(2)\n", POOL_USE),
    ("import concurrent.futures\nexecutor = concurrent.futures.ProcessPoolExecutor\n", POOL_USE),
)

NOTHING_STARTED = (
    "import posixpath\nposixpath.join('a', 'b')\nPurePath('x').as_posix()\n",
    "DOT = '.venv'\nSKIPPED = ('venv-like', 'posixpath', 'ntpath', 'pipes2', 'ctypes_x')\n",
    "import ctypesx\nimport webbrowser_helpers\nimport venvs\nimport pipes2\nimport ntpath\n",
    "from ctypesx import CDLL\nfrom posixpath import join\nfrom ntpath import join as j\n",
    "import concurrent.futures\nconcurrent.futures.ThreadPoolExecutor(2)\n",
    "from concurrent.futures import ThreadPoolExecutor, Future, wait, as_completed\n",
    "from concurrent import futures\nfutures.wait([])\nfutures.ThreadPoolExecutor(2)\n",
    "import concurrent.futures as cf\ncf.as_completed([])\ncf.Future()\n",
    "pool.ProcessPoolExecutor\nself.ProcessPoolExecutor\nProcessPoolExecutorLike = 3\n",
    "def ProcessPoolExecutor():\n    pass\nProcessPoolExecutor()\n",
    "from .ctypes import CDLL\nfrom . import webbrowser\nfrom .posix import system\n",
    "import os\nos.nt_like\nos.posixish\nos.startfile_\nos.path.join('a', 'b')\n",
    "importlib.import_module('concurrentx.futures')\nimport_module('posixpath')\n",
    "import_module('yakiire.core.lint.venv_checks')\nimport_module(name)\n",
    "import concurrent.futures.processing\nfrom concurrent.futures.processes import Pool\n",
    "import_module('osmosis')\nimport_module('asyncio_helpers')\nimport_module('concurrent.futures_x')\n",
    "import_module(None)\nimport_module(b'os')\nimportlib.import_module(name=3)\nimport_module(0)\n",
)


def seen(source: str) -> set[str]:
    return {what for _, _, what in uses_in_source(source)}


@pytest.mark.parametrize(("source", "expected"), IMPORTS)
def test_importing_a_module_that_starts_a_process_through_the_standard_library_is_a_use(
    source: str, expected: str
) -> None:
    assert expected in seen(source)


@pytest.mark.parametrize(("source", "expected"), BY_NAME)
def test_naming_such_a_module_by_a_string_is_a_use(source: str, expected: str) -> None:
    assert expected in seen(source)


@pytest.mark.parametrize(("source", "expected"), BARE_STRINGS)
def test_a_bare_string_that_equals_the_name_of_such_a_module_is_a_use(
    source: str, expected: str
) -> None:
    assert expected in seen(source)


@pytest.mark.parametrize(("source", "expected"), OTHER_FORMS)
def test_the_other_ways_to_reach_the_starters_are_uses_too(source: str, expected: str) -> None:
    assert expected in seen(source)


@pytest.mark.parametrize("form", MODULE_FORMS.values(), ids=list(MODULE_FORMS))
def test_the_process_pool_is_seen_by_whatever_name_the_code_holds_it(form: str) -> None:
    assert POOL_USE in seen(form.format(m=POOL_MODULE, n=POOL))


@pytest.mark.parametrize("form", MODULE_FORMS.values(), ids=list(MODULE_FORMS))
def test_the_start_of_a_file_is_seen_by_whatever_name_the_code_holds_it(form: str) -> None:
    assert "os.startfile" in seen(form.format(m="os", n="startfile"))


@pytest.mark.parametrize("source", NOTHING_STARTED)
def test_the_scan_leaves_the_neighbours_of_these_names_alone(source: str) -> None:
    assert uses_in_source(source) == []


def test_a_use_of_one_of_them_is_filed_under_the_function_it_is_in() -> None:
    source = (
        "def outer():\n"
        "    def inner():\n"
        "        import ctypes\n"
        "    return inner\n"
        "def other():\n"
        "    import_module('nt')\n"
        "    return concurrent.futures.ProcessPoolExecutor(2)\n"
        "import webbrowser\n"
    )
    assert [(where, what) for _, where, what in uses_in_source(source)] == [
        ("inner", "import ctypes"),
        ("other", "the module 'nt' imported by name"),
        ("other", "the string 'nt'"),
        ("other", POOL_USE),
        ("<module>", "import webbrowser"),
    ]
