"""No market module starts a process, and only `gitexec.py` may call `proc.run` (contract C2).

Two negative rules over `src/yakiire/market`, both read from the syntax tree:

- no file uses a starter (`subprocess`, `os.system`, `os.popen`, `os.exec*`, `os.spawn*`,
  `os.posix_spawn*`, `multiprocessing`, `asyncio.create_subprocess_*`, `pty`), whatever name it
  gives the module or the function;
- no file but `gitexec.py` reads `yakiire.core.proc.run`.

The positive half (`gitexec.py` has exactly one call site) is asserted by the unit that creates
that file, so nothing here depends on it existing.

Mutation check: dropping a starter from the scanner, or letting a second file name pass the
`gitexec.py` exemption, turns the controls red.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, scan

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

ALLOWED_RUNNER: Final = "gitexec.py"


def starters(folder: Path) -> dict[str, list[str]]:
    """Relative file name -> the starters it uses, for every file below the folder."""
    found = {
        path.relative_to(folder).as_posix(): scan.process_starts(path)
        for path in scan.python_files(folder)
    }
    return {name: labels for name, labels in found.items() if labels}


def runners(folder: Path) -> dict[str, int]:
    """Relative file name -> reads of `proc.run`, for every file below the folder but gitexec.py."""
    found = {
        name: scan.proc_run_calls(path)
        for path in scan.python_files(folder)
        if (name := path.relative_to(folder).as_posix()) != ALLOWED_RUNNER
    }
    return {name: count for name, count in found.items() if count}


def test_no_market_module_uses_a_starter() -> None:
    assert scan.market_sources() != []
    assert starters(scan.MARKET_DIR) == {}


def test_no_market_module_but_gitexec_reads_proc_run() -> None:
    assert runners(scan.MARKET_DIR) == {}


def _plant(folder: Path, files: dict[str, str]) -> None:
    for name, source in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")


def test_the_starter_rule_names_each_planted_offender_and_only_those(tmp_path: Path) -> None:
    _plant(
        tmp_path,
        {
            "clean.py": "import json\nimport os\nos.path.join('a')\n",
            "models.py": "import subprocess\n",
            "sub/deep.py": "import os\nos.popen('x')\n",
            "gitexec.py": "from yakiire.core import proc\nproc.run(['git'])\n",
            "text_only.py": "# import subprocess\nTEXT = 'os.system'\n",
        },
    )
    assert starters(tmp_path) == {"models.py": ["subprocess"], "sub/deep.py": ["os.popen"]}


def test_the_runner_rule_exempts_only_the_top_level_gitexec(tmp_path: Path) -> None:
    proc_call = "from yakiire.core import proc\nproc.run(['git'])\n"
    _plant(
        tmp_path,
        {
            "gitexec.py": proc_call,
            "discover.py": proc_call,
            "sub/gitexec.py": proc_call,
            "gitexec_two.py": proc_call,
            "models.py": "from yakiire.core import proc\nproc.pick_env(['PATH'])\n",
            "aliased.py": "from yakiire.core.proc import run as go\ngo(['git'])\n",
        },
    )
    assert runners(tmp_path) == {
        "aliased.py": 1,
        "discover.py": 1,
        "gitexec_two.py": 1,
        "sub/gitexec.py": 1,
    }


def test_the_runner_rule_has_nothing_to_say_about_a_folder_without_calls(tmp_path: Path) -> None:
    _plant(tmp_path, {"models.py": "X = 1\n", "gitexec.py": "X = 2\n"})
    assert runners(tmp_path) == {}
    assert starters(tmp_path) == {}
