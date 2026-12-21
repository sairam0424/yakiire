"""MISSED-seam: no W8 module deletes, renames, links or writes a path itself.

Every destructive or writing verb of the apply path goes through `FsJail` or the skill store
(`skillstore/`, `fsjail.py`), which are the only modules that may call them. This scans the AST of
every W8 module that exists on disk, so the test stays green while the later units land and starts
guarding each new module the moment its file appears. The scanner is proven live on synthetic
sources: one per verb that must be caught and one of look-alikes that must not be.
"""

import ast
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.support.paths import SRC

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

INSTALL_ROOT: Final = SRC / "yakiire" / "install"
W8_MODULES: Final = (
    "gated_stage",
    "dir_applier",
    "dir_links",
    "native_gate",
    "apply",
    "apply_report",
    "op_rows",
    "remove",
    "withdraw",
    "add_skill",
    "gate_plan",
    "member_gate",
    "gate_token",
    "bus_events",
)
OS_VERBS: Final = frozenset(
    {"remove", "unlink", "rmdir", "rename", "renames", "replace", "symlink", "link"}
    | {"makedirs", "mkdir"}
)
SHUTIL_VERBS: Final = frozenset({"rmtree", "move"})
PATH_VERBS: Final = frozenset(
    {"unlink", "rmdir", "write_text", "write_bytes", "mkdir", "touch", "rename"}
    | {"symlink_to", "hardlink_to"}
)
WRITE_FLAGS: Final = frozenset({"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"})
WRITE_MODE_CHARS: Final = "wax+"
OS_NAMES: Final = frozenset({"os", "posix"})


def _write_mode(arguments: list[ast.expr], keywords: list[ast.keyword], at: int) -> bool:
    modes = [arguments[at]] if len(arguments) > at else []
    modes += [word.value for word in keywords if word.arg == "mode"]
    return any(
        isinstance(mode, ast.Constant)
        and isinstance(mode.value, str)
        and any(char in mode.value for char in WRITE_MODE_CHARS)
        for mode in modes
    )


def _attribute_verb(node: ast.Call, func: ast.Attribute) -> str | None:
    receiver = func.value.id if isinstance(func.value, ast.Name) else ""
    attr = func.attr
    if receiver in OS_NAMES and attr in OS_VERBS:
        return f"os.{attr}"
    if receiver == "os" and attr == "open":
        flags = {n.attr for arg in node.args for n in ast.walk(arg) if isinstance(n, ast.Attribute)}
        return "os.open(write)" if flags & WRITE_FLAGS else None
    if receiver == "shutil" and (attr in SHUTIL_VERBS or attr.startswith("copy")):
        return f"shutil.{attr}"
    if attr in PATH_VERBS:
        return f"Path.{attr}"
    one_argument = len(node.args) == 1 and not node.keywords
    if attr == "replace" and one_argument and receiver != "dataclasses":
        return "Path.replace"
    if attr == "open" and _write_mode(node.args, node.keywords, 0):
        return "Path.open(write)"
    return None


def destructive_verbs(source: str) -> list[tuple[int, str]]:
    """Every call in `source` that deletes, renames, links, creates or writes a path."""
    found: list[tuple[int, str]] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module in {"os", "shutil"}:
            banned = OS_VERBS | SHUTIL_VERBS | {"open"}
            found += [
                (node.lineno, f"from {node.module} import {a.name}")
                for a in node.names
                if a.name in banned
            ]
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        verb: str | None = None
        if isinstance(func, ast.Attribute):
            verb = _attribute_verb(node, func)
        elif isinstance(func, ast.Name) and func.id == "open":
            verb = "open(write)" if _write_mode(node.args, node.keywords, 1) else None
        if verb is not None:
            found.append((node.lineno, verb))
    return found


def existing_modules() -> list[str]:
    return [name for name in W8_MODULES if (INSTALL_ROOT / f"{name}.py").is_file()]


# --- the W8 modules that exist ----------------------------------------------------------------


def test_the_listed_modules_that_exist_include_the_ones_landed_so_far() -> None:
    present = existing_modules()
    assert {"gated_stage", "dir_applier", "gate_plan", "gate_token"} <= set(present)


@pytest.mark.parametrize("name", existing_modules())
def test_a_w8_module_calls_no_destructive_verb_outside_the_jail_and_the_store(name: str) -> None:
    source = (INSTALL_ROOT / f"{name}.py").read_text(encoding="utf-8")
    assert destructive_verbs(source) == [], f"{name}.py must go through FsJail or skillstore"


# --- the scanner is live ----------------------------------------------------------------------

OFFENDING: Final = {
    "os.remove": "import os\nos.remove(p)\n",
    "os.unlink": "import os\nos.unlink(p)\n",
    "os.rmdir": "import os\nos.rmdir(p)\n",
    "os.rename": "import os\nos.rename(a, b)\n",
    "os.renames": "import os\nos.renames(a, b)\n",
    "os.replace": "import os\nos.replace(a, b)\n",
    "os.symlink": "import os\nos.symlink(a, b)\n",
    "os.link": "import os\nos.link(a, b)\n",
    "os.makedirs": "import os\nos.makedirs(p)\n",
    "os.mkdir": "import os\nos.mkdir(p)\n",
    "os.open(write)": "import os\nos.open(p, os.O_WRONLY | os.O_CREAT)\n",
    "shutil.rmtree": "import shutil\nshutil.rmtree(p)\n",
    "shutil.move": "import shutil\nshutil.move(a, b)\n",
    "shutil.copytree": "import shutil\nshutil.copytree(a, b)\n",
    "shutil.copy2": "import shutil\nshutil.copy2(a, b)\n",
    "Path.unlink": "p.unlink()\n",
    "Path.rmdir": "p.rmdir()\n",
    "Path.write_text": "p.write_text('x')\n",
    "Path.write_bytes": "p.write_bytes(b'x')\n",
    "Path.mkdir": "p.mkdir(parents=True)\n",
    "Path.touch": "p.touch()\n",
    "Path.rename": "p.rename(q)\n",
    "Path.replace": "p.replace(q)\n",
    "Path.symlink_to": "p.symlink_to(q)\n",
    "Path.hardlink_to": "p.hardlink_to(q)\n",
    "open(write)": "open(p, 'w')\n",
    "open(write) by keyword": "open(p, mode='ab')\n",
    "Path.open(write)": "p.open('w')\n",
    "from os import remove": "from os import remove\n",
}
LOOK_ALIKES: Final = (
    "import dataclasses\nx = dataclasses.replace(row, id='a')\n",
    "text = 'a-b'.replace('-', '_')\n",
    "data = open(p).read()\n",
    "data = open(p, 'rb').read()\n",
    "data = p.read_text()\n",
    "import os\nnames = os.listdir(p)\n",
    "import os\nfd = os.open(p, os.O_RDONLY)\n",
    "text = p.open('r').read()\n",
)


@pytest.mark.parametrize("verb", sorted(OFFENDING))
def test_the_scanner_names_each_offending_verb(verb: str) -> None:
    names = [name for _, name in destructive_verbs(OFFENDING[verb])]
    assert names, f"the scanner missed {verb}"


@pytest.mark.parametrize("source", LOOK_ALIKES)
def test_the_scanner_lets_the_look_alikes_pass(source: str) -> None:
    assert destructive_verbs(source) == []


def test_the_scanner_reports_the_line_of_the_offence(tmp_path: Path) -> None:
    assert destructive_verbs("x = 1\n\nimport os\nos.remove(p)\n") == [(4, "os.remove")]
