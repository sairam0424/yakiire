"""What the contract tests IC-01 to IC-10 share: running the program, reading what it printed,
building small trees, reading the source with the `ast` module, spying on the one MCP detector and
raising an exception at a seam of a command in a child process.

Not a test module (pytest collects only `test_*.py`). The other contract lane keeps its own
`helpers_b.py`; nothing here imports it. A contract derives its expectations from the contract
text, never from what the program prints, so this module only moves bytes around: it holds no
expected value of any contract.

Runs go through the real application (`yakiire.cli.app`) under the Typer runner, in this process,
with the working folder and the home folder a test chose (`monkeypatch`), so no test touches the
real ones. Typer colours and boxes its usage errors in some environments, so `flat` takes that out
before a test looks for words.
"""

import ast
import importlib
import json
import os
import pkgutil
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Final

import pytest
from typer.testing import CliRunner

import yakiire
from tests.support.adversarial import CLI_TIMEOUT_S, CliResult, cli_environment
from tests.support.paths import SRC
from tests.support.trees import FileSpec, write_tree
from yakiire.cli import app
from yakiire.core import mcpsurfaces
from yakiire.core.mcpsurfaces import McpSurface

HASH_RE: Final = re.compile(r"[0-9a-f]{64}")
CLI_COLUMNS: Final = "200"
PACKAGE: Final = "yakiire"

SKILL_DESCRIPTION: Final = "Demo skill for the contract tests. Use when checking the contracts."
DEFAULT_BODY: Final = "# Demo\n1. Run the tests.\n"
_ANSI: Final = re.compile(r"\x1b\[[0-9;]*m")
_BOX: Final = str.maketrans(dict.fromkeys("│╭╰╮╯─", " "))

_RUNNER: Final = CliRunner()


# --- running the program ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, eq=False)
class Run:
    """What one command did: its exit code, both streams and the exception that escaped it."""

    exit_code: int
    stdout: str
    stderr: str
    exception: BaseException | None


def invoke(*args: str, stdin: str | None = None) -> Run:
    """`yakiire ARGS...` in this process, standard output and standard error apart."""
    result = _RUNNER.invoke(app, list(args), input=stdin, env={"COLUMNS": CLI_COLUMNS})
    return Run(result.exit_code, result.stdout, result.stderr, result.exception)


def flat(text: str) -> str:
    """`text` without colour codes and box lines, its white space folded to single blanks."""
    return " ".join(_ANSI.sub("", text).translate(_BOX).split())


def isolate(monkeypatch: pytest.MonkeyPatch, home: Path, cwd: Path) -> Path:
    """Point every folder the program might read or write at `home`, work in `cwd` (both are
    made) and return `cwd`."""
    home.mkdir(parents=True, exist_ok=True)
    cwd.mkdir(parents=True, exist_ok=True)
    for name in ("HOME", "YAKIIRE_HOME", "XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR", "TMPDIR"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.chdir(cwd)
    return cwd


# --- reading JSON without `Any` -----------------------------------------------------------------


def as_dict(value: object) -> dict[str, object]:
    assert isinstance(value, dict), f"expected a JSON object, got {type(value).__name__}"
    return {str(key): item for key, item in value.items()}


def as_list(value: object) -> list[object]:
    assert isinstance(value, list), f"expected a JSON array, got {type(value).__name__}"
    return list(value)


def as_str(value: object) -> str:
    assert isinstance(value, str), f"expected a JSON string, got {type(value).__name__}"
    return value


def as_int(value: object) -> int:
    assert isinstance(value, int) and not isinstance(value, bool), f"expected an integer: {value!r}"
    return value


def parse_object(text: str) -> dict[str, object]:
    return as_dict(json.loads(text))


def first_line_object(text: str) -> dict[str, object]:
    """The first line of `text` as a JSON object (`scan` prints one document per line)."""
    return parse_object(text.splitlines()[0])


# --- findings as the two lanes report them ------------------------------------------------------


@dataclass(frozen=True, slots=True, eq=False)
class Located:
    """One finding of either lane: its rule, file (as printed), line, column and severity."""

    rule_id: str
    file: str
    line: int
    col: int
    severity: str
    note: str
    excerpt: str
    suppressed: bool
    data: Mapping[str, object]


def lint_findings(report: Mapping[str, object], rule_id: str) -> tuple[Located, ...]:
    """Every finding of `rule_id` in a `lint check --json` report, over all its results."""
    found: list[Located] = []
    for result in as_list(report["skills"]):
        for item in as_list(as_dict(result)["findings"]):
            entry = as_dict(item)
            if entry["rule_id"] != rule_id:
                continue
            found.append(
                Located(
                    rule_id,
                    as_str(entry["file"]),
                    as_int(entry["line"]),
                    as_int(entry["col"]),
                    as_str(entry["severity"]),
                    "",
                    "",
                    entry["suppressed"] is True,
                    as_dict(entry["data"]),
                )
            )
    return tuple(found)


def scan_issues(report: Mapping[str, object], rule_id: str) -> tuple[Located, ...]:
    """Every issue of `rule_id` of one `scan-report/1` document (its `issues` array)."""
    found: list[Located] = []
    for item in as_list(report["issues"]):
        entry = as_dict(item)
        if entry["rule_id"] != rule_id:
            continue
        found.append(
            Located(
                rule_id,
                as_str(entry["file"]),
                as_int(entry["line"]),
                as_int(entry["col"]),
                as_str(entry["severity"]),
                as_str(entry["note"]),
                as_str(entry["excerpt"]),
                entry["suppressed"] is True,
                {},
            )
        )
    return tuple(found)


def lint_report(*args: str) -> tuple[Run, dict[str, object]]:
    """`yakiire lint check ARGS... --json`: the run and the report it printed."""
    run = invoke("lint", "check", *args, "--json")
    return run, parse_object(run.stdout)


def scan_report(kind: str, *args: str) -> tuple[Run, dict[str, object]]:
    """`yakiire scan skill|plugin ARGS... --json`: the run and the first document it printed."""
    run = invoke("scan", kind, *args, "--json")
    return run, first_line_object(run.stdout)


def relative_to_root(shown: str, root_shown: str) -> str:
    """`shown` (a path as a report prints it) below `root_shown`, which it must start with."""
    prefix = root_shown.rstrip("/") + "/"
    assert shown.startswith(prefix), f"{shown!r} is not below {root_shown!r}"
    return shown[len(prefix) :]


# --- small trees --------------------------------------------------------------------------------


def skill_md(
    name: str = "demo",
    *,
    frontmatter: Sequence[str] = (),
    body: str = DEFAULT_BODY,
    description: str = SKILL_DESCRIPTION,
) -> str:
    """A SKILL.md that passes the gate of `lint` at tier domain and is clean for `scan`."""
    lines = ["---", f"name: {name}", f"description: {description}", *frontmatter, "---"]
    return "\n".join(lines) + "\n" + body


def write_skill(
    parent: Path, name: str = "demo", *, files: Mapping[str, FileSpec] | None = None
) -> Path:
    """The skill folder `parent/name` with a clean SKILL.md and `files` beside it."""
    root = write_tree(parent / name, {"SKILL.md": skill_md(name).encode("utf-8")})
    return write_tree(root, dict(files or {}))


def write_plugin(
    parent: Path, name: str = "plug", *, files: Mapping[str, FileSpec] | None = None
) -> Path:
    """A plugin root `parent/name`: a clean manifest and one clean skill, `one`, and `files`.

    A key of `files` may replace the manifest or add any other file.
    """
    manifest = json.dumps({"name": name, "version": "0.1.0"}).encode("utf-8")
    root = write_tree(
        parent / name,
        {
            ".claude-plugin/plugin.json": manifest,
            "skills/one/SKILL.md": skill_md("one").encode("utf-8"),
        },
    )
    return write_tree(root, dict(files or {}))


def add_symlink(root: Path, rel: str, target: str) -> None:
    """The symlink `root/rel` pointing at the text `target` (which need not exist)."""
    link = root / rel
    link.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(target, link)


# --- reading the source -------------------------------------------------------------------------


def module_name_of(path: Path, root: Path = SRC) -> str:
    """The dotted module name of the file `path` below `root` (a package for `__init__.py`)."""
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def source_modules(root: Path = SRC) -> dict[str, Path]:
    """Every Python file below `root`, by module name, in name order."""
    found = {module_name_of(path, root): path for path in root.rglob("*.py")}
    return dict(sorted(found.items()))


def parse_file(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def exact_string_lines(tree: ast.AST, wanted: frozenset[str]) -> tuple[int, ...]:
    """The lines of every string CONSTANT of `tree` that equals one of `wanted` exactly.

    A longer string that merely contains the text (prose, a message, a docstring) is not one.
    """
    return tuple(
        sorted(
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value in wanted
        )
    )


def import_edges(modules: Mapping[str, Path], package: str = PACKAGE) -> dict[str, frozenset[str]]:
    """The modules of `package` each module of `modules` imports, found by reading the source.

    `import a.b` is an edge to `a.b`. `from a.b import c` is an edge to `a.b.c` when that is a
    module of `modules`, else to `a.b`. A relative import is resolved against the module. An
    import inside a function or under `TYPE_CHECKING` counts like any other.
    """
    known = frozenset(modules)
    edges: dict[str, frozenset[str]] = {}
    for name, path in modules.items():
        is_package = path.name == "__init__.py"
        targets: set[str] = set()
        for node in ast.walk(parse_file(path)):
            if isinstance(node, ast.Import):
                targets.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                targets.update(_from_targets(node, name, is_package, known))
        edges[name] = frozenset(
            target for target in targets if target == package or target.startswith(package + ".")
        )
    return edges


def top_level_imports(path: Path) -> frozenset[str]:
    """The first dotted name of every absolute import in the file `path` (`ruamel` for
    `from ruamel.yaml import YAML`)."""
    names: set[str] = set()
    for node in ast.walk(parse_file(path)):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return frozenset(names)


def _from_targets(
    node: ast.ImportFrom, module: str, is_package: bool, known: frozenset[str]
) -> Iterable[str]:
    base = _absolute_base(node, module, is_package)
    for alias in node.names:
        candidate = f"{base}.{alias.name}"
        yield candidate if candidate in known else base


def _absolute_base(node: ast.ImportFrom, module: str, is_package: bool) -> str:
    if node.level == 0:
        return node.module or ""
    package = module if is_package else module.rpartition(".")[0]
    parts = package.split(".")
    kept = parts[: len(parts) - (node.level - 1)]
    return ".".join([*kept, *([node.module] if node.module else [])])


# --- the one MCP detector, watched --------------------------------------------------------------


def import_every_module() -> None:
    """Import every module of the package, so that each binding of a name exists before a spy
    replaces it (the lazy modules are otherwise loaded by the first command that needs them)."""
    for info in pkgutil.walk_packages(yakiire.__path__, prefix=PACKAGE + "."):
        if info.name != PACKAGE + ".__main__":
            importlib.import_module(info.name)


def install_detector_spy(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """Wrap `core.mcpsurfaces.find_mcp_surfaces` in every module that holds it, however the
    module imported it; the wrapper records its argument and calls the real function.

    Returns the list the calls are appended to.
    """
    import_every_module()
    original = mcpsurfaces.find_mcp_surfaces
    calls: list[Path] = []

    def spy(root: Path | str) -> tuple[McpSurface, ...]:
        calls.append(Path(root))
        return original(root)

    patch_everywhere(monkeypatch, original, spy, "find_mcp_surfaces")
    return calls


def patch_everywhere[F: Callable[..., object]](
    monkeypatch: pytest.MonkeyPatch, original: F, replacement: F, name: str
) -> int:
    """Replace the attribute `name` of every `yakiire` module whose value is `original`; returns
    how many modules were changed."""
    changed = 0
    for module in list(sys.modules.values()):
        if _is_yakiire_module(module) and vars(module).get(name) is original:
            monkeypatch.setattr(module, name, replacement)
            changed += 1
    return changed


def _is_yakiire_module(module: ModuleType | None) -> bool:
    if module is None:
        return False
    name = getattr(module, "__name__", "")
    return name == PACKAGE or name.startswith(PACKAGE + ".")


# --- an exception raised at a seam of a command, in a child process -----------------------------

SENTINEL: Final = "SENTINEL-boom /home/someone/secret"

SEAM_DRIVER: Final = """
import builtins
import sys

import typer

module_name, function_name, error_name = sys.argv[1:4]
module = __import__(module_name, fromlist=[function_name])
original = getattr(module, function_name)


def make_error(name):
    if name == "typed":
        from yakiire.core.errors import ConfigError

        return ConfigError("typed failure of the seam")
    if name == "exit-3":
        return typer.Exit(3)
    if name == "bad-parameter":
        return typer.BadParameter("bad value of the seam")
    if name == "local-class":

        class LocalBoom(Exception):
            pass

        return LocalBoom("{sentinel}")
    return getattr(builtins, name)("{sentinel}")


def boom(*args, **kwargs):
    raise make_error(error_name)


for loaded in list(sys.modules.values()):
    if getattr(loaded, "__name__", "").startswith("yakiire"):
        if vars(loaded).get(function_name) is original:
            setattr(loaded, function_name, boom)

from yakiire.cli import main

sys.argv = ["yakiire", *sys.argv[4:]]
main()
""".replace("{sentinel}", SENTINEL)


@dataclass(frozen=True, slots=True)
class Seam:
    """A function a command calls, and the command line that reaches it."""

    id: str
    module: str
    function: str
    command: str


SCAN_SEAMS: Final = (
    Seam("scan-skill", "yakiire.security.scanner", "scan_skill", "scan skill {clean}"),
    Seam("scan-plugin", "yakiire.security.scanner", "scan_plugin", "scan plugin {plugin_clean}"),
    Seam("scan-text", "yakiire.security.textinput", "scan_text_bytes", "scan text {text_clean}"),
)
OTHER_SEAMS: Final = (
    Seam("lint-check", "yakiire.core.lint.engine", "lint_paths", "lint check {clean}"),
    Seam("lint-stages", "yakiire.core.lint.commands", "skills_under", "lint stages {clean}"),
    Seam("scan-hash", "yakiire.core.folderhash", "tree_manifest", "scan hash {clean}"),
)
SEAMS: Final = (*SCAN_SEAMS, *OTHER_SEAMS)


def run_with_seam(seam: Seam, error: str, command: Sequence[str], home: Path) -> CliResult:
    """The real `main()` for `command` in a child process (`python -I -c`, 30 s limit, `home` as
    the working and the home folder) in which `seam` raises the error named `error`.

    `error` is `typed` (a `ConfigError`), `exit-3` (a `typer.Exit`), `bad-parameter` (a click usage
    error), `local-class` (a class made inside a function) or the name of a builtin exception. In
    every module of the package that holds the function of the seam, the function is replaced.
    """
    argv = [sys.executable, "-I", "-c", SEAM_DRIVER, seam.module, seam.function, error, *command]
    done = subprocess.run(
        argv,
        cwd=home,
        env=cli_environment(None, home=home),
        capture_output=True,
        timeout=CLI_TIMEOUT_S,
        check=False,
    )
    return CliResult(
        done.returncode,
        done.stdout.decode("utf-8", "replace"),
        done.stderr.decode("utf-8", "replace"),
    )
