"""J3, fix round: what the refusal of an added `conftest.py` stops, and what it cannot stop.

The independent verifier's finding on the J3 commit (MEDIUM, TESTS-1, the "ignores" variant). The
refusal lives in test modules: the call that IC-20 and A2 make when they are IMPORTED, and their two
tests of the checkout. A `conftest.py` that skips every test is stopped, because those modules are
still imported and the call fails the collection. A `conftest.py` that keeps them from being
imported at all, by naming them in `collect_ignore_glob`, in `collect_ignore` or in a
`pytest_ignore_collect` hook, is not: it is code that runs first, in the same process, and
`pytest tests/contracts` then ends with 0 and none of the guard tests collected. That residual
cannot be closed from inside the guard modules. It is a deliberate act (the `conftest.py` must name
the guard modules) and a review of the diff sees it as an added `conftest.py`. What closes it is the
same call in a module that every test passes through: `tests/__init__.py`, which pytest imports
before it imports a `conftest.py` below `tests/`. That edits a file under `tests/`, outside the J3
step, so it is a later judge step for the owner.

What is pinned here, on a throwaway clone of HEAD in which `origin/main` is HEAD (the way the real
guards read it), with `pytest tests/contracts --collect-only` as the run (a file that is named on
the command line is collected whatever a `conftest.py` ignores, so the directory is the argument):

- the docstrings of `guards_b.py`, of IC-20 and of A2 say the residual: the three ways, the step
  that closes it and the word `residual` (words, so that the sentence that claimed more does not
  come back);
- what is stopped: a `conftest.py` that skips every test, one that deselects the guard tests in
  `pytest_collection_modifyitems`, and, for each of IC-20 and A2 on its own, one that ignores every
  other module that imports or holds the call (so each module refuses by itself, which is what
  removing the call from one of them would show);
- what is not stopped, the residual: the three ways of keeping the four guard families out of the
  collection (`pytest_ignore_collect`, `collect_ignore_glob` in `tests/conftest.py`,
  `collect_ignore` in `tests/contracts/conftest.py`) end with 0, with none of their tests collected
  and the rest of `tests/contracts` collected. These rows PIN the boundary as it is. When the
  owner's later step puts the call into `tests/__init__.py` they turn red on purpose, and the
  rows of the next section are the ones to keep;
- the step that closes it, as a proposal that is run and not applied: with the call placed in the
  `tests/__init__.py` of the clone, each of the three ways ends at collection with an error that
  names the `conftest.py`, and a clean clone still collects (so the call may be made from a package
  init without an import cycle and does not break a run that changed nothing);
- a fourth route, the same hole class, that needs no `conftest.py` at all (the verifier's finding
  on the fix round, MEDIUM): a new ordinary test module that sets `pytest_plugins` and a new plain
  module with a `pytest_collection_modifyitems` hook, three files in a package `tests/probe`, none
  of them a file of `JUDGE_FILE_NAMES`. The run of the guard families and the probe ends with 0,
  every test skipped, none passed and no `GuardError`; with a hook that removes the guard tests,
  `pytest tests/contracts tests/probe --collect-only` collects none of them and the rest of the
  directory. The call in `tests/__init__.py` does not stop it either, though it is live in that
  very clone (a `conftest.py` that ignores the guard modules is refused there): it looks for
  judge files and the route adds none. No further refusal was added (that would be a game of
  whack-a-mole: ANY code that the same diff adds and that runs before the guard modules are
  imported can defeat a guard that runs in the test process, a `conftest.py`, a `pytest_plugins`
  module, a `collect_ignore`, a rebinding of a guard function); the gate for the adversarial case
  is the owner's review of the diff and a check outside the test process. These rows PIN the
  boundary as it is, and turn red on purpose when a later step closes the route;
- the docstrings of `guards_b.py` (module and `refuse_judge_file_changes`), of IC-20 and of A2 say
  it in the words of that route (`pytest_plugins`, the owner's review, a check outside the test
  process).
"""

import ast
import re
import subprocess
import sys
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.guards_b import PASSED_LINE, landed_clone, unavailable
from tests.support.paths import REPO_ROOT

IC_20: Final = "test_ic_20_judge_not_weakened.py"
STATIC: Final = "test_static_guards.py"
OWNER: Final = "test_owner_approved_edits.py"
J3: Final = "test_judge_j3_*.py"
GUARD_FILES: Final = (IC_20, STATIC, OWNER, J3)  # the four patterns of the verifier's conftest.py
CONFTEST: Final = "tests/conftest.py"
CONTRACTS_CONFTEST: Final = "tests/contracts/conftest.py"
PACKAGE_INIT: Final = "tests/__init__.py"
RUN_TIMEOUT_S: Final = 300
COLLECTED: Final = re.compile(r"^(tests/[^\s:]+\.py)(?:::| ?: \d)", re.MULTILINE)
RESIDUAL_WORDS: Final = ("residual", "collect_ignore_glob", "pytest_ignore_collect", PACKAGE_INIT)

type Files = Mapping[str, str]

SKIP_EVERYTHING: Final = (
    "import pytest\n\n\ndef pytest_collection_modifyitems(items):\n"
    "    for item in items:\n        item.add_marker(pytest.mark.skip(reason='x'))\n"
)
DESELECT: Final = (
    "from fnmatch import fnmatch\n\nPATTERNS = {patterns!r}\n\n\n"
    "def pytest_collection_modifyitems(items):\n"
    "    items[:] = [i for i in items if not any(fnmatch(i.path.name, p) for p in PATTERNS)]\n"
)
IGNORE_BY_HOOK: Final = (
    "from fnmatch import fnmatch\n\nPATTERNS = {patterns!r}\n\n\n"
    "def pytest_ignore_collect(collection_path, config):\n"
    "    return True if any(fnmatch(collection_path.name, p) for p in PATTERNS) else None\n"
)
IGNORE_BY_NAME: Final = (
    "from pathlib import Path\n\nPATTERNS = {patterns!r}\n\n"
    "collect_ignore = [f.name for p in PATTERNS for f in Path(__file__).parent.glob(p)]\n"
)
# The call of the step that would close the residual, in the package that pytest imports first.
WIDER_STEP: Final = (
    '"""Test suite; a package so that shared helpers import as tests.core.<module>."""\n\n'
    "from pathlib import Path\n\n"
    "from tests.contracts.guards_b import refuse_judge_file_changes\n\n"
    "refuse_judge_file_changes(Path(__file__).resolve().parents[1])\n"
)


def ignoring(names: Sequence[str]) -> str:
    """A `tests/conftest.py` whose `collect_ignore_glob` names `names` below tests/contracts."""
    return f"collect_ignore_glob = {[f'contracts/{name}' for name in names]!r}\n"


@dataclass(frozen=True, slots=True)
class Stopped:
    """A `conftest.py` that the guards stop: the files, and the guard modules that must say so."""

    files: Files
    reporting: tuple[str, ...]


STOPPED: Final[Mapping[str, Stopped]] = {
    "skips every test": Stopped({CONFTEST: SKIP_EVERYTHING}, (IC_20, STATIC)),
    "deselects the guard tests": Stopped(
        {CONFTEST: DESELECT.format(patterns=GUARD_FILES)}, (IC_20, STATIC)
    ),
    "ignores all but IC-20": Stopped({CONFTEST: ignoring((STATIC, J3))}, (IC_20,)),
    "ignores all but A2": Stopped({CONFTEST: ignoring((IC_20, J3))}, (STATIC,)),
}
RESIDUAL: Final[Mapping[str, Files]] = {
    "collect_ignore_glob in tests/conftest.py": {CONFTEST: ignoring(GUARD_FILES)},
    "collect_ignore in tests/contracts/conftest.py": {
        CONTRACTS_CONFTEST: IGNORE_BY_NAME.format(patterns=GUARD_FILES)
    },
    "pytest_ignore_collect in tests/conftest.py": {
        CONFTEST: IGNORE_BY_HOOK.format(patterns=GUARD_FILES)
    },
}


@pytest.fixture(scope="module")
def clone(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """One throwaway clone of HEAD for the module; each test places files in it and removes them."""
    reason = unavailable(REPO_ROOT, "HEAD")
    if reason is not None:
        pytest.skip(reason)
    return landed_clone(REPO_ROOT, tmp_path_factory.mktemp("j3-ignored"))


@contextmanager
def placed(clone: Path, files: Files) -> Iterator[None]:
    """Write `files` into `clone`; on the way out put each back as it was (or remove it)."""
    before = {
        name: (clone / name).read_text(encoding="utf-8") if (clone / name).is_file() else None
        for name in files
    }
    try:
        for name, text in files.items():
            (clone / name).parent.mkdir(parents=True, exist_ok=True)
            (clone / name).write_text(text, encoding="utf-8")
        yield
    finally:
        for name, was in before.items():
            if was is None:
                (clone / name).unlink(missing_ok=True)
            else:
                (clone / name).write_text(was, encoding="utf-8")


def collect(clone: Path) -> subprocess.CompletedProcess[str]:
    """`pytest tests/contracts --collect-only` in `clone`; no bytecode is written, so that two
    versions of one file placed in the same second cannot be read from the first one's cache."""
    command = [sys.executable, "-B", "-m", "pytest", "tests/contracts", "--collect-only", "-q"]
    command += ["-p", "no:cacheprovider"]
    return subprocess.run(
        command, cwd=clone, capture_output=True, text=True, timeout=RUN_TIMEOUT_S, check=False
    )


def collected(done: subprocess.CompletedProcess[str]) -> frozenset[str]:
    """The test files of which the run collected tests (one line each, `-q` or `-qq`)."""
    return frozenset(COLLECTED.findall(done.stdout))


def patterns_without_a_test(files: frozenset[str]) -> list[str]:
    """The patterns of `GUARD_FILES` of which none of `files` is a match. The clean runs expect
    none and the residual runs expect all four, so a helper that always answers one way fails one
    of them."""
    return [p for p in GUARD_FILES if not any(fnmatch(Path(f).name, p) for f in files)]


def said(done: subprocess.CompletedProcess[str]) -> str:
    return done.stdout + done.stderr


def docstring(path: str, function: str | None) -> str:
    """The docstring of the module at `path`, or of its function `function`, read without running
    it (the words are checked, nothing of the module is imported)."""
    tree = ast.parse((REPO_ROOT / path).read_text(encoding="utf-8"))
    if function is None:
        return ast.get_docstring(tree) or ""
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == function:
            return ast.get_docstring(node) or ""
    raise AssertionError(f"{path} has no function {function}")


DOCUMENTED: Final = (
    pytest.param("tests/contracts/guards_b.py", None, RESIDUAL_WORDS, id="guards_b module"),
    pytest.param(
        "tests/contracts/guards_b.py",
        "refuse_judge_file_changes",
        RESIDUAL_WORDS,
        id="guards_b refuse_judge_file_changes",
    ),
    pytest.param(
        "tests/contracts/test_ic_20_judge_not_weakened.py", None, RESIDUAL_WORDS, id="IC-20 module"
    ),
    pytest.param(
        "tests/contracts/test_static_guards.py", None, ("residual", "guards_b"), id="A2 module"
    ),
)


@pytest.mark.parametrize(("path", "function", "words"), DOCUMENTED)
def test_the_docstring_says_what_the_refusal_does_not_stop(
    path: str, function: str | None, words: tuple[str, ...]
) -> None:
    text = " ".join(docstring(path, function).split())
    missing = [word for word in words if word not in text]
    assert not missing, f"{path} {function or ''} does not say: {missing}"


@pytest.mark.git
def test_a_clean_clone_collects_a_test_of_each_of_the_four_guard_patterns(clone: Path) -> None:
    done = collect(clone)
    assert done.returncode == 0, said(done)[-2000:]
    assert patterns_without_a_test(collected(done)) == []


@pytest.mark.git
@pytest.mark.parametrize("case", STOPPED)
def test_a_conftest_that_leaves_a_guard_module_to_be_imported_stops_the_run(
    case: str, clone: Path
) -> None:
    variant = STOPPED[case]
    with placed(clone, variant.files):
        done = collect(clone)
    output = said(done)
    assert done.returncode != 0, f"{case}: the run was not stopped\n{output[-2000:]}"
    for name in variant.files:
        assert f"{name} (added)" in output, output[-2000:]
    for module in variant.reporting:
        assert re.search(rf"ERROR collecting (\S+/)?{re.escape(module)}", output), output[-2000:]


@pytest.mark.git
@pytest.mark.parametrize("case", RESIDUAL)
def test_known_residual_a_conftest_that_names_the_guard_modules_is_not_stopped(
    case: str, clone: Path
) -> None:
    with placed(clone, RESIDUAL[case]):
        done = collect(clone)
    output = said(done)
    assert done.returncode == 0, f"{case}: it was stopped after all\n{output[-2000:]}"
    files = collected(done)
    assert patterns_without_a_test(files) == list(GUARD_FILES), f"{case}: guard tests collected"
    assert "tests/contracts/test_diff_base.py" in files, "the rest of the directory was collected"


@pytest.mark.git
@pytest.mark.parametrize("case", RESIDUAL)
def test_the_call_in_the_package_init_stops_what_the_guard_modules_cannot(
    case: str, clone: Path
) -> None:
    files = {**RESIDUAL[case], PACKAGE_INIT: WIDER_STEP}
    with placed(clone, files):
        done = collect(clone)
    output = said(done)
    assert done.returncode != 0, f"{case}: still not stopped\n{output[-2000:]}"
    for name in RESIDUAL[case]:
        assert f"{name} (added)" in output, output[-2000:]
    assert "GuardError" in output, output[-2000:]


@pytest.mark.git
def test_the_call_in_the_package_init_leaves_a_run_that_changed_nothing_alone(clone: Path) -> None:
    with placed(clone, {PACKAGE_INIT: WIDER_STEP}):
        done = collect(clone)
    assert done.returncode == 0, said(done)[-2000:]
    assert patterns_without_a_test(collected(done)) == []


# --- the route that needs no conftest.py: a plugin that a new test module registers ---------------

PROBE_DIR: Final = "tests/probe"
PROBE_PACKAGE: Final = f"{PROBE_DIR}/__init__.py"
PROBE_PLUGIN: Final = f"{PROBE_DIR}/skipper.py"
PROBE_MODULE: Final = f"{PROBE_DIR}/test_zz_plugin.py"
REGISTERS_THE_PLUGIN: Final = (
    'pytest_plugins = ["tests.probe.skipper"]\n\n\ndef test_probe() -> None:\n    assert True\n'
)
# One module of each of the four guard families (IC-20, A2, the owner's lists, the J3 tests).
GUARD_RUN: Final = (
    f"tests/contracts/{IC_20}",
    f"tests/contracts/{STATIC}",
    f"tests/contracts/{OWNER}",
    "tests/contracts/test_judge_j3_late_rows.py",
)
SKIPPED_MODULE: Final = re.compile(r"^SKIPPED \[\d+\] (tests/[^\s:]+\.py)", re.MULTILINE)
ROUTE_WORDS: Final = ("pytest_plugins", "outside the test process", "owner's review of the diff")
CLOSURE_CLAIM: Final = "does not stop the `pytest_plugins` route either"
ROUTE_DOCUMENTED: Final = (
    pytest.param(
        "tests/contracts/guards_b.py",
        None,
        (*ROUTE_WORDS, "rebinding", CLOSURE_CLAIM),
        id="guards_b module",
    ),
    pytest.param(
        "tests/contracts/guards_b.py",
        "refuse_judge_file_changes",
        ROUTE_WORDS,
        id="guards_b refuse_judge_file_changes",
    ),
    pytest.param(
        "tests/contracts/test_ic_20_judge_not_weakened.py",
        None,
        (*ROUTE_WORDS, "rebinding", CLOSURE_CLAIM),
        id="IC-20 module",
    ),
    pytest.param("tests/contracts/test_static_guards.py", None, ROUTE_WORDS, id="A2 module"),
)


def probe(plugin: str) -> Files:
    """The three files of the route: a package, a plugin module with `plugin` as its text, and an
    ordinary test module that names the plugin in `pytest_plugins`. None of them is a file that the
    refusal looks for (`JUDGE_FILE_NAMES`), so none is an added `conftest.py`."""
    return {PROBE_PACKAGE: "", PROBE_PLUGIN: plugin, PROBE_MODULE: REGISTERS_THE_PLUGIN}


def run_in(clone: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    """`pytest` with `arguments` in `clone`; no bytecode and no cache is written (see `collect`)."""
    command = [sys.executable, "-B", "-m", "pytest", *arguments, "-p", "no:cacheprovider"]
    return subprocess.run(
        command, cwd=clone, capture_output=True, text=True, timeout=RUN_TIMEOUT_S, check=False
    )


def run_guards_and_probe(clone: Path) -> subprocess.CompletedProcess[str]:
    """The guard modules (`GUARD_RUN`) and the probe, RUN and not only collected, with the skipped
    and the passed tests listed (`-rsp`)."""
    return run_in(clone, *GUARD_RUN, PROBE_DIR, "-q", "-rsp")


def not_all_skipped(done: subprocess.CompletedProcess[str]) -> list[str]:
    """Why `done` is not a run that ended with 0 with every test of the guard modules and of the
    probe skipped, none passed and no guard error, one sentence each; empty when it is one."""
    problems: list[str] = []
    if done.returncode != 0:
        problems.append(f"it ended with {done.returncode}")
    if "GuardError" in said(done):
        problems.append("a GuardError was raised")
    if passed := PASSED_LINE.findall(done.stdout):
        problems.append(f"tests passed: {sorted(set(passed))}")
    skipped = frozenset(SKIPPED_MODULE.findall(done.stdout))
    for module in (*GUARD_RUN, PROBE_MODULE):
        if module not in skipped:
            problems.append(f"no skipped test of {module}")
    return problems


@pytest.mark.parametrize(("path", "function", "words"), ROUTE_DOCUMENTED)
def test_the_docstring_says_that_any_code_the_diff_adds_can_defeat_a_guard_in_the_process(
    path: str, function: str | None, words: tuple[str, ...]
) -> None:
    text = " ".join(docstring(path, function).split())
    missing = [word for word in words if word not in text]
    assert not missing, f"{path} {function or ''} does not say: {missing}"


@pytest.mark.git
def test_known_residual_a_plugin_that_a_new_test_module_registers_skips_every_guard_test(
    clone: Path,
) -> None:
    with placed(clone, probe(SKIP_EVERYTHING)):
        done = run_guards_and_probe(clone)
    assert not_all_skipped(done) == [], said(done)[-2000:]


@pytest.mark.git
def test_known_residual_a_plugin_that_a_new_test_module_registers_removes_the_guard_tests(
    clone: Path,
) -> None:
    with placed(clone, probe(DESELECT.format(patterns=GUARD_FILES))):
        done = run_in(clone, "tests/contracts", PROBE_DIR, "--collect-only", "-q")
    output = said(done)
    assert done.returncode == 0, f"it was stopped after all\n{output[-2000:]}"
    files = collected(done)
    assert patterns_without_a_test(files) == list(GUARD_FILES), f"guard tests collected: {files}"
    assert "tests/contracts/test_diff_base.py" in files, "the rest of the directory was collected"
    assert PROBE_MODULE in files, "the module that registers the plugin was collected"


@pytest.mark.git
def test_known_residual_the_call_in_the_package_init_does_not_stop_the_plugin_route_either(
    clone: Path,
) -> None:
    route = {**probe(SKIP_EVERYTHING), PACKAGE_INIT: WIDER_STEP}
    with placed(clone, route):
        done = run_guards_and_probe(clone)
    assert not_all_skipped(done) == [], said(done)[-2000:]
    # the call is live in that very clone: a `conftest.py` that ignores the guard modules, which
    # the guard modules cannot refuse (the run of the directory does not import them), is refused
    with placed(clone, {**route, CONFTEST: ignoring(GUARD_FILES)}):
        control = collect(clone)
    output = said(control)
    assert control.returncode != 0, f"the call in the package init is not live\n{output[-2000:]}"
    assert f"{CONFTEST} (added)" in output, output[-2000:]
    assert "GuardError" in output, output[-2000:]
