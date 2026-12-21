"""S05 pipeline M1, unit U15: what importing the pipeline modules loads, in fresh processes.

Each case starts its own interpreter from this test (`python -I -c ...`: no PYTHON* variables, no
user site, no current directory on the path) and reads `sys.modules` at the end, so the answer is
what a cold start would load and never what an earlier test happened to import. The baselines are
measured the same way, in the same test run:

* B0 is the module set after `import yakiire` alone. The hook emitter runs on every agent event with
  an 80 ms budget and states that it imports no `yakiire.core` (S05 T6(h)), so importing the hook,
  `privacy` and `spool` may add none of the new modules, `sqlite3`, a third-party framework or any
  `yakiire.core` module to B0.
* `import yakiire.cli` may load none of the new modules: the commands of this milestone are not
  registered yet (that is M3).
* The new modules may load no network, process or third-party framework module beyond what a fresh
  import of `yakiire.core.db`, `yakiire.core.safeio` and `yakiire.core.redact` loads, and never
  pydantic, httpx, jinja2 or typer at all (IC-21 pins the runtime dependencies).

No conftest and no guard module is imported (this module is outside the four judge-guard families).
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterable
from functools import cache
from pathlib import Path

import pytest

NEW_MODULES = (
    "pipeline_types",
    "pseudonym",
    "otel_allow",
    "otel_resource",
    "otlp_value",
    "otlp_record",
    "otlp",
    "otlp_wrap",
    "store_session",
    "store_rows",
    "store",
    "store_feeds",
    "drain",
)
NEW_FULL_NAMES = tuple(f"yakiire.telemetry.{name}" for name in NEW_MODULES)
#: Besides the new modules: what the hook emitter must not pull in (S05 T6(h)).
HOOK_MUST_NOT_ADD = ("sqlite3", "pydantic", "typer", "httpx", "jinja2", "yakiire.core")
#: What no new module may load beyond the core baseline: network, process start, frameworks.
NO_NETWORK_OR_PROCESS = (
    "http",
    "socket",
    "ssl",
    "urllib.request",
    "subprocess",
    "multiprocessing",
    "pydantic",
    "httpx",
    "jinja2",
)
NEVER_LOADED = ("pydantic", "httpx", "jinja2", "typer")
CORE_BASELINE_CODE = "import yakiire.core.db, yakiire.core.safeio, yakiire.core.redact"
MAX_SOURCE_LINES = 800
CHILD_TIMEOUT_SECONDS = 120
SOURCE_DIR = Path(__file__).resolve().parents[3] / "src" / "yakiire" / "telemetry"


@cache
def loaded_modules(code: str) -> frozenset[str]:
    """`sys.modules` of a fresh isolated interpreter after it ran `code`."""
    script = f"import sys\n{code}\nprint('\\n'.join(sorted(sys.modules)))"
    done = subprocess.run(
        [sys.executable, "-I", "-c", script],
        capture_output=True,
        text=True,
        check=False,
        timeout=CHILD_TIMEOUT_SECONDS,
    )
    assert done.returncode == 0, done.stderr
    return frozenset(done.stdout.split())


def matching(modules: Iterable[str], root: str) -> list[str]:
    """The modules that are `root` or live below it."""
    return sorted(name for name in modules if name == root or name.startswith(f"{root}."))


def after_importing(name: str) -> frozenset[str]:
    return loaded_modules(f"import yakiire.telemetry.{name}")


BASELINE_B0 = "import yakiire"
HOOK_IMPORT = "import yakiire.telemetry.hook, yakiire.telemetry.privacy, yakiire.telemetry.spool"


# --- the measurement itself is live -----------------------------------------------------------


def test_the_baseline_is_the_bare_package_and_the_probes_see_what_they_should() -> None:
    bare = loaded_modules(BASELINE_B0)
    assert "yakiire" in bare
    assert matching(bare, "yakiire.telemetry") == []
    assert "yakiire.telemetry.hook" in loaded_modules(HOOK_IMPORT)
    assert "yakiire.telemetry.cli" in loaded_modules("import yakiire.cli")
    # control: a module that is really imported is seen, so an empty answer elsewhere means absence
    probe = loaded_modules("import socket, subprocess, sqlite3")
    for root in ("socket", "subprocess", "sqlite3"):
        assert root in matching(probe, root)


# --- the hook emitter -------------------------------------------------------------------------


@pytest.mark.parametrize("name", NEW_FULL_NAMES + HOOK_MUST_NOT_ADD)
def test_hook_privacy_spool_import_adds_nothing_beyond_the_baseline(name: str) -> None:
    added = loaded_modules(HOOK_IMPORT) - loaded_modules(BASELINE_B0)
    assert matching(added, name) == []


# --- the root CLI -----------------------------------------------------------------------------


@pytest.mark.parametrize("name", NEW_FULL_NAMES)
def test_yakiire_cli_import_loads_none_of_the_new_modules(name: str) -> None:
    assert name not in loaded_modules("import yakiire.cli")


# --- the new modules --------------------------------------------------------------------------


@pytest.mark.parametrize("name", NEW_MODULES)
def test_new_modules_add_no_network_or_process_module_beyond_the_core_baseline(name: str) -> None:
    after = after_importing(name)
    assert f"yakiire.telemetry.{name}" in after
    added = after - loaded_modules(CORE_BASELINE_CODE)
    leaked = {
        root: matching(added, root) for root in NO_NETWORK_OR_PROCESS if matching(added, root)
    }
    assert leaked == {}


@pytest.mark.parametrize("name", NEW_MODULES)
def test_new_modules_never_load_pydantic_httpx_jinja2_typer(name: str) -> None:
    after = after_importing(name)
    assert f"yakiire.telemetry.{name}" in after
    loaded = {root: matching(after, root) for root in NEVER_LOADED if matching(after, root)}
    assert loaded == {}


def test_all_new_modules_imported_together_stay_inside_the_same_limits() -> None:
    code = "import " + ", ".join(NEW_FULL_NAMES)
    after = loaded_modules(code)
    assert set(NEW_FULL_NAMES) <= after
    added = after - loaded_modules(CORE_BASELINE_CODE)
    assert [root for root in NO_NETWORK_OR_PROCESS if matching(added, root)] == []
    assert [root for root in NEVER_LOADED if matching(after, root)] == []


# --- size -------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", NEW_MODULES)
def test_each_new_source_file_is_under_800_lines(name: str) -> None:
    path = SOURCE_DIR / f"{name}.py"
    assert path.is_file(), path
    assert len(path.read_text(encoding="utf-8").splitlines()) < MAX_SOURCE_LINES
