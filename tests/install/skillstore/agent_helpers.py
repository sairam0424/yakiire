"""Helpers shared by the agent runner, detection and adapter tests: custom stub binaries (a
short `#!/bin/sh` wrapper around a Python file, never the real `claude`, OD-W2-14) and catalog
items."""

import json
import os
import sys
from pathlib import Path
from typing import Final

from tests.install.support.env import TempWorld
from yakiire.install.seam import CatalogItem

SHEBANG: Final = "#!/bin/sh"
RECORDING_BODY: Final = """import json, os, sys
with open(__LOG__, "a") as handle:
    handle.write(json.dumps({"argv": sys.argv[1:], "env": sorted(os.environ)}) + "\\n")
sys.stderr.write(__STDERR__)
sys.exit(__CODE__)
"""
SLEEPING_BODY: Final = "import time\ntime.sleep(__SECONDS__)\nprint('1.0.0')\n"
BIG_BODY: Final = "import sys\nsys.stdout.write('x' * 1048576)\n"
NEVER_BODY: Final = "import time\ntime.sleep(60)\n"


def write_stub(world: TempWorld, name: str, body: str) -> Path:
    """An executable `name` in the tmp bin that runs the Python `body`."""
    source_dir = world.root / "stub-src"
    source_dir.mkdir(exist_ok=True)
    script = source_dir / f"{name}-custom.py"
    script.write_text(body)
    wrapper = world.bin_dir / name
    wrapper.write_text(f'{SHEBANG}\nexec "{sys.executable}" -I "{script}" "$@"\n')
    os.chmod(wrapper, 0o755)
    return wrapper


def recording_stub(
    world: TempWorld, name: str, log: Path, *, stderr: str = "", code: int = 0
) -> Path:
    """A stub that appends `{argv, env names}` to `log`, writes `stderr` and exits `code`."""
    body = (
        RECORDING_BODY.replace("__LOG__", repr(str(log)))
        .replace("__STDERR__", repr(stderr))
        .replace("__CODE__", str(code))
    )
    return write_stub(world, name, body)


def sleeping_stub(world: TempWorld, name: str, seconds: float) -> Path:
    return write_stub(world, name, SLEEPING_BODY.replace("__SECONDS__", repr(seconds)))


def read_calls(log: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in log.read_text().splitlines()]


def catalog_plugin(
    name: str = "data-analyst",
    marketplace: str = "acme",
    skills: tuple[str, ...] = ("sql", "charts"),
    version: str = "1.2.0",
) -> CatalogItem:
    return CatalogItem("plugin", name, marketplace, version, Path("/unused"), skills=skills)


def catalog_skill(name: str = "slugify", marketplace: str = "acme") -> CatalogItem:
    return CatalogItem("skill", name, marketplace, "0.1.0", Path("/unused"))
