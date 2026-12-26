"""Only `src/yakiire/marketcli` imports the market package from outside it (contracts C1 and C2).

The wiring wave registered the commands, and `src/yakiire/marketcli` is the one package outside
`src/yakiire/market` that may import it; every other file stays refused. The check reads every
file of `src/yakiire` outside `src/yakiire/market`, subfolders included, and looks for
`yakiire.market` or anything below it among the imports: a plain import, a
`from yakiire import market`, a relative `from . import market`, a function-local or
`TYPE_CHECKING` import, and `importlib.import_module("yakiire.market")` with a literal.

Mutation check: scanning only the files of the top folder turns the planted subfolder control
red, and admitting by a shorter prefix than `marketcli/` turns the planted wiring control red.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, scan
from tests.support.paths import SRC

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

MARKET: Final = "yakiire.market"
# The package that registers the market commands, relative to src/yakiire.
WIRING: Final = "marketcli/"
MINIMUM_FILES: Final = 40


def is_market(name: str) -> bool:
    return name == MARKET or name.startswith(f"{MARKET}.")


def scanned_files(folder: Path, skip: Path) -> list[Path]:
    """Every source below the folder that is not below the skipped folder."""
    return [path for path in scan.python_files(folder) if skip not in path.parents]


def importers(folder: Path, root: Path, skip: Path) -> dict[str, list[str]]:
    """Relative file name -> the market names it imports, for the files outside the skip folder."""
    found = {
        path.relative_to(folder).as_posix(): sorted(
            name for name in scan.imported_modules(path, root) if is_market(name)
        )
        for path in scanned_files(folder, skip)
    }
    return {name: names for name, names in found.items() if names}


def refused(folder: Path, root: Path, skip: Path) -> dict[str, list[str]]:
    """The importers, less the files of the package that registers the commands."""
    found = importers(folder, root, skip)
    return {name: names for name, names in found.items() if not name.startswith(WIRING)}


def test_the_scan_covers_the_package_outside_market() -> None:
    files = scanned_files(SRC / "yakiire", scan.MARKET_DIR)
    assert len(files) >= MINIMUM_FILES
    assert not any(scan.MARKET_DIR in path.parents for path in files)
    assert any(len(path.relative_to(SRC / "yakiire").parts) > 1 for path in files)


def test_no_file_outside_market_imports_market() -> None:
    assert refused(SRC / "yakiire", SRC, scan.MARKET_DIR) == {}


PLANTED_OFFENDERS: Final = {
    "cli.py": "import yakiire.market\n",
    "core/deep/x.py": "from yakiire.market import models\n",
    "a.py": "from yakiire import market\n",
    "b.py": "from . import market\n",
    "sub/c.py": "from ..market import models\n",
    "sub/d.py": "def f() -> None:\n    import yakiire.market.layout\n",
    "e.py": "import importlib\nimportlib.import_module('yakiire.market')\n",
    "f.py": (
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n"
        "    from yakiire.market.models import X\n"
    ),
    "g.py": "from .market.models import X\n",
}
PLANTED_CLEAN: Final = {
    "clean.py": (
        "import yakiire.marketplace\nfrom yakiire import core\nfrom yakiire import marketplace\n"
    ),
    "text_only.py": "# import yakiire.market\nTEXT = 'from yakiire import market'\n",
    "sub/other.py": "from ..core import events\n",
    "market/inner.py": "from yakiire.market import models\nfrom . import layout\n",
}


def _plant(root: Path, files: dict[str, str]) -> None:
    for name, source in files.items():
        path = root / "yakiire" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")


def test_every_planted_way_to_import_market_is_found_and_the_look_alikes_are_not(
    tmp_path: Path,
) -> None:
    _plant(tmp_path, PLANTED_OFFENDERS | PLANTED_CLEAN)
    folder = tmp_path / "yakiire"
    found = importers(folder, tmp_path, folder / "market")
    assert sorted(found) == sorted(PLANTED_OFFENDERS)


def test_only_the_wiring_package_is_admitted(tmp_path: Path) -> None:
    admitted = ("marketcli/app.py", "marketcli/deep/x.py")
    look_alikes = (
        "cli.py",
        "core/marketcli/x.py",
        "marketcli.py",
        "marketcli_x/x.py",
        "marketx/x.py",
    )
    _plant(
        tmp_path, dict.fromkeys((*admitted, *look_alikes), "from yakiire.market import models\n")
    )
    folder = tmp_path / "yakiire"
    assert sorted(refused(folder, tmp_path, folder / "market")) == sorted(look_alikes)


def test_a_subfolder_is_scanned_not_only_the_top_folder(tmp_path: Path) -> None:
    _plant(tmp_path, {"top.py": "X = 1\n", "core/deep/x.py": "from yakiire.market import models\n"})
    folder = tmp_path / "yakiire"
    assert importers(folder, tmp_path, folder / "market") == {
        "core/deep/x.py": ["yakiire.market.models"]
    }


def test_the_market_folder_itself_is_not_scanned(tmp_path: Path) -> None:
    _plant(tmp_path, {"market/inner.py": "from yakiire.market import models\n"})
    folder = tmp_path / "yakiire"
    assert importers(folder, tmp_path, folder / "market") == {}
