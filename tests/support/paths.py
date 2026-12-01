"""Where things are, so no test counts `..` by hand."""

from pathlib import Path
from typing import Final

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
SRC: Final = REPO_ROOT / "src"
FIXTURES: Final = REPO_ROOT / "tests" / "fixtures"
