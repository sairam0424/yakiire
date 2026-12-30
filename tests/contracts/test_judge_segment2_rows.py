"""Judge step J7: the pins of the segment-2 registry (`segment2_rows.py`).

The registry holds the rows that waves of segment 2 need for EXISTING files, in tranches, each the
owner's answer. What is pinned here, on the real data and on throwaway repositories:

- every tranche has a pin (commit, row counts and SHA-256 digests of its source and test rows) and
  every pin has a tranche, in the same order; the rows are the ones the owner approved;
- the pins are APPEND-ONLY: the pins that are on the diff base are the same here, so a later pull
  request can add a tranche and its pin but not change a tranche that is on `main`;
- a path is on one tranche only; the unions are read-only mappings;
- every row is the owner's answer to one file and never a pattern: a clean relative Python path
  under `src/yakiire/` (source rows) or `tests/` (test rows), no wildcard, not a workflow, a
  fixture, a support module, a helper of the judge, a protected file or a file that configures how
  the tests run; its reason names a decision, the owner, a date and the tranche; the path exists at
  the tranche's commit (the registry and this file, new in J7, must exist in this checkout);
- the rows sit on no other list;
- IC-20 (`ALLOWED`) and A2 (`allowed_modifications`, `unexpected_since`) read the unions beside
  the older lists, accept the MODIFICATION of a row and nothing else beside it, and still blame a
  deletion, a move and every test that is on no list.

The guard modules (IC-20 and A2) are imported inside the tests that need them, never at module
level: this file is not one of the four guard families that `test_judge_j3_ignored_modules.py`
keeps out of the collection, and a module-level import would run the import-time refusal of a guard
module in that run and stop it, where the test pins that it ends with 0.
"""

import ast
import hashlib
import os
import re
from collections.abc import Mapping, MutableMapping
from importlib import import_module
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Final, cast

import pytest

from tests.contracts.diff_base import MAIN, TAG, DiffBase, resolve_diff_base
from tests.contracts.guards_b import (
    A2_ALLOWED_VS_MAIN,
    PROTECTED,
    commit_all,
    exists_at,
    git,
    init_repo,
    is_judge_file,
    succeeds,
    tag_here,
    unexpected_changes,
)
from tests.contracts.need_base import need_base, need_main_base
from tests.contracts.owner_approved_edits import (
    APPROVED_TEST_EDITS,
    DECISION_ID,
    HARDENING_SRC_EDITS,
    HARDENING_TEST_EDITS,
    NEVER_ALLOWED_FILES,
    NEVER_ALLOWED_PREFIXES,
    SRC_EDITS,
)
from tests.contracts.segment2_rows import (
    SEGMENT2_SRC_EDITS,
    SEGMENT2_TEST_EDITS,
    TRANCHES,
    union,
)
from tests.support.paths import REPO_ROOT

type Blamed = list[tuple[str, str]]
IC_20_MODULE: Final = "tests.contracts.test_ic_20_judge_not_weakened"
A2_MODULE: Final = "tests.contracts.test_static_guards"
THIS_FILE: Final = "tests/contracts/test_judge_segment2_rows.py"
HARDENING_PIN_FILE: Final = "tests/contracts/test_judge_hardening_rows.py"
# What the J4 and J5 pins hold. The registry row of that file lets a pull request edit it, so what
# it pins is kept append-only against the diff base here.
HARDENING_CONSTANTS: Final = (
    "HARDENING_BASE",
    "HARDENING_ROWS",
    "HARDENING_DIGEST",
    "J5_TESTS",
    "J5_DIGEST",
)
REGISTRY_FILE: Final = "tests/contracts/segment2_rows.py"
# The two files that J7 adds: they cannot exist at a tranche's base, so they must exist here.
REGISTRY_FILES: Final = frozenset({REGISTRY_FILE, THIS_FILE})
FULL_COMMIT_ID: Final = re.compile(r"[0-9a-f]{40}")
MONTHS: Final = (
    "(?:January|February|March|April|May|June|July|August|September|October|November|December)"
)
REASON: Final = re.compile(
    r"^OD\d+: owner-approved (?:[1-9]|[12]\d|3[01]) " + MONTHS + r" \d{4}, tranche (T\d+), \S"
)
WILDCARDS: Final = frozenset("*?[]{}")
UNLISTED_TEST: Final = "tests/install/test_not_on_a_list.py"
UNLISTED_SRC: Final = "src/yakiire/install/not_on_a_list.py"

# One pin per tranche, a pure literal (the append-only test reads it from the diff base with
# `ast.literal_eval`): the commit its paths exist at, and the rows and digest of its two mappings.
# The digest is the SHA-256 of `path TAB reason NEWLINE` for the rows sorted by path.
PINS: Final = {
    "T1": {
        "base": "15424c39ad8eee399d4a5d7eae404aa2e18dafca",
        "src_rows": 0,
        "src_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "test_rows": 7,
        "test_digest": "9cf6df865aca3663585faf2710548c37f894641551cd4b4b50b8b6e232c35b47",
    },
    "T2": {
        "base": "9dd252a2c47d998541b2f5afde509ad0ec32fcb0",
        "src_rows": 0,
        "src_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "test_rows": 3,
        "test_digest": "329ead03028fa206c7e0a07d02d1fb3aacc5f6dcf5bd248384f3e06d2265e899",
    },
    "T3": {
        "base": "41c38dee881699b7715070d57a9947b58d3a37ad",
        "src_rows": 6,
        "src_digest": "d851b735d1470647c1e14798ec6e3d4b35902eb6facf1e015aea0a12da4c9681",
        "test_rows": 1,
        "test_digest": "e1c61ceb358a6468d06e7ae9b5504fa279eff0c2b760390c53e5b4c50c85a96f",
    },
    "T4": {
        "base": "2b62f360301409526bae9960920ac68182ce3e15",
        "src_rows": 8,
        "src_digest": "58b6ca8e37df040fdf35934f2ef15baca832c52cb277121bfc84e37750054ced",
        "test_rows": 7,
        "test_digest": "a0aa118eae71ef79cdd84e4878362d231b40876c7bdf3f90afec393dff928e7c",
    },
    "T5": {
        "base": "2409944523e2facc24eebed61c8f99fa761267e8",
        "src_rows": 0,
        "src_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "test_rows": 1,
        "test_digest": "8fab3ddf29ff4b774417e98c09cbcd9cdf41808bcef0c5398f7de36d42a83a81",
    },
    "T6": {
        "base": "8c721ee15c671573b29cc68c0b34def533e2e555",
        "src_rows": 0,
        "src_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "test_rows": 1,
        "test_digest": "024a7f9979db78f5ae87c8a41319dc90d6060ba4bfae0d16133ad382a8be76ac",
    },
    "T7": {
        "base": "8c721ee15c671573b29cc68c0b34def533e2e555",
        "src_rows": 2,
        "src_digest": "804ef28c8becf5d32010743a41ca955e2d1d6113818b2b772b632cb64dbc572e",
        "test_rows": 2,
        "test_digest": "570227e51e59cb891de67a4c52976d89215f8309a37faea853af1411d9529b76",
    },
    "T8": {
        "base": "d4f36ceaf88499f66c5966195f1df5af283bf7f0",
        "src_rows": 3,
        "src_digest": "f0311961112672dc8b8ee53709818ae0b2ba3cf258c43b807f196ae18014bef0",
        "test_rows": 0,
        "test_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    "T9": {
        "base": "2545e27666efbb6bfd2de0af50d1b007aaeda1e1",
        "src_rows": 7,
        "src_digest": "055cf93e57b3f61885e516a1a7a37d1ff6213637c10348d1f68a7e2198995ad4",
        "test_rows": 4,
        "test_digest": "54cc7c150c02ada1a2c3a19635172aec845fd85b1539e743f84910ca5fdea50c",
    },
    "T10": {
        "base": "130740dbc616ad92cf035c3c6e53bdaf66a607d3",
        "src_rows": 0,
        "src_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "test_rows": 1,
        "test_digest": "6fc6abf2c6a0bc8aeab736fea18e032c45207a5e8b8e570d015de81f1b9a6543",
    },
    "T11": {
        "base": "6267382e39e5483122ce9d9e18f746012de8878c",
        "src_rows": 1,
        "src_digest": "6138f6462ff9fbf5d186ab5e05a3ad94bcb6ed57c5ac70e734f6b566be3c4778",
        "test_rows": 1,
        "test_digest": "71cd6fe6aa4e17a488602df0316466e692980e4ddf282b12728d158a79d79a46",
    },
    "T12": {
        "base": "6267382e39e5483122ce9d9e18f746012de8878c",
        "src_rows": 10,
        "src_digest": "7a335d376a12ac8fc59475aad05d02a3f85096bdbc27e0ae8a924f0ef1970553",
        "test_rows": 3,
        "test_digest": "f65afa5a5d8390b78f409df1163368047c45b1cfe490520877b27dde6b78100f",
    },
    "T13": {
        "base": "2946c9c692fddd81d215f4a742de7d8553b38482",
        "src_rows": 6,
        "src_digest": "9ddd2c5006e2559ac7016d99944f88df6fe067ca823f89a6856cc3b44d2b7fd8",
        "test_rows": 0,
        "test_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    "T14": {
        "base": "f88d449e31585a2a22e60afc1c413da22cf13a30",
        "src_rows": 1,
        "src_digest": "54de2601e52ba98ae4b6f1c7e8a1df8c07f5c8c5894c3591c91d7d6a5d69f9d0",
        "test_rows": 2,
        "test_digest": "ab846d6a6471cd05191101858621fa95b2edf051a4810717dafd03b865ddccae",
    },
    "T15": {
        "base": "ae63273fe721ce7f71063ce933fd147d572934ef",
        "src_rows": 8,
        "src_digest": "f4edbb62fb6d6d91e6cdc56ec31018fee664ad11da4d17a02dc38a50386cdb1d",
        "test_rows": 0,
        "test_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    "T16": {
        "base": "ae63273fe721ce7f71063ce933fd147d572934ef",
        "src_rows": 0,
        "src_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "test_rows": 34,
        "test_digest": "6abff05b337a9550a2453386a4718a4c7523f26b0b93990dd368d1b5c1693aa5",
    },
    "T17": {
        "base": "79f6ce944556fb40f30c53a5e229bd0239246044",
        "src_rows": 13,
        "src_digest": "b5d589d90fe9198dc8852756f97aaaca8e42ede5737cec32725b9a4139490468",
        "test_rows": 2,
        "test_digest": "6212813678115f1213c64322fc5a57d09d40ad864ba62edf0bc1db4422cb2ee5",
    },
    "T18": {
        "base": "566af3b7e07a8c3bbdc04141dce145f4be1e98a9",
        "src_rows": 3,
        "src_digest": "776f27e4b17048aef89207ecf07a45beb0dfa244470e3933cf4492d05f620238",
        "test_rows": 3,
        "test_digest": "e46804dafe1434f01d34e1af390853260bb7c85284b2b8a6858d3c6ea1328a9d",
    },
    "T19": {
        "base": "6be4157de9b028b760911cf9158394ec5c9abcc0",
        "src_rows": 2,
        "src_digest": "124ac1f7046549ec1934784df8ac2678adbf1881cc319960abdbf5744bec5059",
        "test_rows": 2,
        "test_digest": "1d8067ab24df303402874f2b9e803eb9debd068488d9b808e7cc57205e12f46c",
    },
    "T20": {
        "base": "6be4157de9b028b760911cf9158394ec5c9abcc0",
        "src_rows": 2,
        "src_digest": "09892b371c82c41c73abbc5562f3fedda3281838ab1ff3d7e7e97d5976005972",
        "test_rows": 5,
        "test_digest": "b9be026901abd5a3dd087659298b33f5981b1b27b6dc2f9824da99c6701234a1",
    },
    "T21": {
        "base": "6be4157de9b028b760911cf9158394ec5c9abcc0",
        "src_rows": 2,
        "src_digest": "573022ad2e746bc346c378a81ea63923850bd728eb36f2fab372bc21c0f10744",
        "test_rows": 0,
        "test_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    "T22": {
        "base": "6be4157de9b028b760911cf9158394ec5c9abcc0",
        "src_rows": 2,
        "src_digest": "1b6653aa8b810bff416ccc2b758d1f9c0d1674101a4f459d5c65a75cbd8a5b97",
        "test_rows": 3,
        "test_digest": "9e177bdab45d59d5962a572e68b8cf76cdf4738fc9c79ea4b699cd65086633cd",
    },
    "T23": {
        "base": "6be4157de9b028b760911cf9158394ec5c9abcc0",
        "src_rows": 3,
        "src_digest": "ec7a03df23b97ebf18805c2ad6f2fba9883f31c79f7b27eea4b3b3edef7ff7dc",
        "test_rows": 2,
        "test_digest": "4ed2b1a6aa7a95856e2d629c0c15e4049aacc0b8b14d3e35bd323eebb4631b70",
    },
    "T24": {
        "base": "208f813a9f5a589251890fd40301d0a8948b09ce",
        "src_rows": 0,
        "src_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "test_rows": 1,
        "test_digest": "cf6495553bb8cb4894ae4209dd4df761323d8e7058650feae52debc8bc44ac7d",
    },
    "T25": {
        "base": "5daebac2a5c5fe284400805b07091dbbdf5e138a",
        "src_rows": 9,
        "src_digest": "26cc3d5e6e94e4206191f68fcc3cf492f219b2893662b37666924b73ca21f9c4",
        "test_rows": 6,
        "test_digest": "59c5c108f76973391dec237d13bc24136d434828ef9403be9b26c2edea8c884d",
    },
    "T26": {
        "base": "5daebac2a5c5fe284400805b07091dbbdf5e138a",
        "src_rows": 2,
        "src_digest": "aa038596e3458387f225fb729cf2f2def8064c9e838b164913b75368064e36d9",
        "test_rows": 0,
        "test_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    "T27": {
        "base": "5daebac2a5c5fe284400805b07091dbbdf5e138a",
        "src_rows": 0,
        "src_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "test_rows": 1,
        "test_digest": "9f417cb397f2f40a3bb28ade370ae21d82c19fcfaa59fedfc244cc4fdcd9412e",
    },
    "T28": {
        "base": "5daebac2a5c5fe284400805b07091dbbdf5e138a",
        "src_rows": 1,
        "src_digest": "e96e1660084664b828e3de2577f441ed62b8db02a82b1c440a019d5b1d8813f4",
        "test_rows": 2,
        "test_digest": "f9db4fe0d03dca5241fd7015fd981688ff8b8940c0503c8bf852d84b810954b1",
    },
    "T29": {
        "base": "5daebac2a5c5fe284400805b07091dbbdf5e138a",
        "src_rows": 5,
        "src_digest": "f12efc53d3724ebaf12d9c981c14448d7db67a7ba0d83ef2e4dc1c63cd8ea3fe",
        "test_rows": 0,
        "test_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    "T30": {
        "base": "5daebac2a5c5fe284400805b07091dbbdf5e138a",
        "src_rows": 4,
        "src_digest": "a297890e1d49a010a9e84092fe38a9e7de7a2a00b97d2fedf34f097f69eb1999",
        "test_rows": 1,
        "test_digest": "3c96f62da00204e59701caeb857db917d2f12df85afc9ca14458758aba7c96ef",
    },
    "T31": {
        "base": "30589acbac58486573306832387e30cca4fd99f5",
        "src_rows": 3,
        "src_digest": "a1955c2788a760257b450c456d8c1d267c675ed4b326145863705ad0fc71629a",
        "test_rows": 6,
        "test_digest": "0f8aa7eba2c79d455bdaf6323afc1b9388acf9de0e5321dbab30f142f1699649",
    },
    "T32": {
        "base": "30589acbac58486573306832387e30cca4fd99f5",
        "src_rows": 1,
        "src_digest": "50a74a28016cdfd04d3ee67a1c73b09cbf54a953974c4cc4c561e12da3adcf97",
        "test_rows": 2,
        "test_digest": "073ae2ac8dd4b1d1177e1f72cbf1fa8aec0e0b9454f926826d12c2e3dac97e8b",
    },
    "T33": {
        "base": "30589acbac58486573306832387e30cca4fd99f5",
        "src_rows": 2,
        "src_digest": "638b9b59f2b0d14f48cbe6b8ef200ab829f495e819186099dd96eabe53cda521",
        "test_rows": 1,
        "test_digest": "1b19e1cf9259ce78ac9c989419ffe0227bdf5b5dda6f5adb9bef90e628ef2e8d",
    },
    "T34": {
        "base": "30589acbac58486573306832387e30cca4fd99f5",
        "src_rows": 0,
        "src_digest": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "test_rows": 1,
        "test_digest": "c3c9afad450f4f2836316b8da5e70d52cc80d7cb4370213950f1740e47c857af",
    },
}

# The JSON files a tranche may name, each written out: never a suffix, never a folder.
JSON_ROWS: Final = frozenset(
    {
        "tests/market/fixtures/market-min/signals/data-analyst-fail-error.json",
        "tests/market/fixtures/market-min/signals/data-analyst-low-n.json",
        "tests/market/fixtures/market-min/signals/data-analyst-pass.json",
    }
)


def digest(listed: Mapping[str, str]) -> str:
    rows = "".join(f"{path}\t{reason}\n" for path, reason in sorted(listed.items()))
    return hashlib.sha256(rows.encode("utf-8")).hexdigest()


def path_problems(path: str, folder: str) -> list[str]:
    """What is wrong with `path` as a row of the allow-list of `folder` (tests/ or src/yakiire/)."""
    problems: list[str] = []
    posix = PurePosixPath(path)
    if posix.is_absolute() or ".." in posix.parts:
        problems.append("absolute or climbing")
    if posix.as_posix() != path or "\\" in path or "//" in path:
        problems.append("not a clean relative path")
    if WILDCARDS & set(path):
        problems.append("a pattern")
    if not path.startswith(folder) or not (path.endswith(".py") or path in JSON_ROWS):
        problems.append(f"not a python file under {folder}")
    if path.startswith(NEVER_ALLOWED_PREFIXES) or path in NEVER_ALLOWED_FILES:
        problems.append("a workflow, a fixture, a support module or a helper of the judge")
    if path.startswith(PROTECTED):
        problems.append("protected")
    if is_judge_file(path):
        problems.append("a file that configures how the tests run")
    if posix.name == "__init__.py":
        problems.append("a package init (pytest imports tests/__init__.py before any conftest)")
    return problems


def parse_literals(text: str, names: tuple[str, ...]) -> dict[str, object]:
    """The literal value of each module-level constant of `names` in the source `text`."""
    found: dict[str, object] = {}
    for node in ast.parse(text).body:
        if isinstance(node, ast.AnnAssign) and node.value is not None:
            target = getattr(node.target, "id", "")
            if target in names:
                found[target] = ast.literal_eval(node.value)
    return found


def parse_pins(text: str) -> dict[str, dict[str, object]] | None:
    """The `PINS` literal of the source `text` of this file, or None when it has none."""
    pins = parse_literals(text, ("PINS",)).get("PINS")
    return None if pins is None else cast("dict[str, dict[str, object]]", pins)


# --- the pins ---------------------------------------------------------------------------------


def test_every_tranche_has_a_pin_and_every_pin_has_a_tranche_in_the_same_order() -> None:
    assert [t.name for t in TRANCHES] == list(PINS)
    assert [t.base for t in TRANCHES] == [pin["base"] for pin in PINS.values()]


@pytest.mark.parametrize("name", list(PINS))
def test_the_rows_and_digests_of_a_tranche_are_the_ones_the_owner_approved(name: str) -> None:
    tranche = next(t for t in TRANCHES if t.name == name)
    pin = PINS[name]
    assert (len(tranche.src), digest(tranche.src)) == (pin["src_rows"], pin["src_digest"])
    assert (len(tranche.tests), digest(tranche.tests)) == (pin["test_rows"], pin["test_digest"])


def test_the_pin_of_an_earlier_tranche_is_never_changed_by_a_later_pull_request() -> None:
    base = need_base(REPO_ROOT)
    if not exists_at(REPO_ROOT, base.sha, REGISTRY_FILE):
        return  # the pull request that adds the registry: there is no earlier pin to keep
    # The registry is on the diff base, so its pin file is too: a missing file is a failure.
    earlier = parse_pins(git(REPO_ROOT, "show", f"{base.sha}:{THIS_FILE}"))
    assert earlier is not None, f"{THIS_FILE} on {base.label} holds no PINS literal"
    changed = {name for name, pin in earlier.items() if PINS.get(name) != pin}
    assert changed == set(), f"a tranche that is on {base.label} was changed or dropped: {changed}"


def test_the_constants_of_the_hardening_pin_are_never_changed_by_a_later_pull_request() -> None:
    """The registry lets a pull request edit the J4/J5 pin file; the constants it pins stay."""
    base = need_base(REPO_ROOT)
    if not exists_at(REPO_ROOT, base.sha, HARDENING_PIN_FILE):
        return  # the diff base is older than the hardening batch
    earlier = parse_literals(
        git(REPO_ROOT, "show", f"{base.sha}:{HARDENING_PIN_FILE}"), HARDENING_CONSTANTS
    )
    now = parse_literals(
        (REPO_ROOT / HARDENING_PIN_FILE).read_text(encoding="utf-8"), HARDENING_CONSTANTS
    )
    assert set(earlier) == set(HARDENING_CONSTANTS), f"{HARDENING_PIN_FILE} on {base.label}"
    assert now == earlier, f"a constant of {HARDENING_PIN_FILE} that is on {base.label} was changed"


def test_the_constants_of_a_pin_file_are_read_from_a_source_text() -> None:
    text = 'A: Final = 1\nB: Final = ("x", "y")\nC = 3\nD: Final = {"k": 2}\n'
    assert parse_literals(text, ("A", "B", "C", "E")) == {"A": 1, "B": ("x", "y")}
    own = parse_literals(
        (REPO_ROOT / HARDENING_PIN_FILE).read_text(encoding="utf-8"), HARDENING_CONSTANTS
    )
    assert set(own) == set(HARDENING_CONSTANTS)


def test_the_literal_of_the_pins_is_read_from_a_source_text() -> None:
    text = 'PINS: Final = {"T1": {"base": "a", "src_rows": 0}}\nOTHER = 1\n'
    assert parse_pins(text) == {"T1": {"base": "a", "src_rows": 0}}
    assert parse_pins("OTHER = 1\n") is None
    assert parse_pins(Path(__file__).read_text(encoding="utf-8")) == PINS


# --- the data ---------------------------------------------------------------------------------


def test_a_path_is_on_one_tranche_only() -> None:
    with pytest.raises(ValueError, match="two tranches"):
        union((MappingProxyType({"tests/a.py": "x"}), MappingProxyType({"tests/a.py": "y"})))
    assert len(SEGMENT2_TEST_EDITS) == sum(len(t.tests) for t in TRANCHES)
    assert len(SEGMENT2_SRC_EDITS) == sum(len(t.src) for t in TRANCHES)


def test_the_unions_are_exactly_the_rows_of_the_tranches() -> None:
    assert dict(SEGMENT2_TEST_EDITS) == {p: r for t in TRANCHES for p, r in t.tests.items()}
    assert dict(SEGMENT2_SRC_EDITS) == {p: r for t in TRANCHES for p, r in t.src.items()}
    pinned_tests = {t.name: PINS[t.name]["test_digest"] for t in TRANCHES}
    assert [digest(t.tests) for t in TRANCHES] == list(pinned_tests.values())


def test_the_unions_are_read_only_mappings() -> None:
    for listed in (SEGMENT2_SRC_EDITS, SEGMENT2_TEST_EDITS):
        assert isinstance(listed, MappingProxyType)
        writable = cast(MutableMapping[str, str], listed)
        with pytest.raises(TypeError):
            writable[UNLISTED_TEST] = (
                "OD11: owner-approved 20 December 2026, tranche T1, a widening"
            )
        assert not hasattr(listed, "update")
    for tranche in TRANCHES:
        assert isinstance(tranche.src, MappingProxyType)
        assert isinstance(tranche.tests, MappingProxyType)


def test_the_reason_of_a_row_names_a_decision_the_owner_a_date_and_its_tranche() -> None:
    for tranche in TRANCHES:
        for path, why in (*tranche.src.items(), *tranche.tests.items()):
            found = REASON.search(why)
            assert found is not None, f"{path}: {why}"
            assert found.group(1) == tranche.name, f"{path}: not the reason of {tranche.name}"
            assert DECISION_ID.search(why), path


@pytest.mark.parametrize(
    "reason",
    [
        "OD11: owner-approved 20 December 2026, tranche T1, why",
        "OD1: owner-approved 1 January 2027, tranche T12, a reason",
    ],
)
def test_a_reason_of_that_form_is_one(reason: str) -> None:
    assert REASON.search(reason)


@pytest.mark.parametrize(
    "reason",
    [
        "OD11: owner-approved 20 December 2026, tranche T1,",
        "OD11: owner-approved 20 December 2026, why",
        "OD11: approved 20 December 2026, tranche T1, why",
        "OD11: owner-approved 32 December 2026, tranche T1, why",
        "OD11: owner-approved 20 Decembre 2026, tranche T1, why",
        "OD11: owner-approved 20 December 26, tranche T1, why",
        "owner-approved 20 December 2026, tranche T1, why",
        "",
    ],
)
def test_a_reason_that_is_not_of_that_form_is_refused(reason: str) -> None:
    assert not REASON.search(reason)


def test_every_row_is_a_clean_python_file_that_may_be_allowed() -> None:
    for tranche in TRANCHES:
        assert FULL_COMMIT_ID.fullmatch(tranche.base), tranche.name
        for path in tranche.src:
            assert path_problems(path, "src/yakiire/") == [], path
        for path in tranche.tests:
            assert path_problems(path, "tests/") == [], path


@pytest.mark.parametrize(
    ("path", "folder", "problem"),
    [
        ("/etc/x.py", "tests/", "absolute or climbing"),
        ("tests/../src/yakiire/x.py", "tests/", "absolute or climbing"),
        ("tests/*.py", "tests/", "a pattern"),
        ("tests/contracts/test_[ab].py", "tests/", "a pattern"),
        ("tests/contracts", "tests/", "not a python file"),
        ("src/yakiire/install/x.py", "tests/", "not a python file under tests/"),
        ("tests/install/x.py", "src/yakiire/", "not a python file under src/yakiire/"),
        (".github/workflows/ci.yml", "tests/", "a workflow, a fixture"),
        ("tests/support/paths.py", "tests/", "a workflow, a fixture"),
        ("tests/fixtures/x.py", "tests/", "a workflow, a fixture"),
        ("tests/contracts/diff_base.py", "tests/", "a workflow, a fixture"),
        ("tests/conftest.py", "tests/", "a file that configures how the tests run"),
        ("tests\\install\\x.py", "tests/", "not a clean relative path"),
        (
            "tests/market/fixtures/market-min/signals/data-analyst-other.json",
            "tests/",
            "not a python file",
        ),
    ],
)
def test_a_row_that_is_a_pattern_a_judge_file_or_out_of_place_is_refused(
    path: str, folder: str, problem: str
) -> None:
    assert any(problem in found for found in path_problems(path, folder)), path_problems(
        path, folder
    )


def test_every_row_exists_at_the_commit_of_its_tranche_and_the_registry_files_here() -> None:
    for tranche in TRANCHES:
        for path in (*tranche.src, *tranche.tests):
            if path in REGISTRY_FILES:
                assert (REPO_ROOT / path).is_file(), path
            else:
                assert exists_at(REPO_ROOT, tranche.base, path), f"{path} is not in {tranche.base}"


def test_the_two_registry_files_are_rows_of_the_first_tranche() -> None:
    assert set(TRANCHES[0].tests) >= REGISTRY_FILES


def test_the_rows_sit_on_no_other_list() -> None:
    others = (
        set(APPROVED_TEST_EDITS)
        | set(SRC_EDITS)
        | set(HARDENING_SRC_EDITS)
        | set(HARDENING_TEST_EDITS)
        | A2_ALLOWED_VS_MAIN
    )
    assert (set(SEGMENT2_SRC_EDITS) | set(SEGMENT2_TEST_EDITS)).isdisjoint(others)


def test_a_source_row_is_no_test_and_a_test_row_is_no_source_file() -> None:
    assert all(path.startswith("src/yakiire/") for path in SEGMENT2_SRC_EDITS)
    assert all(path.startswith("tests/") for path in SEGMENT2_TEST_EDITS)


# --- the guards read the registry --------------------------------------------------------------


def test_ic_20_and_a2_read_the_registry_beside_the_older_lists() -> None:
    ic_20, a2 = import_module(IC_20_MODULE), import_module(A2_MODULE)
    assert dict(ic_20.ALLOWED) == {
        **APPROVED_TEST_EDITS,
        **HARDENING_TEST_EDITS,
        **SEGMENT2_TEST_EDITS,
    }
    expected = (
        A2_ALLOWED_VS_MAIN
        | frozenset(SRC_EDITS)
        | frozenset(HARDENING_SRC_EDITS)
        | frozenset(SEGMENT2_SRC_EDITS)
    )
    assert a2.allowed_modifications(DiffBase(MAIN, "0" * 40)) == expected
    doc = " ".join((a2.unexpected_since.__doc__ or "").split())
    assert "SEGMENT2_TEST_EDITS" in doc


def seed(tmp_path: Path) -> Path:
    """A repository holding every row of the registry and a test and a source file on no list."""
    repo = init_repo(tmp_path / "repo")
    for name in (*SEGMENT2_TEST_EDITS, *SEGMENT2_SRC_EDITS, UNLISTED_TEST, UNLISTED_SRC):
        target = repo / name
        assert target.resolve().is_relative_to(repo.resolve()), name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x = 1\n", encoding="utf-8")
    commit_all(repo, "base")
    tag_here(repo, TAG)
    return repo


def edit(repo: Path, *names: str) -> None:
    for name in names:
        (repo / name).write_text("x = 2\n", encoding="utf-8")


def approved_tests() -> dict[str, str]:
    return {**APPROVED_TEST_EDITS, **HARDENING_TEST_EDITS, **SEGMENT2_TEST_EDITS}


def blamed_by_ic_20(repo: Path) -> Blamed:
    ic_20 = import_module(IC_20_MODULE)
    return cast(Blamed, ic_20.unapproved_changes(ic_20.guarded_changes(repo, TAG), ic_20.ALLOWED))


def blamed_by_a2(repo: Path) -> Blamed:
    allowed = frozenset(SEGMENT2_SRC_EDITS)
    found = unexpected_changes(repo, TAG, allowed, approved_tests())
    return sorted((change.status, change.path) for change in found)


@pytest.mark.git
def test_both_guards_accept_every_row_modified_and_nothing_else_beside_them(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    edit(repo, *SEGMENT2_TEST_EDITS, *SEGMENT2_SRC_EDITS)
    commit_all(repo, "the rows, modified")
    assert blamed_by_ic_20(repo) == []
    assert blamed_by_a2(repo) == []


@pytest.mark.git
def test_every_other_file_is_still_blamed_beside_the_rows(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    edit(repo, *SEGMENT2_TEST_EDITS, UNLISTED_TEST, UNLISTED_SRC)
    commit_all(repo, "the rows and two files that nobody approved")
    assert blamed_by_ic_20(repo) == [("M", UNLISTED_TEST)]
    assert blamed_by_a2(repo) == [("M", UNLISTED_SRC), ("M", UNLISTED_TEST)]


@pytest.mark.git
@pytest.mark.parametrize("name", sorted(SEGMENT2_TEST_EDITS))
def test_a_row_is_blamed_when_its_file_is_deleted_or_moved_away(tmp_path: Path, name: str) -> None:
    repo = seed(tmp_path)
    old = PurePosixPath(name)  # a row is a .py file or one of JSON_ROWS
    git(repo, "mv", name, old.with_name(f"{old.stem}_moved{old.suffix}").as_posix())
    commit_all(repo, "move it")
    assert blamed_by_ic_20(repo) == [("D", name)]
    assert ("D", name) in blamed_by_a2(repo)


@pytest.mark.git
def test_a_row_is_blamed_without_the_registry(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    first = sorted(SEGMENT2_TEST_EDITS)[0]
    edit(repo, first)
    commit_all(repo, "an edit")
    ic_20 = import_module(IC_20_MODULE)
    older = {**APPROVED_TEST_EDITS, **HARDENING_TEST_EDITS}
    assert ic_20.unapproved_changes(ic_20.guarded_changes(repo, TAG), older) == [("M", first)]


@pytest.mark.git
def test_the_guards_as_the_checkout_reads_them_accept_a_row_and_blame_another_test(
    tmp_path: Path,
) -> None:
    """`origin/main` at the seeded commit, the work on a branch: how the real guards read it."""
    repo = seed(tmp_path)
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "switch", "-q", "-c", "work")
    base = resolve_diff_base(repo).base
    assert base is not None and base.is_main
    ic_20, a2 = import_module(IC_20_MODULE), import_module(A2_MODULE)
    edit(repo, *SEGMENT2_TEST_EDITS)
    commit_all(repo, "the rows, modified")
    assert a2.unexpected_since(repo, base) == ()
    assert ic_20.unapproved_changes(ic_20.guarded_changes(repo, base.sha), ic_20.ALLOWED) == []
    edit(repo, UNLISTED_TEST)
    commit_all(repo, "and one that nobody approved")
    assert [c.path for c in a2.unexpected_since(repo, base)] == [UNLISTED_TEST]
    found = ic_20.unapproved_changes(ic_20.guarded_changes(repo, base.sha), ic_20.ALLOWED)
    assert found == [("M", UNLISTED_TEST)]


def test_the_commit_of_a_tranche_is_on_main_and_not_a_commit_of_this_pull_request() -> None:
    """A row is for an EXISTING file: its tranche commit must be an ancestor of the diff base."""
    base = need_main_base(REPO_ROOT)
    for tranche in TRANCHES:
        assert succeeds(REPO_ROOT, "merge-base", "--is-ancestor", tranche.base, base.sha), (
            f"{tranche.name}: {tranche.base} is not on {base.label}"
        )


@pytest.mark.git
@pytest.mark.parametrize("name", sorted(SEGMENT2_TEST_EDITS))
def test_a_row_is_blamed_when_its_file_became_a_link(tmp_path: Path, name: str) -> None:
    repo = seed(tmp_path)
    (repo / name).unlink()
    os.symlink(UNLISTED_TEST.rsplit("/", 1)[-1], repo / name)
    commit_all(repo, "link it")
    assert blamed_by_a2(repo) == [("T", name)]


@pytest.mark.git
def test_a_registry_row_that_names_a_workflow_does_not_excuse_it(tmp_path: Path) -> None:
    repo = seed(tmp_path)
    flow = ".github/workflows/ci.yml"
    (repo / flow).parent.mkdir(parents=True, exist_ok=True)
    (repo / flow).write_text("name: ci\n", encoding="utf-8")
    commit_all(repo, "a workflow")
    git(repo, "tag", "-f", TAG)
    (repo / flow).write_text("name: other\n", encoding="utf-8")
    commit_all(repo, "change it")
    listed = {**approved_tests(), flow: "OD11: owner-approved 20 December 2026, tranche T1, no"}
    ic_20 = import_module(IC_20_MODULE)
    assert ic_20.unapproved_changes(ic_20.guarded_changes(repo, TAG), listed) == [("M", flow)]
    assert [c.path for c in unexpected_changes(repo, TAG, frozenset(), listed)] == [flow]


@pytest.mark.git
def test_a_source_row_may_be_modified_and_never_deleted(tmp_path: Path) -> None:
    """Tranche T1 has no source row, so the guard logic is run with a planted one."""
    planted = "src/yakiire/install/planted.py"
    repo = seed(tmp_path)
    (repo / planted).parent.mkdir(parents=True, exist_ok=True)
    (repo / planted).write_text("x = 1\n", encoding="utf-8")
    commit_all(repo, "the planted file")
    git(repo, "tag", "-f", TAG)
    allowed = frozenset({planted})
    edit(repo, planted)
    commit_all(repo, "the source row, modified")
    assert unexpected_changes(repo, TAG, allowed, approved_tests()) == ()
    git(repo, "rm", "-q", planted)
    commit_all(repo, "the source row, deleted")
    found = unexpected_changes(repo, TAG, allowed, approved_tests())
    assert [(c.status, c.path) for c in found] == [("D", planted)]


def test_a2_reads_the_source_rows_of_the_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    """With no source row on tranche T1 the equality above cannot see the wiring: plant one."""
    a2 = import_module(A2_MODULE)
    planted_path = "src/yakiire/install/planted.py"
    planted = MappingProxyType(
        {planted_path: "OD11: owner-approved 20 December 2026, tranche T1, x"}
    )
    monkeypatch.setattr(a2, "SEGMENT2_SRC_EDITS", planted)
    assert planted_path in a2.allowed_modifications(DiffBase(MAIN, "0" * 40))
    assert planted_path not in a2.allowed_modifications(DiffBase(TAG, "0" * 40))
