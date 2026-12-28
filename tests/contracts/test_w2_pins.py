"""W2 pins, the `healme` folder hashes and the S12 goldens are what their parts hash to (OD-W2-7).

What is pinned. `tests/contracts/w2_pins.py` holds, once, the values that S03, S12 and CT-04 of
wave 2 test against: the four folder hashes of the fixture `healme` of S03 AT-S03-24 (the tree as
published, the tree after the scan-to-copy race of AT-S03-29, the installed tree and the installed
tree after `SKILL.md` was edited), the `basic` folder hash of S12 H1 and the hashes of the two
ledger events of S12 6.4. Owner decision OD-W2-7, option A (15 December 2026): the recomputed
values are the oracle, because the spec literals for the first two trees do not reproduce.

How. Nothing is read from a committed fixture and no value is taken on trust:

- every tree is built in `tmp_path` at test time from the bytes of the spec, file by file;
- the folder hash is computed by the second implementation in
  `tests/core/tree_hash_reference.py` and not by the program (as in IC-19). It gives each pin;
- the formula of the earlier id `adr-skill-sha256-v1` is restated here for two checks only: that
  each tree opens with the digits the plan and the spec state, and that no known-wrong spec literal
  is the hash of any tree under it;
- `yakiire.core.folderhash.folder_hash` gives the same value for the same tree;
- the ledger hashes are `sha256` of the canonical JSON of the event without its `hash`, the
  `basic` hash in the event being the one recomputed from its tree, not the pin;
- the two spec literals known to be wrong (`933880aa...` as the source hash and `48ead7fe...` as the
  race hash) are restated here, and the test fails if one of them is a pin or the hash of any tree;
- every pin is 64 lowercase hex digits, the pins are pairwise different, and `w2_pins` stays data
  only (upper-case string constants, no function and no class).

The one-entry lock golden of S12 6.4 is not pinned here (the digests the spec states for it do not
reproduce), so nothing here rebuilds it; see the docstring of `w2_pins`.
"""

import hashlib
import inspect
import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.contracts import w2_pins
from tests.core.tree_hash_reference import folder_hash as restated_folder_hash
from yakiire.core.folderhash import folder_hash

PLAIN_MODE: Final = 0o644
EXECUTABLE_MODE: Final = 0o755
HEX64: Final = re.compile(r"[0-9a-f]{64}")
GENESIS_PREV_HASH: Final = "0" * 64

# A tree is its files: path -> (bytes, execute bit).
type Parts = Mapping[str, tuple[bytes, bool]]

SKILL_PATH: Final = "SKILL.md"
CASE_PATH: Final = "yakiire-evals/c1/case.yaml"
OVERLAY_PATH: Final = "agents/openai.yaml"
SKILL_MD: Final = b"---\nname: healme\ndescription: d\ndisable-model-invocation: true\n---\nhello\n"
EDITED_SKILL_MD: Final = b"---\nname: healme\ndescription: d\n---\nedited\n"
OVERLAY: Final = b"policy:\n  allow_implicit_invocation: false\n"

# The four trees of `healme`, each built from its parts (S03 AT-S03-24, AT-S03-29, S12 6.4).
HEALME_TREES: Final[dict[str, Parts]] = {
    "source": {SKILL_PATH: (SKILL_MD, False), CASE_PATH: (b"x\n", False)},
    "race": {SKILL_PATH: (SKILL_MD, False), CASE_PATH: (b"y\n", False)},
    "installed": {SKILL_PATH: (SKILL_MD, False), OVERLAY_PATH: (OVERLAY, False)},
    "edited": {SKILL_PATH: (EDITED_SKILL_MD, False), OVERLAY_PATH: (OVERLAY, False)},
}
HEALME_PINS: Final[dict[str, str]] = {
    "source": w2_pins.HEALME_SOURCE_SHA256,
    "race": w2_pins.HEALME_RACE_SHA256,
    "installed": w2_pins.HEALME_INSTALLED_SHA256,
    "edited": w2_pins.HEALME_EDITED_SHA256,
}
# The first eight digits that the plan (step 2) and the spec state for each tree. They are of the
# earlier folder-hash id, `adr-skill-sha256-v1`, and are checked with `earlier_folder_hash`.
STATED_PREFIXES: Final[dict[str, str]] = {
    "source": "ab2b0252",
    "race": "55a9e7c8",
    "installed": "9e63372b",
    "edited": "4a5e4fef",
}

# S12 6.2 H1: SKILL.md 0644, scripts/run.sh 0755, references/notes.md 0644.
BASIC_PARTS: Final[Parts] = {
    "SKILL.md": (b"---\nname: basic\n---\nbody\n", False),
    "scripts/run.sh": (b"#!/bin/sh\necho hi\n", True),
    "references/notes.md": (b"notes\n", False),
}
BASIC_TOTAL_BYTES: Final = 49

# The two spec literals that do not reproduce, given as the source hash and the race hash by
# S03 AT-S03-24/28/29, BUILD-SPEC.md line 459, DECISIONS D-X-8 and S12 line 784.
KNOWN_WRONG: Final[dict[str, str]] = {
    "source": "933880aa86987a29d63c575d23a4cf7fc427194fafca38a3721a18a72fccaa3d",
    "race": "48ead7fe6f1c9e78652e6ab194703dfb16920b13f4b8344cfb9a7bf9f687381c",
}

needs_execute_bit = pytest.mark.skipif(
    os.name == "nt", reason="the execute bit of scripts/run.sh cannot be set on Windows"
)


def build_tree(root: Path, parts: Parts) -> Path:
    """Write each file of `parts` below `root` with the mode its execute bit says."""
    for rel, (data, executable) in parts.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(EXECUTABLE_MODE if executable else PLAIN_MODE)
    return root


def earlier_folder_hash(folder: Path) -> str:
    """The folder hash of the earlier id `adr-skill-sha256-v1`, from the formula of S12 2.1: regular
    files only, their relative paths sorted by bytes, and for each `<path>\\n<x>\\n` and its bytes,
    `x` being `1` when any execute bit is set. No pin is made with it: it holds the digits and the
    literals that the plan and the spec state."""
    members = sorted(
        (
            Path(directory, name).relative_to(folder).as_posix()
            for directory, _, names in os.walk(folder)
            for name in names
        ),
        key=os.fsencode,
    )
    digest = hashlib.sha256()
    for rel in members:
        path = folder / rel
        executable = bool(path.stat().st_mode & 0o111)
        digest.update(rel.encode() + b"\n" + (b"1" if executable else b"0") + b"\n")
        digest.update(path.read_bytes())
    return digest.hexdigest()


def canonical_event_hash(event: Mapping[str, object]) -> str:
    """S12 4.2: sha256 of the canonical JSON (sorted keys, compact, no ASCII escaping)."""
    text = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def pin_values() -> dict[str, str]:
    """Every public constant of `w2_pins`, by name."""
    return {name: value for name, value in vars(w2_pins).items() if name.isupper()}


# --- the four healme hashes ----------------------------------------------------------------------


@pytest.mark.parametrize("name", HEALME_TREES)
def test_the_restated_formula_gives_the_healme_pin(name: str, tmp_path: Path) -> None:
    tree = build_tree(tmp_path / name, HEALME_TREES[name])
    assert restated_folder_hash(tree) == HEALME_PINS[name]


@pytest.mark.parametrize("name", HEALME_TREES)
def test_core_folder_hash_gives_the_healme_pin(name: str, tmp_path: Path) -> None:
    tree = build_tree(tmp_path / name, HEALME_TREES[name])
    assert folder_hash(tree) == HEALME_PINS[name]


@pytest.mark.parametrize("name", HEALME_TREES)
def test_each_healme_pin_opens_with_the_digits_the_plan_states(name: str, tmp_path: Path) -> None:
    """The stated digits are of the earlier id, so they are held by the tree under that id."""
    tree = build_tree(tmp_path / name, HEALME_TREES[name])
    assert earlier_folder_hash(tree).startswith(STATED_PREFIXES[name])


def test_the_race_differs_from_the_source_only_in_case_yaml() -> None:
    source, race = HEALME_TREES["source"], HEALME_TREES["race"]
    assert source.keys() == race.keys()
    assert [rel for rel in source if source[rel] != race[rel]] == [CASE_PATH]


def test_the_installed_tree_is_the_source_without_the_evals_and_with_the_overlay() -> None:
    source, installed = HEALME_TREES["source"], HEALME_TREES["installed"]
    assert set(installed) == (set(source) - {CASE_PATH}) | {OVERLAY_PATH}
    assert installed[SKILL_PATH] == source[SKILL_PATH]


def test_the_edited_tree_is_the_installed_tree_with_only_skill_md_changed() -> None:
    installed, edited = HEALME_TREES["installed"], HEALME_TREES["edited"]
    assert installed.keys() == edited.keys()
    assert [rel for rel in installed if installed[rel] != edited[rel]] == [SKILL_PATH]


# --- the known-wrong spec literals ---------------------------------------------------------------


@pytest.mark.parametrize("name", KNOWN_WRONG)
def test_a_known_wrong_literal_is_well_formed_and_is_not_a_pin(name: str) -> None:
    wrong = KNOWN_WRONG[name]
    assert HEX64.fullmatch(wrong)
    assert wrong not in pin_values().values()


def test_no_known_wrong_literal_is_the_hash_of_any_tree(tmp_path: Path) -> None:
    recomputed = {
        restated_folder_hash(build_tree(tmp_path / name, parts))
        for name, parts in HEALME_TREES.items()
    }
    assert len(recomputed) == len(HEALME_TREES)
    assert recomputed.isdisjoint(KNOWN_WRONG.values())
    # The literals were given for the earlier id, so that is where one of them could be right.
    earlier = {earlier_folder_hash(tmp_path / name) for name in HEALME_TREES}
    assert len(earlier) == len(HEALME_TREES)
    assert earlier.isdisjoint(KNOWN_WRONG.values())


# --- the S12 goldens that reproduce --------------------------------------------------------------


@needs_execute_bit
def test_the_basic_folder_hash_is_reproduced_by_both_formulas(tmp_path: Path) -> None:
    assert sum(len(data) for data, _ in BASIC_PARTS.values()) == BASIC_TOTAL_BYTES
    tree = build_tree(tmp_path / "basic", BASIC_PARTS)
    assert restated_folder_hash(tree) == w2_pins.BASIC_FOLDER_HASH
    assert folder_hash(tree) == w2_pins.BASIC_FOLDER_HASH


@needs_execute_bit
def test_the_two_ledger_event_hashes_are_recomputed(tmp_path: Path) -> None:
    basic = restated_folder_hash(build_tree(tmp_path / "basic", BASIC_PARTS))
    first: dict[str, object] = {
        "id": "01KB0000000000000000000001",
        "ts": "2026-11-26T10:00:00Z",
        "event": "install",
        "subject_key": "skill:basic@local",
        "folder_hash": basic,
        "tier": "external",
        "actor": "local",
        "detail": {"decision": "ask"},
        "prev_hash": GENESIS_PREV_HASH,
    }
    first_hash = canonical_event_hash(first)
    second: dict[str, object] = {
        "id": "01KB0000000000000000000002",
        "ts": "2026-11-26T10:01:00Z",
        "event": "approve",
        "subject_key": "skill:basic@local",
        "folder_hash": basic,
        "tier": "external",
        "actor": "alice",
        "detail": {"note": "reviewed scripts/run.sh"},
        "prev_hash": first_hash,
    }
    assert first_hash == w2_pins.LEDGER_EVENT_1_HASH
    assert canonical_event_hash(second) == w2_pins.LEDGER_EVENT_2_HASH


# --- the shape of the pins -----------------------------------------------------------------------


def test_every_pin_is_64_lowercase_hex_digits() -> None:
    pins = pin_values()
    assert len(pins) == len(HEALME_PINS) + 3
    for name, value in pins.items():
        assert HEX64.fullmatch(value), name


def test_the_pins_are_pairwise_different() -> None:
    values = list(pin_values().values())
    assert len(set(values)) == len(values)


def test_w2_pins_is_data_only() -> None:
    public = {name: value for name, value in vars(w2_pins).items() if not name.startswith("_")}
    assert not [name for name, value in public.items() if inspect.isroutine(value)]
    assert not [name for name, value in public.items() if inspect.isclass(value)]
    assert {name for name, value in public.items() if isinstance(value, str)} == set(pin_values())
