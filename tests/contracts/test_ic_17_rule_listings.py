"""IC-17, the lists of rules are in the order of their ids.

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-17 Determinism: two runs on the same tree with a fixed clock give byte-identical stdout;
    arrays have stated sort keys.

The plan states `checks[]` by rule id (spec defects and ambiguities, number 13), and the tables of
rules of S01 and S12 are written in the order of their ids. A list of rules is an array of the
output like any other, so `lint rules` and `scan rules`, each in text and in JSON, name every rule
once and in the order of the ids. `test_ic_17_determinism.py` runs these four commands three times
and asks for one output; an output in the reverse order is one output too, so the order is held
here.
"""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import as_dict, as_list, as_str, parse_object
from tests.contracts.helpers_a_probe import run_fixed_clock

FIXED_MS: Final = 1_700_000_000_000
MIN_RULES: Final = 30
ID_AT_LINE_START: Final = re.compile(r"^(?P<id>(?:SK|SCAN)-[A-Z]+-\d{3})\b")


@dataclass(frozen=True, slots=True, eq=False)
class Workdir:
    base: Path
    home: Path


@pytest.fixture(scope="module")
def workdir(tmp_path_factory: pytest.TempPathFactory) -> Workdir:
    base = tmp_path_factory.mktemp("rule-listings")
    home = base / "home"
    home.mkdir()
    return Workdir(base, home)


def _stdout(work: Workdir, argv: list[str]) -> str:
    done = run_fixed_clock(argv, cwd=work.base, home=work.home, fixed_ms=FIXED_MS, skew_s=0.0)
    assert done.returncode == 0
    return done.stdout


def _ids_from_text(stdout: str) -> list[str]:
    matches = [ID_AT_LINE_START.match(line) for line in stdout.splitlines()]
    return [match["id"] for match in matches if match]


def _ids_from_lint_json(stdout: str) -> list[str]:
    return [as_str(as_dict(item)["id"]) for item in as_list(json.loads(stdout))]


def _ids_from_scan_json(stdout: str) -> list[str]:
    return [as_str(as_dict(item)["id"]) for item in as_list(parse_object(stdout)["rules"])]


LISTINGS: Final[dict[str, tuple[list[str], Callable[[str], list[str]]]]] = {
    "lint-text": (["lint", "rules"], _ids_from_text),
    "lint-json": (["lint", "rules", "--json"], _ids_from_lint_json),
    "scan-text": (["scan", "rules"], _ids_from_text),
    "scan-json": (["scan", "rules", "--json"], _ids_from_scan_json),
}


@pytest.mark.parametrize("listing", LISTINGS)
def test_a_list_of_rules_names_each_rule_once_in_the_order_of_the_ids(
    workdir: Workdir, listing: str
) -> None:
    argv, read = LISTINGS[listing]
    ids = read(_stdout(workdir, argv))
    assert len(ids) >= MIN_RULES
    assert len(set(ids)) == len(ids)
    assert ids == sorted(ids)
