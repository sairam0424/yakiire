"""IC-02, namespaces (priority not marked High in the plan; pinned as strictly as the others).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-02 Namespaces: lint ids ^SK-[A-Z]+-\\d{3}$ (46), scan ids ^SCAN-[A-Z]+-\\d{3}$ (36),
    disjoint; `lint explain SCAN-EXEC-001` exits 2 naming `yakiire scan explain` and vice versa.

The ids are read from the registries (`core.lint.registry`, `security.catalog`) and from what
the commands print (`lint rules --json`, `scan rules --json`), and the two must agree. "Vice
versa" is taken for every id, not for the one the text names: each of the scan ids (36 in the
plan, 38 since wave B1 step 15) refused by
`lint explain` names `yakiire scan explain`, and each of the 46 lint ids refused by `scan explain`
names `yakiire lint explain`. The same ids are accepted by their own command (exit 0), so the
refusal is about the namespace and not about a broken command. The counts are derived again, from
the code objects, in IC-03.
"""

import json
import re
from typing import Final

import pytest

from tests.contracts.helpers_a import as_dict, as_list, as_str, flat, invoke, parse_object
from yakiire.core.lint.registry import list_rules
from yakiire.core.lint.registry import rules as executable_rules
from yakiire.security.catalog import CATALOG

LINT_ID: Final = re.compile(r"SK-[A-Z]+-\d{3}", re.ASCII)
SCAN_ID: Final = re.compile(r"SCAN-[A-Z]+-\d{3}", re.ASCII)
LINT_RULE_COUNT: Final = 46
# 36 in the plan; wave B1 step 15 adds SCAN-NET-003 and SCAN-EXEC-006 (decision OD3)
SCAN_RULE_COUNT: Final = 38
LINT_EXPLAIN: Final = "yakiire lint explain"
SCAN_EXPLAIN: Final = "yakiire scan explain"


def lint_ids_from_registry() -> tuple[str, ...]:
    return tuple(spec.id for spec in list_rules())


def lint_ids_from_command() -> tuple[str, ...]:
    run = invoke("lint", "rules", "--json")
    assert run.exit_code == 0
    return tuple(as_str(as_dict(row)["id"]) for row in as_list(json.loads(run.stdout)))


def scan_ids_from_registry() -> tuple[str, ...]:
    return tuple(spec.id for spec in CATALOG)


def scan_ids_from_command() -> tuple[str, ...]:
    run = invoke("scan", "rules", "--json")
    assert run.exit_code == 0
    return tuple(as_str(as_dict(row)["id"]) for row in as_list(parse_object(run.stdout)["rules"]))


LINT_IDS: Final = lint_ids_from_registry()
SCAN_IDS: Final = scan_ids_from_registry()


def test_every_lint_id_is_in_the_sk_namespace_and_there_are_46() -> None:
    assert len(LINT_IDS) == LINT_RULE_COUNT
    assert len(set(LINT_IDS)) == LINT_RULE_COUNT
    assert [item for item in LINT_IDS if LINT_ID.fullmatch(item) is None] == []


def test_every_scan_id_is_in_the_scan_namespace_and_there_are_36() -> None:
    assert len(SCAN_IDS) == SCAN_RULE_COUNT
    assert len(set(SCAN_IDS)) == SCAN_RULE_COUNT
    assert [item for item in SCAN_IDS if SCAN_ID.fullmatch(item) is None] == []


def test_the_executable_registry_names_the_same_lint_rules_as_the_catalogue() -> None:
    assert sorted(item.spec.id for item in executable_rules()) == sorted(LINT_IDS)


def test_the_commands_print_the_ids_of_the_registries() -> None:
    assert sorted(lint_ids_from_command()) == sorted(LINT_IDS)
    assert sorted(scan_ids_from_command()) == sorted(SCAN_IDS)


def test_the_two_namespaces_are_disjoint_in_any_letter_case() -> None:
    assert set(LINT_IDS) & set(SCAN_IDS) == set()
    assert {item.casefold() for item in LINT_IDS} & {item.casefold() for item in SCAN_IDS} == set()
    assert [item for item in LINT_IDS if item.startswith("SCAN-")] == []
    assert [item for item in SCAN_IDS if item.startswith("SK-")] == []


@pytest.mark.parametrize("rule_id", SCAN_IDS)
def test_lint_explain_refuses_a_scan_id_and_names_scan_explain(rule_id: str) -> None:
    run = invoke("lint", "explain", rule_id)
    message = flat(run.stderr)
    assert run.exit_code == 2
    assert run.stdout == ""
    assert SCAN_EXPLAIN in message
    assert LINT_EXPLAIN not in message


@pytest.mark.parametrize("rule_id", LINT_IDS)
def test_scan_explain_refuses_a_lint_id_and_names_lint_explain(rule_id: str) -> None:
    run = invoke("scan", "explain", rule_id)
    message = flat(run.stderr)
    assert run.exit_code == 2
    assert run.stdout == ""
    assert LINT_EXPLAIN in message
    assert SCAN_EXPLAIN not in message


@pytest.mark.parametrize("rule_id", SCAN_IDS)
def test_scan_explain_accepts_its_own_ids(rule_id: str) -> None:
    run = invoke("scan", "explain", rule_id)
    assert run.exit_code == 0
    assert rule_id in run.stdout


@pytest.mark.parametrize("rule_id", LINT_IDS)
def test_lint_explain_accepts_its_own_ids(rule_id: str) -> None:
    run = invoke("lint", "explain", rule_id)
    assert run.exit_code == 0
    assert rule_id in run.stdout
