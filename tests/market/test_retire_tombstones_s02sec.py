"""S02 security read, finding B2: a tombstone of `retired.yaml` can be neither removed nor changed.

MK-023 looks for every entry of the base list at head, so one change cannot free a retired name
for the next change to reuse. A base list that does not parse cannot be compared: that is a warning,
not an error, so that the pull request which repairs it can still be merged.
"""

import dataclasses
from collections.abc import Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures
from tests.market.support.fakechecks import make_context
from yakiire.market import snapshot
from yakiire.market.area import RETIRED_SCHEMA, parse_retired
from yakiire.market.checks.retire import RetireCheck
from yakiire.market.ci_model import RetiredLoad
from yakiire.market.report import CheckFinding

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

BASE_SHA: Final = "b" * 40
BROKEN: Final = "schema: nope\nretired: []\n"
MAX_BYTES: Final = 65536
UNCHECKED: Final = (
    "retired.yaml at the base does not parse, so removed or changed entries cannot be checked"
)

Facts = tuple[str, str, str | None, str | None, str]


def _row(
    name: str,
    *,
    retired_at: str = "2026-12-20",
    reason: str = "Superseded.",
    replaced_by: str | None = None,
) -> str:
    extra = "" if replaced_by is None else f"    replaced_by: {replaced_by}\n"
    return f"  - name: {name}\n    retired_at: {retired_at}\n    reason: {reason}\n{extra}"


def _text(*rows: str) -> str:
    header = f"schema: {RETIRED_SCHEMA}\n"
    if not rows:
        return header + "retired: []\n"
    return header + "retired:\n" + "".join(rows)


BOTH: Final = _text(_row("alpha"), _row("beta"))


def _run(head: RetiredLoad, base: str | None) -> Sequence[CheckFinding]:
    ctx = make_context(
        base=None if base is None else BASE_SHA,
        retired=head,
        base_retired=None if base is None else snapshot.load_retired(base),
        changes=(),
    )
    return RetireCheck().run(ctx)


def _facts(found: Sequence[CheckFinding]) -> list[Facts]:
    return [(item.id, item.severity, item.plugin, item.path, item.message) for item in found]


def _judge(head: str, base: str | None) -> list[Facts]:
    return _facts(_run(snapshot.load_retired(head), base))


def _removed(name: str) -> Facts:
    message = f"retired.yaml no longer has the entry for {name}; a retired name is never reused"
    return ("MK-023", "error", name, "retired.yaml", message)


def _changed(name: str) -> Facts:
    message = f"retired.yaml changes the entry for {name}; an entry is never edited"
    return ("MK-023", "error", name, "retired.yaml", message)


def test_removing_one_of_two_entries_is_an_error_for_that_entry() -> None:
    assert _judge(_text(_row("alpha")), BOTH) == [_removed("beta")]


def test_an_emptied_head_list_reports_every_base_entry() -> None:
    assert _judge(_text(), BOTH) == [_removed("alpha"), _removed("beta")]


def test_a_deleted_retired_file_reports_every_base_entry(tmp_path: Path) -> None:
    head = snapshot.read_retired_file(tmp_path, max_bytes=MAX_BYTES)
    assert head == RetiredLoad((), None)
    assert _facts(_run(head, BOTH)) == [_removed("alpha"), _removed("beta")]


@pytest.mark.parametrize(
    "edited",
    [
        _row("alpha", retired_at="2026-12-21"),
        _row("alpha", reason="Rewritten."),
        _row("alpha", replaced_by="gamma"),
    ],
    ids=["retired_at", "reason", "replaced_by"],
)
def test_a_changed_entry_is_an_error(edited: str) -> None:
    assert _judge(_text(edited, _row("beta")), BOTH) == [_changed("alpha")]


def test_a_name_that_changes_only_its_case_is_a_changed_entry() -> None:
    # parse_retired refuses upper case, so this head list is built directly.
    (entry,) = parse_retired(_text(_row("alpha")))
    head = RetiredLoad((dataclasses.replace(entry, name="Alpha"),), None)
    assert _facts(_run(head, _text(_row("alpha")))) == [_changed("alpha")]


def test_reordering_the_entries_is_not_a_change() -> None:
    assert _judge(_text(_row("beta"), _row("alpha")), BOTH) == []


def test_two_removed_entries_give_two_findings() -> None:
    base = _text(_row("alpha"), _row("beta"), _row("gamma"))
    assert _judge(_text(_row("beta")), base) == [_removed("alpha"), _removed("gamma")]


def test_a_renamed_entry_is_a_removed_one_and_an_unexplained_new_one() -> None:
    found = _judge(_text(_row("delta")), _text(_row("alpha")))
    assert [item[2] for item in found] == ["delta", "alpha"]
    assert found[1] == _removed("alpha")


def test_a_base_list_that_does_not_parse_gives_exactly_one_warning() -> None:
    expected = [("MK-023", "warn", None, "retired.yaml", UNCHECKED)]
    assert _judge(_text(), BROKEN) == expected


def test_a_head_list_that_does_not_parse_stays_the_only_finding() -> None:
    for base in (BOTH, BROKEN):
        found = _run(snapshot.load_retired(BROKEN), base)
        assert [(item.severity, item.plugin, item.path) for item in found] == [
            ("error", None, "retired.yaml")
        ]


def test_with_no_base_no_entry_is_compared() -> None:
    assert _judge(_text(), None) == []
