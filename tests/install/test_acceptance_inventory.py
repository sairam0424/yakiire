"""The acceptance inventory: data-driven, green at the seam tag.

Each lane module under `acceptance/` exports OWNED (AT part -> owning S03 plan step) and PENDING
(parts whose step has not landed); `deferred.py` exports DEFERRED (part -> reason) and
REQUIRES_CLAUDE. A part is `NN` or `NN/qualifier` for AT-S03-NN; its tests are named
`test_at_s03_NN_...` or `test_at_s03_NN_<qualifier>_...`. The tests are found by reading the
source (not by the session), so running this file alone gives the same answer.
"""

import ast
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

import pytest

from tests.install.acceptance import adapters, deferred, pure, sync, write
from tests.install.support import fixtures

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

TESTS_ROOT: Final = Path(__file__).resolve().parent
ARMS_TESTS_ROOT: Final = TESTS_ROOT.parent / "core"
AT_NUMBERS: Final = tuple(range(1, 35))
STEPS: Final = tuple(range(1, 22))
PART_RE: Final = re.compile(r"^(\d{2})(?:/([A-Za-z0-9-]+))?$")
TEST_RE: Final = re.compile(r"^test_at_s03_(\d{2})_")
CLAUDE_MARKER: Final = "requires_claude"


@dataclass(frozen=True, slots=True)
class Manifest:
    owned: Mapping[str, int]
    pending: frozenset[str]


@dataclass(frozen=True, slots=True)
class FoundTest:
    name: str
    markers: frozenset[str]


MANIFESTS: Final = {
    "write": Manifest(write.OWNED, write.PENDING),
    "pure": Manifest(pure.OWNED, pure.PENDING),
    "adapters": Manifest(adapters.OWNED, adapters.PENDING),
    "sync": Manifest(sync.OWNED, sync.PENDING),
}


def prefix_for(part: str) -> str:
    match = PART_RE.match(part)
    assert match, f"{part!r} is not an AT part"
    number, qualifier = match.groups()
    if qualifier is None:
        return f"test_at_s03_{number}_"
    return f"test_at_s03_{number}_{re.sub('[^a-z0-9]+', '_', qualifier.lower())}_"


def _marker_names(nodes: Sequence[ast.expr]) -> set[str]:
    names: set[str] = set()
    for node in nodes:
        target = node.func if isinstance(node, ast.Call) else node
        if (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Attribute)
            and target.value.attr == "mark"
        ):
            names.add(target.attr)
    return names


def scan_source(source: str) -> tuple[FoundTest, ...]:
    """The test functions of one module and the marker names each carries."""
    tree = ast.parse(source)
    module_markers: set[str] = set()
    for statement in tree.body:
        if isinstance(statement, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "pytestmark" for t in statement.targets
        ):
            value = statement.value
            module_markers |= _marker_names(value.elts if isinstance(value, ast.List) else [value])
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name.startswith(
            "test"
        ):
            markers = module_markers | _marker_names(node.decorator_list)
            found.append(FoundTest(node.name, frozenset(markers)))
    return tuple(found)


def scan_tests(root: Path = TESTS_ROOT) -> tuple[FoundTest, ...]:
    paths = sorted(root.rglob("test_*.py"))
    if root == TESTS_ROOT:  # the AT-S03-30 and 31/parse tests sit beside core.arms (step 4)
        paths += sorted(ARMS_TESTS_ROOT.glob("test_arms*.py"))
    found: list[FoundTest] = []
    for path in paths:
        found.extend(scan_source(path.read_text()))
    return tuple(found)


def problems(
    manifests: Mapping[str, Manifest],
    deferred_parts: Mapping[str, str],
    requires_claude: frozenset[str],
    tests: Sequence[FoundTest],
    at_numbers: Sequence[int] = AT_NUMBERS,
) -> list[str]:
    """Every way the inventory is wrong, as short sentences (empty when it is right)."""
    found: list[str] = []
    if not tests:
        found.append("no test was collected")
    counts = Counter(part for m in manifests.values() for part in m.owned)
    owned = set(counts)
    found += [f"part {part} is owned {n} times" for part, n in sorted(counts.items()) if n > 1]
    for part in sorted(owned):
        match = PART_RE.match(part)
        if match is None or int(match.group(1)) not in at_numbers:
            found.append(f"part {part} is not a part of an AT in range")
    covered = {int(m.group(1)) for part in owned if (m := PART_RE.match(part))}
    found += [f"AT-S03-{n:02d} has no owned part" for n in at_numbers if n not in covered]
    for lane, manifest in manifests.items():
        found += [
            f"{lane}: step {s} of {p} is not an S03 step"
            for p, s in manifest.owned.items()
            if s not in STEPS
        ]
        found += [
            f"{lane}: pending {p} is not owned there"
            for p in sorted(manifest.pending - set(manifest.owned))
        ]
    pending = {part for m in manifests.values() for part in m.pending}
    found += [f"deferred {p} is not owned" for p in sorted(set(deferred_parts) - owned)]
    found += [f"{p} is both pending and deferred" for p in sorted(pending & set(deferred_parts))]
    found += [
        f"deferred {p} has no reason"
        for p, why in sorted(deferred_parts.items())
        if not why.strip()
    ]
    found += [f"requires_claude {p} is not owned" for p in sorted(requires_claude - owned)]
    names = [test.name for test in tests]
    for part in sorted(owned):
        prefix = prefix_for(part)
        matching = [test for test in tests if test.name.startswith(prefix)]
        if part in pending and matching:
            found.append(f"part {part} is pending but has test {matching[0].name} (stale entry)")
        if part in deferred_parts and matching:
            found.append(f"part {part} is deferred but has test {matching[0].name}")
        if part not in pending and part not in deferred_parts and not matching:
            found.append(f"part {part} landed but no test starts with {prefix}")
        if part in requires_claude:
            found += [
                f"{t.name} needs the {CLAUDE_MARKER} marker"
                for t in matching
                if CLAUDE_MARKER not in t.markers
            ]
    prefixes = tuple(prefix_for(part) for part in owned)
    found += [
        f"{n} belongs to no owned part"
        for n in names
        if TEST_RE.match(n) and not n.startswith(prefixes)
    ]
    return found


def real_problems() -> list[str]:
    return problems(MANIFESTS, deferred.DEFERRED, deferred.REQUIRES_CLAUDE, scan_tests())


# --- the 18 known unknowns of the spec table (K-S03-1 .. 18) ------------------------------------

K_NUMBERS: Final = tuple(range(1, 19))
K_RE: Final = re.compile(r"^K-S03-(\d{1,2})$")
K_TEST_RE: Final = re.compile(r"^test_k_s03_(\d{2})_")


@dataclass(frozen=True, slots=True)
class KTable:
    owned: Mapping[str, int]  # K item -> the S03 step whose test answers it
    pending: frozenset[str]
    open_items: Mapping[str, str]  # K item -> why wave 2 leaves it open
    owner_items: Mapping[str, str]  # K item -> what the owner decides
    requires_claude: frozenset[str]


def k_prefix(item: str) -> str | None:
    match = K_RE.match(item)
    return None if match is None else f"test_k_s03_{int(match.group(1)):02d}_"


def k_problems(
    table: KTable, tests: Sequence[FoundTest], numbers: Sequence[int] = K_NUMBERS
) -> list[str]:
    """Every way the K-S03 tracking is wrong, as short sentences (empty when it is right)."""
    found: list[str] = []
    tracked = [*table.owned, *table.open_items, *table.owner_items]
    counts = Counter(tracked)
    found += [f"{item} is tracked {n} times" for item, n in sorted(counts.items()) if n > 1]
    found += [
        f"{item} is not a K-S03 item in range"
        for item in sorted(counts)
        if (match := K_RE.match(item)) is None or int(match.group(1)) not in numbers
    ]
    covered = {int(m.group(1)) for item in counts if (m := K_RE.match(item))}
    found += [f"K-S03-{n} is not tracked" for n in numbers if n not in covered]
    found += [
        f"{item}: step {step} is not an S03 step"
        for item, step in table.owned.items()
        if step not in STEPS
    ]
    found += [
        f"pending {i} is not an owned K item" for i in sorted(table.pending - set(table.owned))
    ]
    for kind, reasons in (("open", table.open_items), ("owner", table.owner_items)):
        found += [
            f"{kind} item {i} has no reason"
            for i, why in sorted(reasons.items())
            if not why.strip()
        ]
    found += [
        f"requires_claude {i} is not an owned K item"
        for i in sorted(table.requires_claude - set(table.owned))
    ]
    for item in sorted(counts):
        prefix = k_prefix(item)
        if prefix is None:
            continue
        matching = [test for test in tests if test.name.startswith(prefix)]
        if item not in table.owned and matching:
            found.append(f"{item} is an open or owner item but has test {matching[0].name}")
        if item in table.owned and item in table.pending and matching:
            found.append(f"{item} is pending but has test {matching[0].name} (stale entry)")
        if item in table.owned and item not in table.pending and not matching:
            found.append(f"{item} landed but no test starts with {prefix}")
        if item in table.requires_claude:
            found += [
                f"{t.name} needs the {CLAUDE_MARKER} marker"
                for t in matching
                if CLAUDE_MARKER not in t.markers
            ]
    prefixes = tuple(p for item in table.owned if (p := k_prefix(item)) is not None)
    found += [
        f"{t.name} belongs to no owned K item"
        for t in tests
        if K_TEST_RE.match(t.name) and not t.name.startswith(prefixes)
    ]
    return found


K_TABLE: Final = KTable(
    write.K_OWNED,
    write.K_PENDING,
    deferred.K_OPEN,
    deferred.K_OWNER,
    deferred.K_REQUIRES_CLAUDE,
)


def test_the_inventory_is_consistent_with_the_tests_on_disk() -> None:
    assert real_problems() == []


def test_the_session_collected_something(request: pytest.FixtureRequest) -> None:
    assert request.session.testscollected > 0
    assert len(scan_tests()) >= 50


def at_number(part: str) -> int:
    match = PART_RE.match(part)
    assert match is not None
    return int(match.group(1))


def test_the_owned_parts_cover_at_s03_01_to_34_exactly_once() -> None:
    every = [part for manifest in MANIFESTS.values() for part in manifest.owned]
    assert len(every) == len(set(every))
    assert {at_number(part) for part in every} == set(AT_NUMBERS)


SEAM_PARTS: Final = frozenset({"01", "02", "03", "04"})
STEP_6_PARTS: Final = frozenset({"14/refusals", "16"})
STEP_9_PARTS: Final = frozenset({"33"})
STEP_11_PARTS: Final = frozenset({"21"})
STEP_12_PARTS: Final = frozenset({"22"})
LANDED_PARTS: Final = SEAM_PARTS | STEP_6_PARTS | STEP_9_PARTS | STEP_11_PARTS | STEP_12_PARTS
"""The parts whose step has landed: the seam, from fine step 6 (skill store A) 14/refusals and 16,
from fine step 9 (skill store D) 33, from fine step 11 (adapters) 21, and from fine step 12
(Codex and OpenCode adapters) 22. A lane that lands a step adds its parts here in the same
commit, so the set stays exact."""
BUILD_RISK_PARTS: Final = frozenset(
    {"14/BAN-10", "19/in-memory-server", "20/real-socket", "26/wire-header", "32"}
)


def test_nothing_is_deferred_without_an_owner_decision() -> None:
    assert set(deferred.DEFERRED) == {
        "14/BAN-10",
        "19/in-memory-server",
        "20/real-socket",
        "26/wire-header",
        "32",
    }


def test_only_the_landed_parts_are_not_pending() -> None:
    every = {part for manifest in MANIFESTS.values() for part in manifest.owned}
    pending = {part for manifest in MANIFESTS.values() for part in manifest.pending}
    # The write lane keeps its landed parts as LANDED_PARTS in this file; the other lanes list
    # theirs as LANDED in their own manifest. The check stays an EQUALITY over the union of both.
    landed: frozenset[str] = frozenset().union(
        *(getattr(lane, "LANDED", frozenset()) for lane in (write, pure, adapters, sync))
    )
    assert every - pending - set(deferred.DEFERRED) == LANDED_PARTS | landed
    assert not pending


def test_every_build_risk_is_a_deferred_part_with_a_reason() -> None:
    assert set(deferred.BUILD_RISKS) == BUILD_RISK_PARTS
    assert set(deferred.BUILD_RISKS) == set(deferred.DEFERRED)
    assert all(reason.strip() for reason in deferred.BUILD_RISKS.values())
    assert all(reason.strip() for reason in deferred.DEFERRED.values())


def test_the_seam_parts_are_the_ones_with_tests_and_nothing_else_is_both_pending_and_tested() -> (
    None
):
    tested = {t.name for t in scan_tests() if TEST_RE.match(t.name)}
    for manifest in MANIFESTS.values():
        for part in manifest.pending:
            assert not any(name.startswith(prefix_for(part)) for name in tested), part


def test_the_k_s03_tracking_is_consistent_with_the_tests_on_disk() -> None:
    assert k_problems(K_TABLE, scan_tests()) == []


def test_the_18_k_s03_items_are_each_tracked_exactly_once() -> None:
    every = [*write.K_OWNED, *deferred.K_OPEN, *deferred.K_OWNER]
    assert len(every) == len(set(every))
    assert set(every) == {f"K-S03-{n}" for n in K_NUMBERS}


def test_the_real_claude_probes_are_k_s03_1_and_2_owned_with_at_s03_21() -> None:
    assert {"K-S03-1", "K-S03-2"} == deferred.K_REQUIRES_CLAUDE
    assert write.K_OWNED["K-S03-1"] == write.K_OWNED["K-S03-2"] == write.OWNED["21"]
    assert write.OWNED["21"] == 11
    assert "21" in deferred.REQUIRES_CLAUDE


def test_the_swap_seam_item_k_s03_11_belongs_to_step_7() -> None:
    assert write.K_OWNED["K-S03-11"] == 7


K_LANDED_ITEMS: Final = frozenset({"K-S03-1", "K-S03-2", "K-S03-11"})
"""The K items whose test has landed: the two free real-claude probes of fine step 11."""


def test_only_the_landed_k_items_are_not_pending_and_only_they_have_tests() -> None:
    assert frozenset(write.K_OWNED) - write.K_PENDING == K_LANDED_ITEMS
    named = {t.name for t in scan_tests() if K_TEST_RE.match(t.name)}
    assert named
    assert all(
        name.startswith(("test_k_s03_01_", "test_k_s03_02_", "test_k_s03_11_")) for name in named
    )


# --- the checker on small worlds (so a blind checker cannot pass) ------------------------------

SEAM = FoundTest("test_at_s03_01_a", frozenset())
BASE = {"a": Manifest({"01": 1, "02/x": 2}, frozenset({"02/x"}))}


def check(
    manifests: Mapping[str, Manifest] = BASE,
    deferred_parts: Mapping[str, str] | None = None,
    requires_claude: frozenset[str] = frozenset(),
    tests: Sequence[FoundTest] = (SEAM,),
    at_numbers: Sequence[int] = (1, 2),
) -> list[str]:
    return problems(manifests, deferred_parts or {}, requires_claude, tests, at_numbers)


def test_the_base_world_is_clean() -> None:
    assert check() == []


CASES: Final[dict[str, tuple[Callable[[], list[str]], str]]] = {
    "zero collected": (lambda: check(tests=()), "no test was collected"),
    "owned twice": (
        lambda: check(manifests={**BASE, "b": Manifest({"01": 3}, frozenset())}),
        "01 is owned 2 times",
    ),
    "missing at": (lambda: check(at_numbers=(1, 2, 3)), "AT-S03-03 has no owned part"),
    "stale pending": (
        lambda: check(tests=(SEAM, FoundTest("test_at_s03_02_x_foo", frozenset()))),
        "stale entry",
    ),
    "landed without test": (
        lambda: check(tests=(FoundTest("test_other", frozenset()),)),
        "landed but no test",
    ),
    "pending not owned": (
        lambda: check(manifests={"a": Manifest({"01": 1, "02/x": 2}, frozenset({"02/x", "09"}))}),
        "pending 09 is not owned there",
    ),
    "deferred with test": (lambda: check(deferred_parts={"01": "later"}), "deferred but has test"),
    "deferred without reason": (lambda: check(deferred_parts={"02/x": " "}), "has no reason"),
    "pending and deferred": (
        lambda: check(deferred_parts={"02/x": "later"}),
        "both pending and deferred",
    ),
    "deferred not owned": (
        lambda: check(deferred_parts={"09": "later"}),
        "deferred 09 is not owned",
    ),
    "claude without marker": (
        lambda: check(requires_claude=frozenset({"01"})),
        "needs the requires_claude marker",
    ),
    "claude not owned": (
        lambda: check(requires_claude=frozenset({"09"})),
        "requires_claude 09 is not owned",
    ),
    "orphan test": (
        lambda: check(tests=(SEAM, FoundTest("test_at_s03_05_zzz", frozenset()))),
        "belongs to no owned part",
    ),
    "bad step": (
        lambda: check(manifests={"a": Manifest({"01": 99, "02/x": 2}, frozenset({"02/x"}))}),
        "not an S03 step",
    ),
    "part out of range": (
        lambda: check(
            manifests={"a": Manifest({"01": 1, "02/x": 2, "77": 3}, frozenset({"02/x", "77"}))}
        ),
        "not a part of an AT in range",
    ),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_checker_reports_each_kind_of_mistake(name: str) -> None:
    run, expected = CASES[name]
    assert any(expected in line for line in run())


KBASE: Final = KTable(
    owned={"K-S03-1": 11, "K-S03-2": 7},
    pending=frozenset({"K-S03-2"}),
    open_items={"K-S03-3": "needs a Cursor run"},
    owner_items={},
    requires_claude=frozenset({"K-S03-1"}),
)
K_LANDED: Final = FoundTest("test_k_s03_01_probe", frozenset({CLAUDE_MARKER}))


def kcheck(
    table: KTable = KBASE,
    tests: Sequence[FoundTest] = (K_LANDED,),
    numbers: Sequence[int] = (1, 2, 3),
) -> list[str]:
    return k_problems(table, tests, numbers)


def test_the_base_k_world_is_clean() -> None:
    assert kcheck() == []


K_CASES: Final[dict[str, tuple[Callable[[], list[str]], str]]] = {
    "not tracked": (lambda: kcheck(numbers=(1, 2, 3, 4)), "K-S03-4 is not tracked"),
    "tracked twice": (
        lambda: kcheck(replace(KBASE, open_items={"K-S03-1": "x", "K-S03-3": "y"})),
        "K-S03-1 is tracked 2 times",
    ),
    "out of range": (
        lambda: kcheck(replace(KBASE, owner_items={"K-S03-9": "owner"})),
        "K-S03-9 is not a K-S03 item in range",
    ),
    "malformed id": (
        lambda: kcheck(replace(KBASE, owner_items={"K-S03-x": "owner"})),
        "K-S03-x is not a K-S03 item in range",
    ),
    "bad step": (
        lambda: kcheck(replace(KBASE, owned={"K-S03-1": 99, "K-S03-2": 7})),
        "step 99 is not an S03 step",
    ),
    "pending not owned": (
        lambda: kcheck(replace(KBASE, pending=frozenset({"K-S03-2", "K-S03-3"}))),
        "pending K-S03-3 is not an owned K item",
    ),
    "open without reason": (
        lambda: kcheck(replace(KBASE, open_items={"K-S03-3": " "})),
        "open item K-S03-3 has no reason",
    ),
    "owner without reason": (
        lambda: kcheck(replace(KBASE, open_items={}, owner_items={"K-S03-3": ""})),
        "owner item K-S03-3 has no reason",
    ),
    "claude not owned": (
        lambda: kcheck(replace(KBASE, requires_claude=frozenset({"K-S03-1", "K-S03-3"}))),
        "requires_claude K-S03-3 is not an owned K item",
    ),
    "stale pending": (
        lambda: kcheck(tests=(K_LANDED, FoundTest("test_k_s03_02_x", frozenset()))),
        "stale entry",
    ),
    "landed without test": (lambda: kcheck(tests=()), "K-S03-1 landed but no test starts with"),
    "claude without marker": (
        lambda: kcheck(tests=(FoundTest("test_k_s03_01_probe", frozenset()),)),
        "needs the requires_claude marker",
    ),
    "open item with a test": (
        lambda: kcheck(tests=(K_LANDED, FoundTest("test_k_s03_03_x", frozenset()))),
        "is an open or owner item but has test",
    ),
    "orphan test": (
        lambda: kcheck(tests=(K_LANDED, FoundTest("test_k_s03_07_x", frozenset()))),
        "belongs to no owned K item",
    ),
}


@pytest.mark.parametrize("name", sorted(K_CASES))
def test_the_k_checker_reports_each_kind_of_mistake(name: str) -> None:
    run, expected = K_CASES[name]
    assert any(expected in line for line in run())
