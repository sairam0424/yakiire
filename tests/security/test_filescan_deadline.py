"""The time budget in the runner of one file (S12 5.2 step 10 and D-S12-7).

The deadline is asked before every regex call, every window, every whole-text pass and every
rule. When it is spent the run stops, keeps what it found so far and says `time_budget`; it never
raises. The tests do not sleep: a clock that reads "far past the budget" from its (k+1)th read on
is made to run out at each check of a run in turn.
"""

from tests.security.rule_helpers import make_ctx, make_view
from tests.security.scan_helpers import CountingClock, ExpiringClock, everything_skill
from yakiire.security.filescan import REASON_TIME_BUDGET, FileScan, scan_view
from yakiire.security.rules.view import FileView

SKILL = "SKILL.md"


def skill_view() -> FileView:
    return make_view(everything_skill(), SKILL)


def full_run() -> tuple[FileScan, int]:
    clock = CountingClock()
    return scan_view(skill_view(), make_ctx(clock=clock)), clock.reads


def test_a_run_with_time_to_spare_has_no_reason() -> None:
    found, _ = full_run()
    assert found.reasons == ()
    assert not found.expired


def test_the_run_of_the_sweep_uses_every_pass_and_asks_the_clock_often() -> None:
    found, reads = full_run()
    assert reads > 60
    ids = {each.rule_id for each in found.findings}
    assert {"SCAN-DYN-001", "SCAN-INJ-002", "SCAN-INJ-006", "SCAN-PERM-002"} <= ids
    assert any(each.note == "decoded" for each in found.findings)
    assert any(each.executable and each.surface == "code" for each in found.findings)


def test_the_budget_can_run_out_at_each_check_and_the_run_still_returns() -> None:
    complete, reads = full_run()
    for allowed in range(1, reads + 2):
        found = scan_view(skill_view(), make_ctx(clock=ExpiringClock(allowed)))
        assert found.expired == (allowed < reads), allowed
        assert (REASON_TIME_BUDGET in found.reasons) == found.expired
        if not found.expired:
            assert found == complete


def test_what_was_found_before_the_budget_ran_out_is_a_prefix_of_the_whole() -> None:
    complete, reads = full_run()
    earlier = 0
    for allowed in range(1, reads):
        found = scan_view(skill_view(), make_ctx(clock=ExpiringClock(allowed)))
        assert found.findings == complete.findings[: len(found.findings)], allowed
        assert len(found.findings) >= earlier, allowed
        earlier = len(found.findings)


def test_a_budget_that_is_spent_before_the_first_rule_finds_nothing() -> None:
    found = scan_view(skill_view(), make_ctx(clock=ExpiringClock(1)))
    assert found == FileScan((), (), (), (REASON_TIME_BUDGET,))


def test_the_reason_is_not_repeated_whatever_the_number_of_checks_that_fail() -> None:
    found = scan_view(skill_view(), make_ctx(clock=ExpiringClock(40)))
    assert found.reasons == (REASON_TIME_BUDGET,)


def test_an_expired_run_over_a_blank_file_has_the_reason_too() -> None:
    found = scan_view(make_view("\n", SKILL), make_ctx(clock=ExpiringClock(1)))
    assert found.reasons == (REASON_TIME_BUDGET,)
    assert found.findings == ()
