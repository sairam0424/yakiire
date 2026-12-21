"""The fake checks and the lock probe that the engine tests rely on.

Mutation check: a `FakeCheck` that drops its findings, ignores `raises` or `sleep_s`, or a probe
that cannot see two threads at once turns the tests named after each of them red; the last one
matters most, because a probe that always reports one thread would let an engine without its
shared lock pass.
"""

import threading
import time
from collections.abc import Sequence
from typing import Final

import pytest

from tests.market.support import fakechecks, fixtures
from yakiire.market import ci_model, report
from yakiire.market.report import CheckFinding

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

THREADS: Final = 4
SLEEP_S: Final = 0.05
JOIN_TIMEOUT_S: Final = 30.0


def _one(check_id: str) -> CheckFinding:
    return report.finding(check_id, "warn", "careful", plugin="alpha")


def test_a_fake_check_returns_the_findings_it_was_given() -> None:
    item = _one("MK-004")
    check = fakechecks.FakeCheck("MK-004", [item])
    assert check.run(fakechecks.make_context()) == (item,)
    assert (check.id, check.name) == ("MK-004", "fake MK-004")


def test_a_fake_check_with_no_findings_returns_nothing() -> None:
    assert fakechecks.FakeCheck("MK-004").run(fakechecks.make_context()) == ()


def test_a_fake_check_satisfies_the_check_protocol() -> None:
    assert isinstance(fakechecks.FakeCheck("MK-004"), ci_model.Check)
    assert isinstance(fakechecks.ProbeCheck("MK-005"), ci_model.Check)


def test_a_fake_check_raises_what_it_was_told_to_raise() -> None:
    boom = RuntimeError("boom")
    check = fakechecks.FakeCheck("MK-004", [_one("MK-004")], raises=boom)
    with pytest.raises(RuntimeError) as caught:
        check.run(fakechecks.make_context())
    assert caught.value is boom


def test_a_fake_check_sleeps_before_it_answers() -> None:
    check = fakechecks.FakeCheck("MK-004", sleep_s=SLEEP_S)
    started = time.monotonic()
    check.run(fakechecks.make_context())
    assert time.monotonic() - started >= SLEEP_S * 0.9


def test_a_fake_check_records_the_context_and_the_thread_of_each_run() -> None:
    ctx = fakechecks.make_context()
    check = fakechecks.FakeCheck("MK-004")
    check.run(ctx)
    check.run(ctx)
    assert check.contexts == [ctx, ctx]
    assert check.threads == [threading.current_thread().name] * 2


def test_the_bare_context_takes_replacements_for_its_fields() -> None:
    ctx = fakechecks.make_context(event=ci_model.CiEvent.LOCAL, base="origin/main")
    assert (ctx.event, ctx.base, ctx.plugins) == (ci_model.CiEvent.LOCAL, "origin/main", ())


def _run_threads(checks: Sequence[fakechecks.ProbeCheck], ctx: ci_model.CheckContext) -> None:
    start = threading.Barrier(len(checks))

    def work(check: fakechecks.ProbeCheck) -> None:
        start.wait(timeout=JOIN_TIMEOUT_S)
        check.run(ctx)

    workers = [threading.Thread(target=work, args=(check,)) for check in checks]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=JOIN_TIMEOUT_S)


def test_the_probe_sees_one_thread_when_one_thread_calls_the_ports() -> None:
    probe = fakechecks.LockProbe()
    ctx = fakechecks.make_context(ports=fakechecks.probe_ports(probe))
    fakechecks.ProbeCheck("MK-005", rounds=2).run(ctx)
    assert probe.max_inside == 1
    assert [port for port, _ in probe.visits] == [
        "hasher",
        "inspector.inspect",
        "inspector.lint",
        "scanner",
    ] * 2


def test_the_probe_sees_threads_overlap_when_nothing_serialises_the_calls() -> None:
    probe = fakechecks.LockProbe()
    ctx = fakechecks.make_context(ports=fakechecks.probe_ports(probe))
    _run_threads([fakechecks.ProbeCheck(f"MK-00{n}") for n in range(THREADS)], ctx)
    assert probe.max_inside > 1
    assert len({thread for _, thread in probe.visits}) == THREADS


def test_the_probe_sees_one_thread_at_a_time_behind_a_lock_of_the_caller() -> None:
    probe = fakechecks.LockProbe()
    ctx = fakechecks.make_context(ports=fakechecks.probe_ports(probe))
    lock = threading.Lock()

    class Guarded:
        def __init__(self, check: fakechecks.ProbeCheck) -> None:
            self._check = check

        def run(self, run_ctx: ci_model.CheckContext) -> None:
            with lock:
                self._check.run(run_ctx)

    start = threading.Barrier(THREADS)

    def work(guarded: Guarded) -> None:
        start.wait(timeout=JOIN_TIMEOUT_S)
        guarded.run(ctx)

    workers = [
        threading.Thread(target=work, args=(Guarded(fakechecks.ProbeCheck(f"MK-00{n}")),))
        for n in range(THREADS)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=JOIN_TIMEOUT_S)
    assert probe.max_inside == 1
    assert len(probe.visits) == THREADS * 4
