"""Fail a test instead of hanging it: a named pipe must never block the code under test."""

import signal
from collections.abc import Iterator
from contextlib import contextmanager


class Hung(Exception):
    """Not an OSError on purpose: the code under test catches OSError and would hide it."""


@contextmanager
def within(seconds: int) -> Iterator[None]:
    def too_slow(signum: int, frame: object) -> None:
        raise Hung(f"still running after {seconds} s")

    previous = signal.signal(signal.SIGALRM, too_slow)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
