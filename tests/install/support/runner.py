"""FakeRunner: records argv, cwd and env of every would-be child process, returns scripted
results, and starts nothing. Unscripted calls fail loudly (the real Runner is step 11)."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True, slots=True)
class RunCall:
    argv: tuple[str, ...]
    cwd: Path | None
    env: Mapping[str, str] | None = field(repr=False)  # values may be secrets: never printed

    @property
    def env_keys(self) -> tuple[str, ...]:
        return tuple(sorted(self.env)) if self.env is not None else ()


@dataclass(frozen=True, slots=True)
class RunResult:
    returncode: int = 0
    stdout: str = ""
    stderr: str = ""


class FakeRunner:
    """`script` pairs an argv prefix with the result of any call that starts with it."""

    def __init__(self, script: Sequence[tuple[tuple[str, ...], RunResult]] = ()) -> None:
        self._script = tuple(script)
        self._calls: list[RunCall] = []

    @property
    def calls(self) -> tuple[RunCall, ...]:
        return tuple(self._calls)

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> RunResult:
        call = RunCall(tuple(argv), cwd, None if env is None else dict(env))
        self._calls.append(call)
        for prefix, result in self._script:
            if call.argv[: len(prefix)] == prefix:
                return result
        raise AssertionError(f"unscripted command: {call.argv}")
