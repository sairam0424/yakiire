"""`yakiire doctor`: the runner that gathers the checks of the modules into one report.

CLI.md section 13 gives the command two sentences: `doctor [--module NAME...] [--json]` runs every
module's doctor contribution, the modules are install, telemetry, gateway, papercut and scan, and
the exit code is 0 when all pass, 1 when any check fails and 2 for usage. Everything else here is a
designer proposal (OD14), and the CHANGELOG says so: the status words, the module `core`, the line
for a module that is listed and not built, the refusal of an explicit request for such a module,
and the text and the JSON report `yakiire.doctor-report/1`.

This module holds the words, the registry, the runner and the two renderers, and no check of its
own; the checks of `core` are in `doctor_core`, and a later module adds its entry to `REGISTRY`.

    pass  the check ran and found nothing wrong
    warn  something is off but nothing is broken: counted, exit code 0, never counted as pass
    fail  something is broken: exit code 1
    skip  nothing to check (no file yet) or not built: counted, exit code 0, never counted as pass

The registry is a fixed table of `package.module:function` targets, imported only when the module
runs (as `core.lint` does), so `import yakiire.core.doctor` loads no contributor. A contributor
takes a `DoctorContext` and returns `Outcome` values; the runner puts the module name on them. A
contributor that raises, or returns something else, or cannot be imported, becomes ONE `fail` result
that shows only the exception's type: the text of an exception can hold a path or a secret
(IC-09: `error: internal error (TypeName)`), so it is never shown, and the other modules still
run. An interrupt (Ctrl-C) is not turned into a result.

A module that is listed in `UNBUILT_MODULES` gives one `skip <module>: not built in this version`
line in a plain run, so a green run cannot be read as "everything is fine", and an explicit request
for it is refused (exit code 2). The same holds for a name that is unknown. Standard library plus
the three core leaves it names; nothing here opens a database or a file.
"""

import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from importlib import import_module
from pathlib import Path
from types import MappingProxyType
from typing import ClassVar, Final

from yakiire.core.errors import YakiireError
from yakiire.core.exitcodes import ExitCode, group_exit_code
from yakiire.core.terminal import printable

REPORT_SCHEMA: Final = "yakiire.doctor-report/1"
NOT_BUILT_MESSAGE: Final = "not built in this version"
HINT_PREFIX: Final = "  hint: "
SUMMARY_PREFIX: Final = "doctor: "
NO_MODULE_WORD: Final = "none"

# The module -> "package.module:function" of each module that has checks. CLI.md section 13 lists
# the modules that are not built yet in `UNBUILT_MODULES`; building one moves its name here.
REGISTRY: Final[Mapping[str, str]] = MappingProxyType(
    {
        "core": "yakiire.core.doctor_core:run_checks",
        "install": "yakiire.install.cli_doctor:run_checks",
        "telemetry": "yakiire.telemetry.doctor_checks:run_checks",
    }
)
UNBUILT_MODULES: Final = ("gateway", "papercut", "scan")


class Status(StrEnum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    SKIP = "skip"


class ModuleRequestError(YakiireError):
    """`--module` named a module that is unknown or not built: a usage error, exit code 2."""

    exit_code: ClassVar[int] = ExitCode.USAGE


@dataclass(frozen=True, slots=True)
class DoctorContext:
    """What a contributor is told: the state folder of `--home` (None: work it out from the
    environment) and the environment to work it out from (None: the real one)."""

    home: Path | None = None
    environ: Mapping[str, str] | None = None


@dataclass(frozen=True, slots=True)
class Outcome:
    """One check of a module as the contributor reports it: `check` is its short id (`home`)."""

    check: str
    status: Status
    message: str
    hint: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.check, str) or not isinstance(self.message, str):
            raise TypeError("the check id and the message must be text")
        if not self.check:
            raise ValueError("the check id must not be empty")
        if not isinstance(self.status, Status):
            raise TypeError("the status must be a Status")
        if self.hint is not None and not isinstance(self.hint, str):
            raise TypeError("the hint must be text or None")


@dataclass(frozen=True, slots=True)
class CheckResult:
    """A line of the report. `check` is None for a result about the module as a whole: it is not
    built, or its contributor failed."""

    module: str
    check: str | None
    status: Status
    message: str
    hint: str | None = None


@dataclass(frozen=True, slots=True)
class DoctorReport:
    """The results in the order the runner sorted them."""

    results: tuple[CheckResult, ...]

    @property
    def counts(self) -> Mapping[Status, int]:
        """How many results have each status, in the order of the words."""
        return MappingProxyType(
            {status: sum(1 for item in self.results if item.status is status) for status in Status}
        )

    @property
    def exit_code(self) -> ExitCode:
        """1 if any check failed, else 0. A `warn` or a `skip` does not change it."""
        return group_exit_code(negative=self.counts[Status.FAIL] > 0, partial=False)


type Contributor = Callable[[DoctorContext], Iterable[Outcome]]


def run_doctor(
    modules: Sequence[str] = (),
    *,
    context: DoctorContext | None = None,
    registry: Mapping[str, str] = REGISTRY,
    unbuilt: Sequence[str] = UNBUILT_MODULES,
) -> DoctorReport:
    """Run the modules and report. With no `modules` every built module runs and each module in
    `unbuilt` is a `skip`; with names, only those run and no `skip` is added. Raises
    `ModuleRequestError` before anything runs if a name is unknown or not built."""
    asked = _chosen(modules, registry, unbuilt) if modules else tuple(sorted(registry))
    shared = DoctorContext() if context is None else context
    results = [item for name in asked for item in _run_module(name, registry[name], shared)]
    if not modules:
        results.extend(_not_built(name) for name in unbuilt if name not in registry)
    return DoctorReport(tuple(sorted(results, key=_order)))


def _chosen(
    modules: Sequence[str], registry: Mapping[str, str], unbuilt: Sequence[str]
) -> tuple[str, ...]:
    for name in modules:
        if name in registry:
            continue
        shown = printable(name)
        if name in unbuilt:
            raise ModuleRequestError(f"module '{shown}' is {NOT_BUILT_MESSAGE}")
        choices = ", ".join(sorted(registry)) or NO_MODULE_WORD
        raise ModuleRequestError(f"unknown module '{shown}' (choose from: {choices})")
    return tuple(sorted(set(modules)))


def _run_module(name: str, target: str, context: DoctorContext) -> tuple[CheckResult, ...]:
    """The results of one module: its own, or a single `fail` that shows only the exception type."""
    try:
        outcomes = tuple(_resolve(target)(context))
        return tuple(_stamped(name, outcome) for outcome in outcomes)
    except Exception as error:
        message = f"internal error ({type(error).__name__})"
        return (CheckResult(name, None, Status.FAIL, message),)


def _resolve(target: str) -> Contributor:
    module_name, separator, function_name = target.partition(":")
    if not (module_name and separator and function_name):
        raise ValueError("a registry target is 'package.module:function'")
    contributor: Contributor = getattr(import_module(module_name), function_name)
    return contributor


def _stamped(name: str, outcome: Outcome) -> CheckResult:
    if not isinstance(outcome, Outcome):
        raise TypeError("a check must give an Outcome")
    return CheckResult(name, outcome.check, outcome.status, outcome.message, outcome.hint)


def _not_built(name: str) -> CheckResult:
    return CheckResult(name, None, Status.SKIP, NOT_BUILT_MESSAGE)


def _order(item: CheckResult) -> tuple[str, str]:
    return (item.module, item.check or "")


# --- the two renderers ---------------------------------------------------------------------------


def render_text(report: DoctorReport) -> str:
    """`<status> <module>.<check>: <message>` for each result (`<status> <module>: <message>` for a
    result about a whole module), a line `  hint: ...` under one that has a hint, then the four
    counts. No newline at the end. Everything a check says goes through `printable`."""
    lines: list[str] = []
    for item in report.results:
        lines.append(f"{item.status} {_name(item)}: {printable(item.message)}")
        if item.hint is not None:
            lines.append(f"{HINT_PREFIX}{printable(item.hint)}")
    lines.append(_summary(report))
    return "\n".join(lines)


def _name(item: CheckResult) -> str:
    if item.check is None:
        return printable(item.module)
    return f"{printable(item.module)}.{printable(item.check)}"


def _summary(report: DoctorReport) -> str:
    counts = ", ".join(f"{count} {status}" for status, count in report.counts.items())
    return f"{SUMMARY_PREFIX}{counts}"


def render_json(report: DoctorReport) -> str:
    """The report `yakiire.doctor-report/1` as one line: keys sorted, no spaces, ASCII only (so a
    stray surrogate in a message cannot make it unwritable) and no timestamp, so two runs over
    the same state print the same bytes."""
    document = {
        "schema": REPORT_SCHEMA,
        "summary": {status.value: count for status, count in report.counts.items()},
        "results": [
            {
                "module": item.module,
                "id": item.check,
                "status": item.status.value,
                "message": item.message,
                "hint": item.hint,
            }
            for item in report.results
        ],
    }
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
