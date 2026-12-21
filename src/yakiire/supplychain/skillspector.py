"""The optional outside scanner SkillSpector: its command line, its enable gate and its run (D-8).

`build_argv` is the ONE fixed builder: it returns exactly

    ("skillspector", "scan", <target>, "--no-llm", "--format", "json",
     "--fail-on-incomplete", "--output", <output>)

and nothing else, so a test can pin the whole list. The first element is the bare program name:
`core.proc` looks it up on the absolute folders of PATH (it takes no `trusted_dirs` here). Both
paths must be absolute, which is also what keeps any value from starting with a dash and being read
as an option; a path that is empty, holds a NUL byte or is not absolute is refused with a typed
exit-2 `SkillSpectorArgError` before anything is started. Whatever else a name holds (spaces, a
newline, `$(...)`, a semicolon, a star, any length) it stays ONE element of the list, which is
handed to the program as it is and reaches no shell. There is no `--` marker: the target is always
absolute, so it cannot be taken for a flag. The refusal names the reason and the length of the
value, never the value.

`is_enabled` reads the settings of the yakiire HOME (the caller loads them with `load_settings`,
never from a project file) and is true only when `scanner.skillspector.enabled` and
`scanner.skillspector.osv_ack` are both true: the scanner may send the names of the dependencies to
api.osv.dev, so both the switch and the acknowledgement are needed.

`run_skillspector` runs the scanner once on a folder and returns an `ExternalVerdict`. It starts the
program only through `core.proc.run` (IC-30), with an environment of exactly PATH and the real,
unchanged HOME (the scanner reads its own configuration there), in a private temporary folder as
the working directory, and removes that folder on every path. It never raises for a runtime
failure: each one is a verdict of status `error` whose `reason` is one of a fixed set of tokens.
The text the child printed (standard output, standard error) and the text of an exception are never
copied into the verdict, and the report file is the only thing read back.

    skillspector_target_missing   the target is not an existing folder (nothing was started)
    skillspector_not_found        no executable `skillspector` on the folders of PATH
    skillspector_refused          `core.proc` refused the call (for example a relative PATH folder)
    skillspector_timeout          not finished in `timeout_s` (the whole process group is ended)
    skillspector_output_too_large standard output and error together passed `max_output_bytes`
    skillspector_exit_<n>         the exit status was not 0 or 1 (a signal is shown as 128 + it)
    skillspector_report_invalid   no report, or one that is unreadable, over 2 MiB, a link or not
                                  UTF-8, not a JSON object, lacking a field that is checked, or
                                  holding an unknown recommendation
    skillspector_llm_used         `metadata.llm_requested` is true although `--no-llm` was given
    skillspector_incomplete       `execution_successful` or `analysis_completeness.is_complete` is
                                  false

A field that is checked (`execution_successful`, `analysis_completeness.is_complete`,
`metadata.llm_requested`) must be present and a boolean; a missing or non-boolean one is `invalid`,
because the run cannot then be shown to have been complete and model-free. The score, severity and
version of the report are optional: a missing or unusable one is None, never an error. Every text of
an issue passes `output.scrub_external` (secrets redacted, control characters shown as escapes) and
is cut to the length `ExternalIssue` allows; a file name that is absolute or climbs with `..` is
replaced by `PATH_WITHHELD`; at most 200 issues are kept. A `timeout_s` or `max_output_bytes` that
is not positive is a caller bug and raises ValueError, as in `core.proc.run`.
Standard library plus `core.proc`, `core.safeio`, `core.settings`, `security.extension` (values
only) and the errors and the scrubber of this package.
"""

import json
import os
import tempfile
from collections.abc import Mapping
from itertools import islice
from pathlib import Path
from typing import ClassVar, Final

from yakiire.core import proc
from yakiire.core.safeio import UnsafeFile, read_untrusted_text
from yakiire.core.settings import Settings
from yakiire.security.extension import (
    MAX_FILE_CHARS,
    MAX_ISSUES,
    MAX_MESSAGE_CHARS,
    MAX_RULE_CHARS,
    MAX_VERSION_CHARS,
    RECOMMENDATIONS,
    SEVERITIES,
    ExternalIssue,
    ExternalVerdict,
)
from yakiire.supplychain.errors import SupplychainError
from yakiire.supplychain.output import scrub_external

__all__ = [
    "ARG_REASONS",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_TIMEOUT_S",
    "FAILURE_REASONS",
    "MAX_REPORT_BYTES",
    "PATH_WITHHELD",
    "PROGRAM",
    "REPORT_NAME",
    "SkillSpectorArgError",
    "build_argv",
    "is_enabled",
    "run_skillspector",
]

PROGRAM: Final = "skillspector"
_SUBCOMMAND: Final = "scan"
_FIXED_FLAGS: Final = ("--no-llm", "--format", "json", "--fail-on-incomplete", "--output")

_EMPTY: Final = "skillspector_arg_empty"
_NUL: Final = "skillspector_arg_nul"
_NOT_ABSOLUTE: Final = "skillspector_arg_not_absolute"

ARG_REASONS: Final = (_EMPTY, _NUL, _NOT_ABSOLUTE)

DEFAULT_TIMEOUT_S: Final = 120.0
DEFAULT_MAX_OUTPUT_BYTES: Final = 4 * 1024 * 1024
MAX_REPORT_BYTES: Final = 2 * 1024 * 1024
REPORT_NAME: Final = "report.json"
PATH_WITHHELD: Final = "(path withheld)"

_TEMP_PREFIX: Final = "yakiire-skillspector-"
_ENV_NAMES: Final = ("PATH", "HOME")
_OK_EXITS: Final = (0, 1)
_SIGNAL_EXIT_BASE: Final = 128
_EXIT_MODULUS: Final = 256
_UNKNOWN_RULE: Final = "unknown"
_DEFAULT_SEVERITY: Final = "info"

_TARGET_MISSING: Final = "skillspector_target_missing"
_NOT_FOUND: Final = "skillspector_not_found"
_REFUSED: Final = "skillspector_refused"
_TIMEOUT: Final = "skillspector_timeout"
_OUTPUT_TOO_LARGE: Final = "skillspector_output_too_large"
_EXIT_PREFIX: Final = "skillspector_exit_"
_REPORT_INVALID: Final = "skillspector_report_invalid"
_LLM_USED: Final = "skillspector_llm_used"
_INCOMPLETE: Final = "skillspector_incomplete"

# every fixed reason of a failed run; the exit family `skillspector_exit_<n>` comes besides them
FAILURE_REASONS: Final = (
    _TARGET_MISSING,
    _NOT_FOUND,
    _REFUSED,
    _TIMEOUT,
    _OUTPUT_TOO_LARGE,
    _REPORT_INVALID,
    _LLM_USED,
    _INCOMPLETE,
)


class SkillSpectorArgError(SupplychainError):
    """A path for the SkillSpector command line is not usable: `reason` is one of `ARG_REASONS`.

    Exit code 2. The reason differs from one instance to the next, so it is kept in the instance
    (the base class declares it as a class variable with one value for the whole class).
    """

    summary: ClassVar[str] = "a SkillSpector argument is not usable"

    def __init__(self, reason: str, which: str, value: str) -> None:
        super().__init__(reason, f"the {which} path is not usable", offending=value)
        vars(self)["reason"] = reason


def build_argv(target: str, output: str) -> tuple[str, ...]:
    """The whole SkillSpector argument list for `target`, writing its report to `output`."""
    return (
        PROGRAM,
        _SUBCOMMAND,
        _checked("target", target),
        *_FIXED_FLAGS,
        _checked("output", output),
    )


def is_enabled(settings: Settings) -> bool:
    """True only when both `scanner.skillspector.enabled` and `.osv_ack` are true."""
    skillspector = settings.scanner.skillspector
    return skillspector.enabled and skillspector.osv_ack


def run_skillspector(
    target: Path | str,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    environ: Mapping[str, str] | None = None,
) -> ExternalVerdict:
    """Run SkillSpector once on the folder `target` and return its verdict (see the docstring)."""
    folder = os.path.abspath(os.fspath(target))
    if not os.path.isdir(folder):
        return _failed(_TARGET_MISSING)
    env = proc.pick_env(_ENV_NAMES, source=environ)
    try:
        workdir = tempfile.TemporaryDirectory(prefix=_TEMP_PREFIX, ignore_cleanup_errors=True)
    except OSError:
        return _failed(_REFUSED)
    with workdir as work:
        return _run_in(folder, work, env, timeout_s, max_output_bytes)


def _checked(which: str, value: str) -> str:
    if not value:
        raise SkillSpectorArgError(_EMPTY, which, value)
    if "\0" in value:
        raise SkillSpectorArgError(_NUL, which, value)
    if not os.path.isabs(value):
        raise SkillSpectorArgError(_NOT_ABSOLUTE, which, value)
    return value


def _failed(reason: str) -> ExternalVerdict:
    return ExternalVerdict(name="skillspector", status="error", recommendation=None, reason=reason)


def _run_in(
    folder: str, work: str, env: Mapping[str, str], timeout_s: float, max_output_bytes: int
) -> ExternalVerdict:
    report = os.path.join(os.path.abspath(work), REPORT_NAME)
    try:
        argv = build_argv(folder, report)
        done = proc.run(
            argv, cwd=work, env=env, timeout_s=timeout_s, max_output_bytes=max_output_bytes
        )
    except proc.ProgramNotFound:
        return _failed(_NOT_FOUND)
    except proc.ProcTimeout:
        return _failed(_TIMEOUT)
    except proc.OutputTooLarge:
        return _failed(_OUTPUT_TOO_LARGE)
    except (proc.ProcError, SkillSpectorArgError):
        return _failed(_REFUSED)
    if done.returncode not in _OK_EXITS:
        return _failed(_exit_reason(done.returncode))
    document = _load_report(report)
    if document is None:
        return _failed(_REPORT_INVALID)
    return _verdict_from(document, done.returncode)


def _exit_reason(returncode: int) -> str:
    code = _SIGNAL_EXIT_BASE - returncode if returncode < 0 else returncode
    return f"{_EXIT_PREFIX}{code % _EXIT_MODULUS}"


def _load_report(path: str) -> dict[str, object] | None:
    """The report as a JSON object, or None if it cannot be read as one."""
    try:
        text = read_untrusted_text(path, max_bytes=MAX_REPORT_BYTES)
    except (UnsafeFile, OSError):
        return None
    try:
        document: object = json.loads(text)
    except (ValueError, RecursionError):  # bad JSON, a huge number, nesting too deep
        return None
    return document if isinstance(document, dict) else None


def _section(document: dict[str, object], key: str) -> dict[str, object] | None:
    value = document.get(key)
    return value if isinstance(value, dict) else None


def _verdict_from(document: dict[str, object], exit_code: int) -> ExternalVerdict:
    """The verdict of a report that was read; every check of the docstring is made here."""
    assessment = _section(document, "risk_assessment")
    metadata = _section(document, "metadata")
    completeness = _section(document, "analysis_completeness")
    if assessment is None or metadata is None or completeness is None:
        return _failed(_REPORT_INVALID)
    successful = document.get("execution_successful")
    complete = completeness.get("is_complete")
    model_asked = metadata.get("llm_requested")
    recommendation = assessment.get("recommendation")
    if not all(isinstance(flag, bool) for flag in (successful, complete, model_asked)):
        return _failed(_REPORT_INVALID)
    if not (isinstance(recommendation, str) and recommendation in RECOMMENDATIONS):
        return _failed(_REPORT_INVALID)
    if model_asked:
        return _failed(_LLM_USED)
    if not (successful and complete):
        return _failed(_INCOMPLETE)
    try:
        return ExternalVerdict(
            name="skillspector",
            status="ok",
            recommendation=recommendation,
            reason=None,
            issues=_issues(document.get("issues")),
            version=_version(metadata.get("skillspector_version")),
            score=_score(assessment.get("score")),
            severity=_severity(assessment.get("severity")),
            exit=exit_code,
        )
    except ValueError:  # a value the seam refuses: the report is not what was promised
        return _failed(_REPORT_INVALID)


def _clean(value: object, limit: int) -> str:
    """`value` scrubbed and cut to `limit` characters, or "" if it is not text."""
    if not isinstance(value, str):
        return ""
    return scrub_external(value, max_chars=limit)[:limit]


def _severity(value: object) -> str | None:
    """A severity of the report in lower case if it is one of the five, else None."""
    if not isinstance(value, str):
        return None
    lowered = value.lower()
    return lowered if lowered in SEVERITIES else None


def _score(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float) and value.is_integer() and value >= 0:
        return int(value)
    return None


def _version(value: object) -> str | None:
    return _clean(value, MAX_VERSION_CHARS) or None


def _line(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(value, 0)


def _is_outside(name: str) -> bool:
    """True for a file name that is absolute or climbs out of the folder with `..`."""
    unified = name.replace("\\", "/")
    has_drive = len(unified) >= 2 and unified[1] == ":" and unified[0].isalpha()
    return unified.startswith("/") or has_drive or ".." in unified.split("/")


def _shown_file(value: object) -> str:
    if not isinstance(value, str):
        return ""
    if _is_outside(value):
        return PATH_WITHHELD
    return _clean(value, MAX_FILE_CHARS)


def _issue(item: dict[str, object]) -> ExternalIssue:
    location = item.get("location")
    place: dict[str, object] = location if isinstance(location, dict) else {}
    return ExternalIssue(
        rule=_clean(item.get("id"), MAX_RULE_CHARS) or _UNKNOWN_RULE,
        severity=_severity(item.get("severity")) or _DEFAULT_SEVERITY,
        file=_shown_file(place.get("file")),
        line=_line(place.get("start_line")),
        message=_clean(item.get("finding"), MAX_MESSAGE_CHARS),
    )


def _issues(value: object) -> tuple[ExternalIssue, ...]:
    if not isinstance(value, list):
        return ()
    objects = (item for item in value if isinstance(item, dict))
    return tuple(_issue(item) for item in islice(objects, MAX_ISSUES))
