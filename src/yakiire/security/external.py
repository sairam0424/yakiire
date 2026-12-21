"""How the verdict of an outside scanner joins a scan result, and how the exit code is lifted.

The optional second scanner (SkillSpector) judges a folder on its own. Its verdict reaches the
report in two ways, and both are decided here, as pure functions on values, so the command line
and the extension share one rule and neither can drift from it.

1. `with_external` puts the verdict under `external.skillspector` of a result and, for a verdict
   that was given (`ok`), lets the recommendation be the worse of the two scanners. Our own score,
   severity, findings and completeness stay as they were, and the recommendation is never lowered:
   a second scanner can only make a result more cautious, never less. The `scan_status` is derived
   again from the merged recommendation and the unchanged completeness, so an incomplete scan
   stays `fail`. A verdict that could not be had (`error`) sets only `external`, to the fixed
   reason token, and leaves the risk as it was; what that failure does to the exit code is
   `lift_exit`'s business, not the report's.
2. `with_external_plugin` does the same for a plugin, once: the outside scanner ran on the plugin
   root, so only the whole-tree result gets the verdict and the `skills/*` results are left
   untouched. The recommendation of the plugin is then the worst of all of them again.

`lift_exit` is the one place the "floor" of the exit code is applied. A floor of 3 (a stale or
unapproved baseline, a second scanner that failed) turns a clean 0 into the partial code 3 and
changes nothing else: a 1 (a gate failed) and a 2 (usage or refusal) stay as they were, so the
precedence is 2, then 1, then 3, then 0, the same table `exit_policy` and `core.exitcodes` hold.

Everything here is pure. No file is read, no process is started and nothing is compiled at import.
A result is never changed in place: every function returns a new value. Standard library only.
"""

from dataclasses import replace
from types import MappingProxyType
from typing import Final

from yakiire.core.exitcodes import ExitCode, group_exit_code
from yakiire.security.extension import FINISHED_EXITS, FLOORS, ExternalVerdict
from yakiire.security.models import PluginScanResult, Recommendation, ScanResult
from yakiire.security.plugin import worst
from yakiire.security.score import scan_status

_FLOOR_PARTIAL: Final = 3
_ERROR_KEY: Final = "error"
_KEPT_EXITS: Final = frozenset({ExitCode.NEGATIVE, ExitCode.USAGE})  # 1 and 2 are not lifted


def verdict_to_dict(verdict: ExternalVerdict) -> dict[str, object]:
    """The plain-data form of `verdict` as the report shows it under `external.skillspector`.

    A given verdict is `{version, recommendation, score, severity, exit, issues}` with every issue
    `{rule, severity, file, line, message}`, in that order of keys; a refused one is
    `{"error": reason}`. A new dict and new lists are built on every call, so two results never
    share a mutable part.
    """
    if verdict.status == "error":
        return {_ERROR_KEY: verdict.reason}
    return {
        "version": verdict.version,
        "recommendation": verdict.recommendation,
        "score": verdict.score,
        "severity": verdict.severity,
        "exit": verdict.exit,
        "issues": [
            {
                "rule": issue.rule,
                "severity": issue.severity,
                "file": issue.file,
                "line": issue.line,
                "message": issue.message,
            }
            for issue in verdict.issues
        ],
    }


def with_external(result: ScanResult, verdict: ExternalVerdict) -> ScanResult:
    """A copy of `result` that carries `verdict`, the recommendation raised if theirs is worse.

    `result.external` becomes a read-only mapping of `verdict_to_dict(verdict)` (the top level
    only; the lists inside are the copy this call built). For a given verdict the recommendation is
    the worse of ours and theirs and the status is derived again from it and from the unchanged
    completeness; the score, the severity, the strongest issue severity and the findings are not
    touched. For a refused verdict only `external` is set. `result` itself is never changed.
    """
    carried = replace(result, external=MappingProxyType(verdict_to_dict(verdict)))
    if verdict.status != "ok" or verdict.recommendation is None:
        return carried
    merged = worst((result.risk.recommendation, Recommendation(verdict.recommendation)))
    status = scan_status(merged, result.completeness.is_complete)
    return replace(carried, risk=replace(result.risk, recommendation=merged, scan_status=status))


def with_external_plugin(result: PluginScanResult, verdict: ExternalVerdict) -> PluginScanResult:
    """A copy of `result` whose whole-tree result carries `verdict`; the skills are left alone.

    The outside scanner ran once on the plugin root, so `result.plugin` gets the verdict (see
    `with_external`) and `result.skills` stay the very same values. The recommendation of the
    plugin is the worst of the old one and the merged whole-tree one, so it is never lowered; its
    `is_complete` is not changed (a failed second scanner is a matter for the exit code).
    """
    merged = with_external(result.plugin, verdict)
    recommendation = worst((result.recommendation, merged.risk.recommendation))
    return replace(result, recommendation=recommendation, plugin=merged)


def external_error_token(result: ScanResult) -> str | None:
    """The reason token of a refused verdict held by `result`, or None.

    None when the result carries no verdict, a given one, or anything that is not a reason token.
    """
    if result.external is None:
        return None
    token = result.external.get(_ERROR_KEY)
    return token if isinstance(token, str) else None


def lift_exit(code: int, floor: int) -> int:
    """`code` with the floor applied: a floor of 3 turns a 0 into 3, and nothing else changes.

    `code` is 0 to 3 and `floor` 0 or 3 (a ValueError otherwise: a caller that passes anything
    else has a bug, and a wrong exit code is worse than a loud one). A 1 and a 2 stay, a 3 stays,
    a 0 becomes 3 only for a floor of 3. This is the table of `exit_policy.path_exit_code` for a
    run that also had a partly read path: 2, then 1, then 3, then 0.
    """
    if code not in FINISHED_EXITS:
        raise ValueError(f"code must be 0, 1, 2 or 3, got {code!r}")
    if floor not in FLOORS:
        raise ValueError(f"floor must be 0 or 3, got {floor!r}")
    if code in _KEPT_EXITS:
        return int(code)
    partial = code == ExitCode.PARTIAL or floor == _FLOOR_PARTIAL
    return int(group_exit_code(negative=False, partial=partial))
