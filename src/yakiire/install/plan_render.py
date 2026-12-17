"""The two views of a plan: the text of spec 4.1 and the `--json` plan. Paths are shown relative
to the declared roots (`~` for the home, `.` for the project), never absolute; every name that
reaches the text goes through `printable`."""

import json
from pathlib import Path, PurePosixPath
from typing import Final

from yakiire.core.displaypath import HOME_MARK
from yakiire.core.terminal import printable
from yakiire.install.plan_model import GAP_CODE, InstallPlan, OpGroup, PlanWarning
from yakiire.install.roots import Roots
from yakiire.install.seam import PlannedOp

OUTSIDE: Final = "<outside-roots>"
_SKIP_REASONS: Final = {"not_detected": "not detected"}


def _under(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def display_path(path: Path, roots: Roots) -> str:
    """`~/x` under the home, `./x` under the project (the most specific root wins), else a mark."""
    if roots.project is not None and _under(path, roots.project):
        relative = path.relative_to(roots.project).as_posix()
        return "." if relative == "." else f"./{relative}"
    if _under(path, roots.home):
        relative = path.relative_to(roots.home).as_posix()
        return HOME_MARK if relative == "." else f"{HOME_MARK}/{relative}"
    return OUTSIDE


def _item(op: PlannedOp, roots: Roots) -> dict[str, object]:
    return {
        "op": op.op,
        "agent": op.agent,
        "kind": op.kind,
        "name": op.name,
        "marketplace": op.marketplace,
        "version": op.version,
        "mode": op.mode,
        "scope": op.scope,
        "scope_root": display_path(op.scope_root, roots),
        "targets": [display_path(target, roots) for target in op.targets],
        "source_sha256": op.source_sha256,
        "installed_sha256": op.installed_sha256,
        "declared_by": list(op.declared_by),
        "notes": list(op.notes),
    }


def render_plan_json(plan: InstallPlan, roots: Roots) -> str:
    document = {
        "summary": {
            "changes": plan.changes,
            "gaps": plan.gaps,
            "other_warnings": plan.other_warnings,
        },
        "items": [_item(op, roots) for op in plan.ops],
        "warnings": [
            {"code": w.code, "agent": w.agent, "item": w.item, "subject": w.subject}
            for w in plan.warnings
        ],
    }
    return json.dumps(document, indent=2) + "\n"


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def _skip_reason(notes: tuple[str, ...]) -> str:
    text = notes[0] if notes else "skipped"
    if text in _SKIP_REASONS:
        return _SKIP_REASONS[text]
    prefix, _, rest = text.partition(":")
    if prefix == "not_runnable":
        return f"not runnable ({printable(rest)})"
    if prefix == "provided_by":
        return f"provided by {printable(rest)}"
    return printable(text)


def _targets_text(targets: tuple[Path, ...], roots: Roots) -> str:
    shown = [display_path(target, roots) for target in targets]
    if len(shown) == 1:
        return shown[0]
    parents = {PurePosixPath(text).parent.as_posix() for text in shown}
    if len(parents) == 1:
        names = ",".join(PurePosixPath(text).name for text in shown)
        return f"{parents.pop()}/{{{names}}}"
    return ", ".join(shown)


def _op_line(group: OpGroup, roots: Roots) -> str:
    op = group.first
    lead = f"  {op.op:<7}  {op.agent:<6}  "
    if op.op == "skip":
        return lead + _skip_reason(op.notes)
    name = f"{op.kind} {printable(op.name)}@{printable(op.marketplace)}"
    where = _targets_text(group.targets, roots) if group.targets else f"scope={op.scope}"
    notes = f"  ({', '.join(printable(note) for note in op.notes)})" if op.notes else ""
    return f"{lead}{name} {printable(op.version or '-')}  {op.mode:<10}  {where}{notes}"


def _warning_line(warning: PlanWarning) -> str:
    gap = warning.code == GAP_CODE
    agent = warning.agent or "-"
    subject = printable(warning.subject)
    if gap:
        return f"  {'gap':<7}  {agent:<6}  {warning.code} {subject}"
    detail = f"{warning.code} {subject}".rstrip()
    return f"  {'warn':<7}  {agent:<6}  {detail} ({printable(warning.item)})"


def render_plan_text(plan: InstallPlan, roots: Roots) -> str:
    header = (
        f"plan: {_plural(plan.changes, 'change')}, {_plural(plan.gaps, 'gap')}, "
        f"{_plural(plan.other_warnings, 'other warning')}"
    )
    lines = [header, *(_op_line(group, roots) for group in plan.groups)]
    gaps = [w for w in plan.warnings if w.code == GAP_CODE]
    others = [w for w in plan.warnings if w.code != GAP_CODE]
    lines += [_warning_line(w) for w in (*gaps, *others)]
    return "\n".join(lines) + "\n"
