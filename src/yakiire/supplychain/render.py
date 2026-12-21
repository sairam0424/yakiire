"""What the lock and baseline commands show: safe text, compact JSON, the approval screen.

Pure and small: no file, no network, no process, no setting. Standard library, `core.terminal` and
`lock_errors` only, so importing it loads nothing heavy (contract section 10). The per-command
renderers (a status table, a diff, a ledger list) live in the command modules, because they depend
on the shapes of the library each command reads; what every command shares is here.

- `plain_text(label, value)` is the gate at the door for the text options (`--as`, `--note`,
  `--reason`, `--ref`): a control, format, surrogate or separator character, or more than 200
  characters, is `BadText` and nothing is written. The category set is the one `core.terminal` and
  `policy` use, copied here as a constant so this module does not import the policy engine;
- `safe(text)` is `core.terminal.printable`: every string an operator sees that was not made by this
  program (a key, a name, an origin, a URL, a note, an actor, a path, a hash read from a file) goes
  through it, once. The escapes it makes double a backslash, so text that is already safe is never
  passed through it a second time;
- `compact_json(obj)` is the one line of `--json` output: no spaces, ASCII only, the key order the
  caller built, one trailing newline;
- `error_lines(report)` and `error_json(report)` print an `ErrorReport` of `lock_errors.describe`:
  the three lines of standard error, and the object of `--json` on standard output;
- `approval_screen(subject, challenge)` is what a person reads before typing the challenge. It shows
  the first 12 hex characters of the hash and never the whole of it, at most five findings, and ends
  with the prompt line. `terminal_gate.require_approval` writes that same prompt itself, after the
  lines it is given, so a caller hands it `screen[:-1]` and the same nonce.
"""

import json
import unicodedata
from dataclasses import dataclass
from typing import Final

from yakiire.core.terminal import printable
from yakiire.supplychain.lock_errors import BadText, ErrorReport

__all__ = [
    "FINDINGS_NOT_STORED",
    "FROM_LOCK_NOTE",
    "HASH_CHARS_SHOWN",
    "MAX_FINDINGS_SHOWN",
    "MAX_TEXT_CHARS",
    "UNSAFE_CATEGORIES",
    "ApprovalSubject",
    "FindingRow",
    "approval_screen",
    "compact_json",
    "error_json",
    "error_lines",
    "plain_text",
    "safe",
]

# The Unicode categories that act on a display instead of showing a glyph: the same five as
# `core.terminal` and `policy._UNSAFE_CATEGORIES`.
UNSAFE_CATEGORIES: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
MAX_TEXT_CHARS: Final = 200
MAX_FINDINGS_SHOWN: Final = 5
HASH_CHARS_SHOWN: Final = 12
FINDINGS_NOT_STORED: Final = "findings: not stored in the lock"
FROM_LOCK_NOTE: Final = "source: the entry in skills.lock as recorded, not a new scan"
_HASH_SCHEME: Final = "sha256:"

# A finding as the screen shows it: rule id, severity, file, line.
type FindingRow = tuple[str, str, str, int]


@dataclass(frozen=True, slots=True)
class ApprovalSubject:
    """What is being approved, as the person sees it.

    `findings` is None when the caller has no live scan (the screen then says that the findings are
    not stored in the lock), and a tuple, most severe first, when it has one. `hash_hex` may carry
    the `sha256:` scheme; only its first 12 characters are ever shown.
    """

    key: str
    tier: str
    origin: str
    risk_class: str
    recommendation: str
    ask_reason: str | None
    findings: tuple[FindingRow, ...] | None
    file_count: int
    url_count: int
    hash_hex: str
    scope: str | None = None
    from_lock: bool = False


def plain_text(label: str, value: str, *, max_chars: int = MAX_TEXT_CHARS) -> str:
    """`value` unchanged when it is plain text of at most `max_chars` characters, else `BadText`.

    The error names the option (`label`) and the kind of problem; the value itself is withheld,
    only its length is kept.
    """
    if len(value) > max_chars:
        raise BadText(label, f"the text is longer than {max_chars} characters", offending=value)
    if any(unicodedata.category(char) in UNSAFE_CATEGORIES for char in value):
        raise BadText(
            label,
            "the text holds a control, format, surrogate or separator character",
            offending=value,
        )
    return value


def safe(text: str) -> str:
    """`text` made printable: each character that could drive a terminal shown as an escape."""
    return printable(text)


def compact_json(obj: object) -> str:
    """One line of JSON for `--json`: compact, ASCII only, keys in the order they were built."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True) + "\n"


def error_lines(report: ErrorReport) -> tuple[str, ...]:
    """The lines of standard error for a failure: `error:`, `reason:` and, when known, `detail:`.

    The message is not escaped again: `describe` made it printable once, and a second pass would
    double each backslash of the first.
    """
    lines = [f"error: {report.message}", f"reason: {safe(report.reason)}"]
    if report.detail:
        lines.append(f"detail: {safe(report.detail)}")
    return tuple(lines)


def error_json(report: ErrorReport) -> str:
    """The `--json` form of a failure, one line: `ok`, `reason`, `error` and `detail` if known."""
    payload: dict[str, object] = {
        "ok": False,
        "reason": safe(report.reason),
        "error": report.message,
    }
    if report.detail:
        payload["detail"] = safe(report.detail)
    return compact_json(payload)


def approval_screen(subject: ApprovalSubject, challenge: str) -> tuple[str, ...]:
    """The lines a person reads before the approval prompt; the last one is the prompt itself."""
    lines = [
        f"tier: {safe(subject.tier)}",
        f"origin: {safe(subject.origin)}",
        f"key: {safe(subject.key)}",
    ]
    if subject.scope is not None:
        lines.append(f"scope: {safe(subject.scope)}")
    if subject.from_lock:
        lines.append(FROM_LOCK_NOTE)
    lines += [
        f"risk class: {safe(subject.risk_class)}",
        f"scan recommendation: {safe(subject.recommendation)}",
    ]
    if subject.ask_reason is not None:
        lines.append(f"ask reason: {safe(subject.ask_reason)}")
    lines.extend(_finding_lines(subject.findings))
    lines.append(f"files: {int(subject.file_count)}")
    lines.append(f"external urls: {int(subject.url_count)}")
    lines.append(f"hash: {_short_hash(subject.hash_hex)}")
    lines.append(f"Type {safe(challenge)} to approve, anything else cancels:")
    return tuple(lines)


def _finding_lines(findings: tuple[FindingRow, ...] | None) -> list[str]:
    if findings is None:
        return [FINDINGS_NOT_STORED]
    if not findings:
        return ["findings: none"]
    shown = findings[:MAX_FINDINGS_SHOWN]
    header = f"findings: {len(findings)}"
    if len(findings) > len(shown):
        header += f", showing the first {len(shown)}"
    rows = [
        f"  - {safe(rule_id)} {safe(severity)} {safe(file)}:{int(line)}"
        for rule_id, severity, file, line in shown
    ]
    return [header, *rows]


def _short_hash(hash_hex: str) -> str:
    return safe(hash_hex.removeprefix(_HASH_SCHEME)[:HASH_CHARS_SHOWN])
