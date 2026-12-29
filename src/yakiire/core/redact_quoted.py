"""Redaction for a report that quotes an author's file.

`redact_quoted` is `redact_text` and then, over each long run with a slash in it, the entropy rule
two more times: on the run without its leading slashes and on each of its segments. Both read the
same folded copy that `redact_text` reads, and what any reading finds is replaced. Standard library
and `core.redact` only.
"""

import re
from collections.abc import Iterator
from typing import Final

from yakiire.core.redact import (
    _R8_TOKEN,
    REDACTED,
    Span,
    _is_secret_token,
    _merge,
    _shadow,
    _to_original,
    redact_text,
)

_SHORTEST: Final = 32  # the shortest run the entropy rule reads
_SEGMENT: Final = re.compile(rf"[^/]{{{_SHORTEST},}}")


def redact_quoted(text: str) -> str:
    """`text` with its secrets redacted. Redact first and cut afterwards."""
    clean = redact_text(text)
    shadow = _shadow(clean)
    found = [_to_original(shadow, span) for span in _in_slashed_runs(shadow.text)]
    if not found:
        return clean
    parts: list[str] = []
    cursor = 0
    for start, end in _merge(found):
        parts.append(clean[cursor:start])
        parts.append(REDACTED)
        cursor = end
    parts.append(clean[cursor:])
    return "".join(parts)


def _in_slashed_runs(text: str) -> Iterator[Span]:
    for run in _R8_TOKEN.finditer(text):
        if "/" not in run.group():
            continue
        body = run.group().lstrip("/")
        if len(body) >= _SHORTEST and _is_secret_token(body):
            yield run.end() - len(body), run.end()
        for segment in _SEGMENT.finditer(run.group()):
            if _is_secret_token(segment.group()):
                yield run.start() + segment.start(), run.start() + segment.end()
