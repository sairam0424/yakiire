"""Redaction layer (S05 section 5.7): strip recognisable secrets from free-form text.

`redact_text(text, max_chars)` is the only entry point most callers need. Detection runs on a
shadow copy of the text (NFKC folded, zero-width characters removed) so that full-width or
zero-width tricks cannot hide a secret; replacement happens on the original text. Every rule is
a bounded or literal-anchored regular expression and runs in linear time (measured in the tests).

Standard library only.
"""

import math
import re
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import lru_cache

MAX_INPUT_CHARS = 1_048_576
REDACT_MARGIN = 512
REDACTED = "<redacted>"
OVERSIZE = "<redacted:oversize>"
ENTROPY_MIN_LEN = 32
ENTROPY_THRESHOLD = 4.5
_ZERO_WIDTH = frozenset("\u200b\u200c\u200d\u2060\ufeff")
_FILLERS = frozenset({0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0})

Span = tuple[int, int]

# --- the rules (S05 5.7). Patterns are copied from the spec; R5 is one alternation. -------------

_R1 = re.compile(
    r"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----.*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----|\Z)"
)
# R2 keeps only the header NAME: the separator goes with the value (S05 5.7 says "key name or prefix
# kept" and does not say whether the separator survives). The value is "one token, optionally a
# second", so a longer value leaves words behind. If the separator were kept, a second pass would
# see `name: <redacted> leftover` and swallow the leftover, so redaction would not be idempotent.
# Dropping the separator makes the output un-matchable by R2, with no skip rule: a skip for "value
# already starts with the marker" would let `Authorization: <redacted> hunter2` through unchanged
# [OWN:redact-r2-name-only].
_R2 = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key)"
    r"(\s*[:=]\s*)\S+(\s+\S+)?"
)
_R3 = re.compile(r"(?i)\b(bearer\s+)[\w./+=-]{12,}")
_R4 = re.compile(r"\b([a-z][a-z0-9+.-]{0,31}://)[^\s/@:]{1,256}:[^\s/@]{1,1024}@")
_R5_ALTERNATIVES = (
    r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b",
    r"gh[pousr]_[0-9A-Za-z]{36}",
    r"github_pat_\w{82}",
    r"xox[abeposr]-[0-9A-Za-z-]{10,}",
    r"(?i:xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+)",
    r"(?:sk|rk)_(?:test|live|prod)_[0-9A-Za-z]{10,99}",
    r"sk-ant-(?:api03|admin01)-[\w-]{20,}",
    r"sk-(?:proj|svcacct|admin)-[\w-]{20,}",
    r"AIza[\w-]{35}",
    r"glpat-[\w-]{20,}",
    r"npm_[0-9A-Za-z]{36}",
    r"ABSK[0-9A-Za-z+/]{109,269}={0,2}",
)
_R5 = re.compile("|".join(_R5_ALTERNATIVES))
_R6 = re.compile(r"\bey[0-9A-Za-z]{17,}\.ey[0-9A-Za-z/\\_-]{17,}\.(?:[0-9A-Za-z/\\_-]{10,}={0,2})?")
_R7 = re.compile(
    r"(?<![A-Za-z0-9_-])(?:-{1,2})?([\"']?)([A-Za-z0-9_][A-Za-z0-9_-]{0,63})"
    r"(?=\1\s{0,8}[:=\uff1a\uff1d])"
    r"(?i:(?<=password)|(?<=passwd)|(?<=pwd)|(?<=secret)|(?<=token)|(?<=credential)"
    r"|(?<=apikey)|(?<=api[_-]key)|(?<=accesskey)|(?<=access[_-]key)"
    r"|(?<=privatekey)|(?<=private[_-]key))"
    r"\1(\s{0,8}[:=\uff1a\uff1d]\s{0,8})"
    r"(?![\"']*(?:[$<%*{]|\[masked\]|(?i:true|false|null|none|nil)(?!\S)|(?!\S)))"
    r"(\S{4,})"
)
_R8_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{32,}")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_GIT_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


def _entropy(token: str) -> float:
    counts = Counter(token)
    total = len(token)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def _is_secret_token(token: str) -> bool:
    """R8: a long, high-entropy run that is not a path, UUID or git SHA."""
    if token.startswith("/"):
        return False
    if _UUID.fullmatch(token) or _GIT_SHA.fullmatch(token):
        return False
    return _entropy(token) >= ENTROPY_THRESHOLD


@dataclass(frozen=True, slots=True)
class Rule:
    """One redaction rule: `find(text)` yields the spans of `text` that must be replaced."""

    name: str
    find: Callable[[str], Iterator[Span]]


def _whole(pattern: re.Pattern[str]) -> Callable[[str], Iterator[Span]]:
    def find(text: str) -> Iterator[Span]:
        for match in pattern.finditer(text):
            yield match.span()

    return find


def _after_group(pattern: re.Pattern[str], group: int) -> Callable[[str], Iterator[Span]]:
    """Keep everything up to the end of `group` (the key name or prefix); replace the rest."""

    def find(text: str) -> Iterator[Span]:
        for match in pattern.finditer(text):
            yield match.end(group), match.end()

    return find


def _group(pattern: re.Pattern[str], group: int) -> Callable[[str], Iterator[Span]]:
    def find(text: str) -> Iterator[Span]:
        for match in pattern.finditer(text):
            yield match.span(group)

    return find


def _entropy_tokens(text: str) -> Iterator[Span]:
    for match in _R8_TOKEN.finditer(text):
        if _is_secret_token(match.group()):
            yield match.span()


RULES: tuple[Rule, ...] = (
    Rule("R1-pem", _whole(_R1)),
    Rule("R2-headers", _after_group(_R2, 1)),
    Rule("R3-bearer", _after_group(_R3, 1)),
    Rule("R4-userinfo", _whole(_R4)),
    Rule("R5-shapes", _whole(_R5)),
    Rule("R6-jwt", _whole(_R6)),
    Rule("R7-key-value", _group(_R7, 4)),
    Rule("R8-entropy", _entropy_tokens),
)


# --- shadow copy ---------------------------------------------------------------------------------


@lru_cache(maxsize=8192)
def _is_invisible(char: str) -> bool:
    """A character that draws nothing, so inserting it inside a secret must not hide the secret.

    Every Unicode format character (category Cf: zero-width, soft hyphen, bidi marks, invisible
    operators, tag characters), the variation selectors, and the few fillers that are not Cf
    [OWN:redact-invisible]. The spec named five; a sweep showed 165 more that hid an AWS key.
    """
    code = ord(char)
    return (
        char in _ZERO_WIDTH
        or unicodedata.category(char) == "Cf"
        or 0xFE00 <= code <= 0xFE0F
        or 0xE0100 <= code <= 0xE01EF
        or 0x180B <= code <= 0x180D
        or code in _FILLERS
    )


def _fold(char: str) -> str:
    return "" if _is_invisible(char) else unicodedata.normalize("NFKC", char)


@dataclass(frozen=True, slots=True)
class _Shadow:
    text: str
    offsets: tuple[int, ...] | None  # shadow index -> original index; None means identity


def _shadow(text: str) -> _Shadow:
    if text.isascii():
        return _Shadow(text, None)
    pieces = [_fold(char) for char in text]
    if all(len(piece) == 1 for piece in pieces):
        return _Shadow("".join(pieces), None)
    offsets = tuple(index for index, piece in enumerate(pieces) for _ in piece)
    return _Shadow("".join(pieces), offsets)


def _to_original(shadow: _Shadow, span: Span) -> Span:
    start, end = span
    if shadow.offsets is None:
        return span
    return shadow.offsets[start], shadow.offsets[end - 1] + 1


def _merge(spans: list[Span]) -> list[Span]:
    merged: list[Span] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _redact(text: str) -> str:
    shadow = _shadow(text)
    spans = [
        _to_original(shadow, span)
        for rule in RULES
        for span in rule.find(shadow.text)
        if span[1] > span[0]
    ]
    if not spans:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end in _merge(spans):
        parts.append(text[cursor:start])
        parts.append(REDACTED)
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


_WHITESPACE = re.compile(r"\s")


def _slice_end(text: str, limit: int) -> int:
    """Where to pre-slice: `limit`, moved on to the next whitespace so no token is cut in half.

    The spec slices at exactly max_chars + margin. A secret that straddles that point is left
    incomplete, so a rule that needs its end (R4 needs the closing '@', R5 and R6 their full
    length) cannot match the fragment, and the fragment survives the final cut whenever earlier
    redactions have shrunk the text or the secret is longer than the margin. Every rule's secret
    is free of whitespace except R1 (unterminated blocks run to the end) and R2's optional second
    token, and both of those fail safe at a whitespace boundary [OWN:redact-slice-end].
    """
    if len(text) <= limit:
        return len(text)
    match = _WHITESPACE.search(text, limit)
    return match.start() if match else len(text)


def redact_text(text: str, max_chars: int | None = None) -> str:
    """Redact secrets, then (optionally) cut to `max_chars`: redact before truncate, never after."""
    if len(text) > MAX_INPUT_CHARS:
        return OVERSIZE
    if max_chars is None:
        return _redact(text)
    window = text[: _slice_end(text, max_chars + REDACT_MARGIN)]
    return _redact(window)[:max_chars]
