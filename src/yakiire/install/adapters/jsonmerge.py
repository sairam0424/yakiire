"""The pure core of the Cursor `mcp.json` merge: a strict parse, the `mcpServers.yakiire` entry
and the text a person can paste by hand.

Nothing here touches a file, the environment or a process: the caller reads the bytes and writes
`MergeDecision.new_bytes` through its own guarded path, so every refusal is a value, never a
partial write. The entry holds only the NAME of the variable that carries the credential
(`${env:NAME}`), never a token. A merge keeps every other key and server in its original order;
the guarantee is a semantic round trip (the re-parsed output is the input plus the one entry),
not byte identity. Anything the strict parse cannot vouch for is refused with a reason slug:
`merge_mcp_json` never raises for a bad file, only for a bad URL or a bad variable name (the
caller's own input).
"""

import json
import math
import re
from dataclasses import dataclass
from typing import Final, Literal

from yakiire.install.adapters.base import vet_gateway_url, vet_token_env

__all__ = [
    "MAX_MCP_JSON_BYTES",
    "MAX_NESTING",
    "MergeDecision",
    "MergeStatus",
    "RefusalReason",
    "merge_mcp_json",
    "snippet_text",
    "yakiire_entry",
]

MAX_MCP_JSON_BYTES: Final = 256 * 1024
MAX_NESTING: Final = 64

MergeStatus = Literal["created", "updated", "noop", "refused"]
RefusalReason = Literal[
    "too_large",
    "not_utf8",
    "has_nul",
    "jsonc_comments",
    "invalid_json",
    "duplicate_key",
    "non_finite_number",
    "too_deep",
    "wrong_type_root",
    "wrong_type_servers",
    "different_entry",
    "not_regular",
    "symlink",
    "path_escape",
    "changed",
    "unreadable",
]

SERVERS_KEY: Final = "mcpServers"
ENTRY_KEY: Final = "yakiire"
DEFAULT_INDENT: Final = "  "
KNOWN_INDENTS: Final = frozenset({"\t", "  ", "    "})
BOM: Final = "\ufeff"

# The next character the lexer must look at; everything else is copied through untouched.
_NEXT: Final = re.compile(r'["/\[\]{},]')
# The rest of a string after its opening quote: possessive, so a broken string fails in one pass.
_STRING_TAIL: Final = re.compile(r'(?:[^"\\\n]++|\\.)*+"', re.DOTALL)
_INDENT_LINE: Final = re.compile(r"^([ \t]+)\S", re.MULTILINE)


@dataclass(frozen=True, slots=True)
class MergeDecision:
    """What a merge decided. `new_bytes` is set for `created` and `updated` only; `snippet` is
    always the text to print, also when the merge was refused or was a no-op."""

    status: MergeStatus
    reason: RefusalReason | None
    new_bytes: bytes | None
    snippet: str


class _Refusal(Exception):
    """A refusal inside the merge; it is turned into a `MergeDecision` before it leaves."""

    def __init__(self, reason: RefusalReason) -> None:
        super().__init__(reason)
        self.reason: RefusalReason = reason


def yakiire_entry(url: str, token_env: str | None = None) -> dict[str, object]:
    """The `mcpServers.yakiire` value: the vetted URL and a header that names the variable."""
    vetted_url = vet_gateway_url(url)
    name = vet_token_env(token_env)
    return {"url": vetted_url, "headers": {"Authorization": "Bearer ${env:" + name + "}"}}


def _snippet(entry: dict[str, object]) -> str:
    return json.dumps({SERVERS_KEY: {ENTRY_KEY: entry}}, indent=2, ensure_ascii=False)


def snippet_text(url: str, token_env: str | None = None) -> str:
    """The pretty JSON a person pastes into `mcp.json` by hand; a bad URL or name raises."""
    return _snippet(yakiire_entry(url, token_env))


def merge_mcp_json(
    existing: bytes | None,
    url: str,
    token_env: str | None = None,
    *,
    force: bool = False,
) -> MergeDecision:
    """Merge the `yakiire` entry into the bytes of an `mcp.json` (None when there is no file).

    The URL and the variable name are vetted first, so a bad one raises before any decision. A
    file the strict parse cannot vouch for is `refused` with a reason; a different `yakiire`
    entry is refused too unless `force` replaces it."""
    entry = yakiire_entry(url, token_env)
    snippet = _snippet(entry)
    try:
        if existing is None:
            return MergeDecision("created", None, (snippet + "\n").encode("utf-8"), snippet)
        return _merge_existing(existing, entry, snippet, force)
    except _Refusal as refusal:
        return MergeDecision("refused", refusal.reason, None, snippet)
    except RecursionError:
        return MergeDecision("refused", "too_deep", None, snippet)


def _merge_existing(
    existing: bytes, entry: dict[str, object], snippet: str, force: bool
) -> MergeDecision:
    text = _decode(existing)
    deepest, relaxed = _lex(text)
    if deepest > MAX_NESTING:
        raise _Refusal("too_deep")
    doc = _load(text, relaxed)
    if not isinstance(doc, dict):
        raise _Refusal("wrong_type_root")
    servers = doc.get(SERVERS_KEY, {})
    if not isinstance(servers, dict):
        raise _Refusal("wrong_type_servers")
    if ENTRY_KEY in servers:
        if servers[ENTRY_KEY] == entry:
            return MergeDecision("noop", None, None, snippet)
        if not force:
            raise _Refusal("different_entry")
    merged = {**doc, SERVERS_KEY: {**servers, ENTRY_KEY: entry}}
    return MergeDecision("updated", None, _render(merged, text), snippet)


def _decode(existing: bytes) -> str:
    if len(existing) > MAX_MCP_JSON_BYTES:
        raise _Refusal("too_large")
    try:
        text = existing.decode("utf-8")
    except UnicodeDecodeError:
        raise _Refusal("not_utf8") from None
    if "\x00" in text:
        raise _Refusal("has_nul")
    if text.startswith(BOM):
        raise _Refusal("invalid_json")
    return text


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found: dict[str, object] = {}
    for key, value in pairs:
        if key in found:
            raise _Refusal("duplicate_key")
        found[key] = value
    return found


def _reject_constant(_name: str) -> object:
    raise _Refusal("non_finite_number")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise _Refusal("non_finite_number")
    return value


def _load(text: str, relaxed: str) -> object:
    """The strict parse; when it fails on syntax, `relaxed` (no comments, no trailing commas)
    tells a JSONC file from a broken one. Hooks refuse duplicate keys and non-finite numbers."""
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except json.JSONDecodeError:
        pass
    except ValueError:
        raise _Refusal("invalid_json") from None  # an integer literal past the digit limit
    try:
        json.loads(relaxed)
    except ValueError:
        raise _Refusal("invalid_json") from None
    raise _Refusal("jsonc_comments")


def _lex(text: str) -> tuple[int, str]:
    """One iterative pass outside strings: the deepest bracket nesting, and the text with `//`
    and `/* */` comments and trailing commas removed. Strings are copied verbatim, so a bracket,
    a slash or a comma inside one never counts. No recursion, so a bomb of brackets is cheap."""
    out: list[str] = []
    depth = deepest = 0
    pos = 0
    while True:
        match = _NEXT.search(text, pos)
        if match is None:
            out.append(text[pos:])
            return deepest, "".join(out)
        start = match.start()
        out.append(text[pos:start])
        char = text[start]
        pos = start + 1
        if char == '"':
            tail = _STRING_TAIL.match(text, pos)
            if tail is None:  # unterminated: keep the rest, the strict parse refuses it
                out.append(text[start:])
                return deepest, "".join(out)
            out.append(text[start : tail.end()])
            pos = tail.end()
        elif char == "/":
            if text.startswith("//", start):
                newline = text.find("\n", pos)
                pos = len(text) if newline == -1 else newline
            elif text.startswith("/*", start):
                close = text.find("*/", start + 2)
                if close == -1:  # never closed: keep it, the strict parse refuses it
                    out.append(text[start:])
                    return deepest, "".join(out)
                out.append(" ")
                pos = close + 2
            else:
                out.append(char)
        elif char in "[{":
            depth += 1
            deepest = max(deepest, depth)
            out.append(char)
        elif char in "]}":
            _drop_trailing_comma(out)
            depth -= 1
            out.append(char)
        else:
            out.append(char)


def _drop_trailing_comma(out: list[str]) -> None:
    """Blank the comma that directly precedes a closing bracket (only blanks lie between)."""
    for index in range(len(out) - 1, -1, -1):
        piece = out[index]
        if piece.strip() == "":
            continue
        if piece == ",":
            out[index] = ""
        return


def _detect_indent(text: str) -> str:
    """The indent of the first indented line: a tab, 2 or 4 spaces; anything else is 2 spaces."""
    match = _INDENT_LINE.search(text)
    if match is None or match.group(1) not in KNOWN_INDENTS:
        return DEFAULT_INDENT
    return match.group(1)


def _render(doc: dict[str, object], original: str) -> bytes:
    """The merged document as bytes, in the indent of the original, with a trailing newline only
    if the original had one. An output a later merge could not read again is refused here."""
    body = json.dumps(doc, indent=_detect_indent(original), ensure_ascii=False, allow_nan=False)
    if original.endswith("\n"):
        body += "\n"
    try:
        data = body.encode("utf-8")
    except UnicodeEncodeError:
        raise _Refusal("not_utf8") from None  # a lone surrogate escape has no UTF-8 form
    if len(data) > MAX_MCP_JSON_BYTES:
        raise _Refusal("too_large")
    return data
