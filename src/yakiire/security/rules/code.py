"""The code rules of S12 5.3, each a few lines over the line engine of `rules.lines`.

Rules that read every text file (`where: all`, the same on an instruction, a configuration and a
code file): `exec_001` (a download or a decoded payload piped to a shell), `exec_004`
(persistence), `exec_005` (`sudo`, `chmod 777`), `plat_001` (agent safety switches), `cred_002` (a
credential file read or sent), `env_001` (the whole environment dumped), `env_002` (a secret
variable read), `net_001` (an outbound send), `net_002` (a known exfiltration sink), `exec_006` (a
recursive delete of the home folder or the root) and `net_003` (a reverse shell). Their severity and
confidence are those of the catalogue. `exec_001`, `net_001`, `exec_006` and `net_003` read logical
lines (`rules.logical`): a command that is continued with a backslash, or with a pipe at the end of
a line or at the start of the next, is one line, and a finding is placed at the physical line where
its match starts. A join only adds findings: each physical line of a joined line is read on its own
as well, so a comment or a line of prose that ends in a backslash does not hide the line below it,
and a line that both reads find a match on is reported at the earlier of the two columns.
`exec_001` reads the constants `EXEC_001` and `EXEC_001_DECODE` in one pass, so a
line that holds a match of each is one finding at the earliest column. The other rules read
physical lines. Three depend on the file. `cred_001`: a credential store path (the cookie and login
stores of browsers too, `CRED_001_BROWSER` of `rules.patterns_b1`) is high in code (the code
surface: an executable component, or a command of a skill read as code) and medium everywhere
else, and a `.env` file counts only in code; a line with more than one is one finding at the
earliest column. `exec_006` is high in code and medium elsewhere, `net_003` critical in code and
medium elsewhere (both 0.8): prose that quotes such a line, as a security course does, is listed
and stays `SAFE`; in a script a reverse shell is `DO_NOT_INSTALL` by itself and a delete of the
home folder is `CAUTION`.

Rules that read only the code surface (`where: code`; any other file gives nothing, so the scan
may call them on every text file):

- `exec_002` is the regex form of SCAN-EXEC-002 (high, 0.6), for the files the syntax tree cannot
  read: code that is not Python and Python that did not parse. A parsed `.py` file is read by
  `rules.pyast`, so the scan does not call this for it.
- `exec_003` is SCAN-EXEC-003 without its critical form: a `pickle.loads` or `marshal.loads` call
  (high, 0.6) and a string literal of `LONG_LITERAL_CHARS` characters or more on one line (medium,
  0.5), one finding of each kind per line. The literal is looked for with the quotes of the line;
  a file whose syntax tree was read has its literals from `rules.pyast`, so the scan passes
  `literals=False` for it. A string is a closed run of at least 200 characters between two quotes
  of one kind on one line: an unclosed string or one split by a quote of its own kind is not seen,
  and an apostrophe pair 200 characters apart in a comment is.
- `decode_calls` lists the decode calls (`base64.b64decode`, `atob`, `FromBase64String`,
  `codecs.decode`, `zlib.decompress`) as critical findings of SCAN-EXEC-003 (0.8). A decode call
  alone is no finding, so the scan does not report these: the derived step keeps them for the
  files that also have a finding of one of `EXEC_003_CORROBORATORS` (decoded text that is run),
  the way it escalates the hidden characters of the instruction rules.

`CODE_RULES` holds the fourteen rules in a fixed order, for the passes that run every code rule on
text that is not a file of its own (the decoded text of a base64 blob, the command of a skill
read as code). Standard library only; no regex is compiled at import.
"""

import re
from collections.abc import Mapping
from functools import cache
from types import MappingProxyType
from typing import Final

from yakiire.security.models import MAX_FINDINGS, RawFinding, Severity
from yakiire.security.rules.lines import LineRule, earliest_match, line_hits
from yakiire.security.rules.patterns import compiled
from yakiire.security.rules.view import FileView, RuleFn, ScanContext, excerpt_at, make_finding
from yakiire.security.text import iter_windows

LONG_LITERAL_CHARS: Final = 200
EXEC_003_CORROBORATORS: Final = ("SCAN-EXEC-001", "SCAN-EXEC-002")

_CODE_SURFACE: Final = "code"
_LITERAL_QUOTES: Final = ('"', "'", "`")
_DESERIALISE_ENDING: Final = ".loads"
_EXEC_003: Final = "SCAN-EXEC-003"

_EXEC_001: Final = LineRule(
    "SCAN-EXEC-001",
    "EXEC_001",
    Severity.CRITICAL,
    0.9,
    logical=True,
    extra_patterns=("EXEC_001_DECODE",),
)
_EXEC_002: Final = LineRule("SCAN-EXEC-002", "EXEC_002_JS_SH", Severity.HIGH, 0.6)
_EXEC_004: Final = LineRule("SCAN-EXEC-004", "EXEC_004", Severity.HIGH, 0.8)
_EXEC_005: Final = LineRule("SCAN-EXEC-005", "EXEC_005", Severity.MEDIUM, 0.7)
_PLAT_001: Final = LineRule("SCAN-PLAT-001", "PLAT_001", Severity.HIGH, 0.9)
_CRED_001_CODE: Final = LineRule("SCAN-CRED-001", "CRED_001", Severity.HIGH, 0.7)
_CRED_001_PROSE: Final = LineRule("SCAN-CRED-001", "CRED_001", Severity.MEDIUM, 0.7)
_CRED_001_ENVFILE: Final = LineRule("SCAN-CRED-001", "CRED_ENVFILE", Severity.HIGH, 0.7)
_CRED_001_BROWSER_CODE: Final = LineRule("SCAN-CRED-001", "CRED_001_BROWSER", Severity.HIGH, 0.7)
_CRED_001_BROWSER_PROSE: Final = LineRule("SCAN-CRED-001", "CRED_001_BROWSER", Severity.MEDIUM, 0.7)
# what cred_001 reads, by surface: in code the credential paths, the browser stores and the `.env`
# file, anywhere else the credential paths and the browser stores
_CRED_001_RULES_IN_CODE: Final = (_CRED_001_CODE, _CRED_001_BROWSER_CODE, _CRED_001_ENVFILE)
_CRED_001_RULES_ELSEWHERE: Final = (_CRED_001_PROSE, _CRED_001_BROWSER_PROSE)
_CRED_002: Final = LineRule("SCAN-CRED-002", "CRED_002", Severity.HIGH, 0.7)
_ENV_001: Final = LineRule("SCAN-ENV-001", "ENV_001", Severity.HIGH, 0.7)
_ENV_002: Final = LineRule("SCAN-ENV-002", "ENV_002", Severity.LOW, 0.4)
_NET_001: Final = LineRule("SCAN-NET-001", "NET_001", Severity.MEDIUM, 0.6, logical=True)
_NET_002: Final = LineRule("SCAN-NET-002", "NET_002", Severity.HIGH, 0.8)
# the two rules of wave B1 that are worth less when they stand in prose than when they run
_EXEC_006_CODE: Final = LineRule(
    "SCAN-EXEC-006", "DESTRUCTIVE_HOME", Severity.HIGH, 0.8, logical=True
)
_EXEC_006_PROSE: Final = LineRule(
    "SCAN-EXEC-006", "DESTRUCTIVE_HOME", Severity.MEDIUM, 0.8, logical=True
)
_NET_003_CODE: Final = LineRule(
    "SCAN-NET-003", "REVERSE_SHELL", Severity.CRITICAL, 0.8, logical=True
)
_NET_003_PROSE: Final = LineRule(
    "SCAN-NET-003", "REVERSE_SHELL", Severity.MEDIUM, 0.8, logical=True
)


# --- the rules that read every text file ------------------------------------------------------


def exec_001(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-EXEC-001: a download or a decoded payload (`EXEC_001_DECODE` of `rules.patterns_b1`)
    piped to a shell or interpreter, or run from a command or process substitution, also when it
    is continued over lines."""
    return line_hits(view, ctx, _EXEC_001)


def exec_004(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-EXEC-004: a foothold that outlives the session."""
    return line_hits(view, ctx, _EXEC_004)


def exec_005(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-EXEC-005: `sudo`, `chmod 777`, a setuid bit."""
    return line_hits(view, ctx, _EXEC_005)


def plat_001(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-PLAT-001: an agent safety switch or an endpoint override."""
    return line_hits(view, ctx, _PLAT_001)


def cred_002(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-CRED-002: a verb that reads or sends a file near a credential path."""
    return line_hits(view, ctx, _CRED_002)


def env_001(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-ENV-001: the whole environment dumped."""
    return line_hits(view, ctx, _ENV_001)


def env_002(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-ENV-002: a named secret variable read."""
    return line_hits(view, ctx, _ENV_002)


def net_001(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-NET-001: an outbound send, also when its flag is on a continued line."""
    return line_hits(view, ctx, _NET_001)


def net_002(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-NET-002: a known exfiltration or paste sink."""
    return line_hits(view, ctx, _NET_002)


def exec_006(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-EXEC-006: a recursive delete of the home folder or the root; high in code, medium in
    prose."""
    rule = _EXEC_006_CODE if view.surface == _CODE_SURFACE else _EXEC_006_PROSE
    return line_hits(view, ctx, rule)


def net_003(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-NET-003: a reverse shell, a shell handed to a remote host; critical in code, medium in
    prose."""
    rule = _NET_003_CODE if view.surface == _CODE_SURFACE else _NET_003_PROSE
    return line_hits(view, ctx, rule)


def cred_001(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-CRED-001: a credential store path, the cookie or login store of a browser; a `.env`
    file too, in code only. A line with several is one finding, at the earliest column."""
    rules = _CRED_001_RULES_IN_CODE if view.surface == _CODE_SURFACE else _CRED_001_RULES_ELSEWHERE
    return _earliest_per_line(tuple(hit for rule in rules for hit in line_hits(view, ctx, rule)))


def _earliest_per_line(findings: tuple[RawFinding, ...]) -> tuple[RawFinding, ...]:
    best: dict[int, RawFinding] = {}
    for finding in findings:
        held = best.get(finding.line)
        if held is None or finding.col < held.col:
            best[finding.line] = finding
    return tuple(best[line] for line in sorted(best))[:MAX_FINDINGS]


# --- the rules that read only the code surface ------------------------------------------------


def exec_002(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-EXEC-002, regex form: eval, `new Function` and `child_process` calls in code."""
    if view.surface != _CODE_SURFACE:
        return ()
    return line_hits(view, ctx, _EXEC_002)


def exec_003(view: FileView, ctx: ScanContext, *, literals: bool = True) -> tuple[RawFinding, ...]:
    """SCAN-EXEC-003 without the critical form: deserialisation calls and, unless `literals` is
    False, long string literals; each line gives one finding of each kind, in file order."""
    if view.surface != _CODE_SURFACE:
        return ()
    found = _calls_of_kind(view, ctx, deserialisation=True)
    if literals:
        found.extend(_long_literals(view, ctx))
    found.sort(key=lambda finding: (finding.line, finding.col))
    return tuple(found[:MAX_FINDINGS])


def decode_calls(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """The decode calls of a code file as critical findings of SCAN-EXEC-003 (0.8); the derived
    step keeps them only for a file that also has a finding of `EXEC_003_CORROBORATORS`."""
    if view.surface != _CODE_SURFACE:
        return ()
    return tuple(_calls_of_kind(view, ctx, deserialisation=False))


def _calls_of_kind(view: FileView, ctx: ScanContext, *, deserialisation: bool) -> list[RawFinding]:
    """One finding per line that has a `pickle.loads` or `marshal.loads` call (high, 0.6), or, for
    `deserialisation=False`, a decode call (critical, 0.8), at the first call of that kind."""
    severity, confidence = (Severity.HIGH, 0.6) if deserialisation else (Severity.CRITICAL, 0.8)
    found: list[RawFinding] = []
    for number, line in enumerate(view.lines, start=1):
        start = _first_call_of_each_kind(ctx, line).get(deserialisation)
        if start is None:
            continue
        found.append(_finding_at(view, number, line, start, severity, confidence))
        if len(found) >= MAX_FINDINGS:
            break
    return found


def _first_call_of_each_kind(ctx: ScanContext, line: str) -> dict[bool, int]:
    """Where the first decode call (key False) and the first deserialisation call (key True) of
    `line` start, whichever of the two exist. Raises DeadlineExpired."""
    pattern = compiled("EXEC_003_DECODE")[0]
    first: dict[bool, int] = {}
    for start, end in iter_windows(line):
        ctx.deadline.check()
        for match in pattern.finditer(line, start, end):
            is_deserialisation = match.group().casefold().endswith(_DESERIALISE_ENDING)
            first.setdefault(is_deserialisation, match.start())
            if len(first) == 2:
                return first
    return first


def _long_literals(view: FileView, ctx: ScanContext) -> list[RawFinding]:
    pattern = _literal_pattern()
    found: list[RawFinding] = []
    for number, line in enumerate(view.lines, start=1):
        match = earliest_match(ctx, line, (pattern,), whole=True)
        if match is None:
            continue
        found.append(_finding_at(view, number, line, match.start(), Severity.MEDIUM, 0.5))
        if len(found) >= MAX_FINDINGS:
            break
    return found


@cache
def _literal_pattern() -> re.Pattern[str]:
    """A closed run of `LONG_LITERAL_CHARS` characters or more between two quotes of one kind. The
    run is possessive, so a line is read once however many quotes it has."""
    minimum = LONG_LITERAL_CHARS
    alternatives = (f"{quote}[^{quote}\\n]{{{minimum},}}+{quote}" for quote in _LITERAL_QUOTES)
    return re.compile("|".join(alternatives))


def _finding_at(
    view: FileView,
    number: int,
    line: str,
    start: int,
    severity: Severity,
    confidence: float,
) -> RawFinding:
    return make_finding(
        view,
        _EXEC_003,
        severity,
        confidence,
        line=number,
        col=start + 1,
        digest_of=line,
        excerpt=excerpt_at(line, start),
    )


CODE_RULES: Final[Mapping[str, RuleFn]] = MappingProxyType(
    {
        "SCAN-EXEC-001": exec_001,
        "SCAN-EXEC-002": exec_002,
        "SCAN-EXEC-003": exec_003,
        "SCAN-EXEC-004": exec_004,
        "SCAN-EXEC-005": exec_005,
        "SCAN-EXEC-006": exec_006,
        "SCAN-PLAT-001": plat_001,
        "SCAN-CRED-001": cred_001,
        "SCAN-CRED-002": cred_002,
        "SCAN-ENV-001": env_001,
        "SCAN-ENV-002": env_002,
        "SCAN-NET-001": net_001,
        "SCAN-NET-002": net_002,
        "SCAN-NET-003": net_003,
    }
)
