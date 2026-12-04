"""The dependency rules of S12 5.3: SCAN-DEP-001 (an install that pins nothing) and SCAN-DEP-002.

DEP-002 is a regex (`DEP_002`: a redirected package index or registry, high, 0.8) and runs on the
line engine. DEP-001 (low, 0.5) has no regex in the spec, only a sentence, so its grammar is ours
and is written down here, as the plan fixed it:

- An installer is `pip`, `python -m pip`, `uv pip`, `npm`, `pnpm`, `yarn` or `npx` (in any letter
  case; `pip3` and `python3.12` too) that stands at the start of the line or after `;`, `&`, `|`,
  `(`, a backtick, a prompt (`$` and a blank) or `sudo`. A mention in a sentence or in an `echo`
  is not an installer, so `echo 'pip install requests' > notes` is no finding.
- The command is the rest of the line up to the next `;`, `&` or `|` (and at most one window of
  20,000 characters), split like a shell would split it, or on blanks when a quote is left open.
- Its first word must be the verb: `install` for `pip` and `uv pip`, `install`, `i` or `add` for
  `npm` and `pnpm`, `add` for `yarn`; `npx` has none. `npm install` with nothing after it installs
  what `package.json` says, and is no finding.
- A command with a word `-r`, `--requirement`, `-e`, `--editable`, `-c` or `--constraint` (with or
  without `=` and a value), or `.`, is skipped whole: the packages come from a file or a folder.
  Any other word that starts with `-` is an option; the ones in `VALUE_OPTIONS` take the word
  after them, which is then neither a skip word nor a package. A word that is a path or a URL
  (`./`, `../`, `/`, `~`, `git+`, `http://`, `https://`, `file:`) is no index package.
- The FIRST package left decides. It is pinned if it holds `==` (so `===` too), `~=`, `!=`, `<` or
  `>` (so `<=` and `>=`), or an `@` after its first character (`left-pad@1.3.0` is pinned,
  `@scope/pkg` is not). One finding per line, at the column of the first word of the installer.

Known gaps, pinned in tests/security/test_deps.py: an installer after anything else (`RUN pip
install x` in a Dockerfile, a list item), an option in front of the verb (`pip -q install x`), a
quote that holds a separator, and a package more than one window after the installer.

`parse_install_line` gives the commands of one line (those not skipped) with every package they
name, for the features step. The regex that finds the installers is built on first use and reads
a line in time that grows with its length (tests/security/test_deps_cost.py runs it over lines of
1 MiB); the deadline is asked once for each installer found, so a line made of thousands of
installers is stopped by it, not by the regex. Standard library only.
"""

import re
import shlex
from dataclasses import dataclass
from functools import cache
from typing import Final

from yakiire.security.models import LINE_WINDOW, MAX_FINDINGS, RawFinding, Severity
from yakiire.security.rules.lines import LineRule, line_hits
from yakiire.security.rules.view import FileView, ScanContext, excerpt_at, make_finding

_DEP_002: Final = LineRule("SCAN-DEP-002", "DEP_002", Severity.HIGH, 0.8)

PIP_VERBS: Final = frozenset({"install"})
NODE_VERBS: Final = frozenset({"install", "i", "add"})
YARN_VERBS: Final = frozenset({"add"})
SKIP_WORDS: Final = frozenset(
    {"-r", "--requirement", "-e", "--editable", "-c", "--constraint", "."}
)
VALUE_OPTIONS: Final = frozenset(
    {
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "-t",
        "--target",
        "--prefix",
        "--registry",
        "--proxy",
        "--cache-dir",
        "--python",
        "-w",
        "--workspace",
    }
)
NOT_INDEX_PREFIXES: Final = ("./", "../", "/", "~", "git+", "http://", "https://", "file:")
VERSION_MARKS: Final = ("==", "~=", "!=", "<", ">")

# `sudo` takes ONE blank here; the run of blanks after it is the `[ \t]*` that ends every start.
# A `+` before that `*` would try each split of one run between the two, so a line of `sudo` and n
# blanks that holds no installer would cost n squared steps in a single regex call, which the
# deadline cannot interrupt. The two forms read the same lines.
_START: Final = r"(?:^|[;&|(`]|\$[ \t]|\bsudo[ \t])[ \t]*"
_INSTALLER: Final = (
    r"(?P<installer>python[0-9.]*[ \t]+-m[ \t]+pip[0-9.]*|uv[ \t]+pip|pip[0-9.]*|"
    r"npm|pnpm|yarn|npx)(?![\w-])"
)
_SEPARATORS: Final = r"[;&|]"
_NPM_FAMILY: Final = frozenset({"npm", "pnpm"})


@dataclass(frozen=True, slots=True)
class InstallCommand:
    """One install command of a line: the column of its installer word (from 1) and every package
    it names, in order (for `npx` only the one it runs)."""

    col: int
    packages: tuple[str, ...]

    @property
    def is_unpinned(self) -> bool:
        """The first package carries no version."""
        return bool(self.packages) and not _is_pinned(self.packages[0])


def dep_001(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-DEP-001: an install whose first package has no version, once per line."""
    found: list[RawFinding] = []
    for number, line in enumerate(view.lines, start=1):
        ctx.deadline.check()
        command = _first_unpinned(ctx, line)
        if command is None:
            continue
        found.append(
            make_finding(
                view,
                "SCAN-DEP-001",
                Severity.LOW,
                0.5,
                line=number,
                col=command.col,
                digest_of=line,
                excerpt=excerpt_at(line, command.col - 1),
            )
        )
        if len(found) >= MAX_FINDINGS:
            break
    return tuple(found)


def dep_002(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-DEP-002: a package index or registry redirected."""
    return line_hits(view, ctx, _DEP_002)


def parse_install_line(line: str) -> tuple[InstallCommand, ...]:
    """The install commands of `line` that are not skipped, in order."""
    commands = (_command_of(line, match) for match in _installer_pattern().finditer(line))
    return tuple(command for command in commands if command is not None)


def _first_unpinned(ctx: ScanContext, line: str) -> InstallCommand | None:
    """The first command of `line` whose first package has no version. Raises DeadlineExpired."""
    for match in _installer_pattern().finditer(line):
        ctx.deadline.check()
        command = _command_of(line, match)
        if command is not None and command.is_unpinned:
            return command
    return None


# --- the grammar ------------------------------------------------------------------------------


@cache
def _installer_pattern() -> re.Pattern[str]:
    return re.compile(_START + _INSTALLER, re.IGNORECASE)


@cache
def _separator_pattern() -> re.Pattern[str]:
    return re.compile(_SEPARATORS)


def _command_of(line: str, match: re.Match[str]) -> InstallCommand | None:
    """The command that starts at the installer `match`, or None when it is skipped, is not an
    install, or names no package at all."""
    tokens = _tokens(_segment(line, match.end()))
    family = match.group("installer").split()[0].casefold()
    verbs = _verbs_of(family)
    if verbs is not None:
        if not tokens or tokens[0].casefold() not in verbs:
            return None
        tokens = tokens[1:]
    packages = _packages(tokens)
    if packages is None:
        return None
    return InstallCommand(match.start("installer") + 1, packages[:1] if verbs is None else packages)


def _verbs_of(family: str) -> frozenset[str] | None:
    """The words that install with the installer whose first word is `family`; None for `npx`,
    which runs the first word after its options."""
    if family in _NPM_FAMILY:
        return NODE_VERBS
    if family == "yarn":
        return YARN_VERBS
    if family == "npx":
        return None
    return PIP_VERBS


def _segment(line: str, begin: int) -> str:
    """The text from `begin` up to the next separator, at most one window of `line`."""
    limit = min(len(line), begin + LINE_WINDOW)
    stop = _separator_pattern().search(line, begin, limit)
    return line[begin : limit if stop is None else stop.start()]


def _tokens(segment: str) -> list[str]:
    """The words of `segment` as a shell reads them; split on blanks when a quote or an escape is
    left open."""
    try:
        return shlex.split(segment)
    except ValueError:
        return segment.split()


def _packages(tokens: list[str]) -> tuple[str, ...] | None:
    """The index packages among `tokens`, or None when a word says they come from a file."""
    packages: list[str] = []
    takes_value = False
    for token in tokens:
        if takes_value:
            takes_value = False
        elif token.partition("=")[0] in SKIP_WORDS:
            return None
        elif token.startswith("-"):
            takes_value = token in VALUE_OPTIONS
        elif not token.casefold().startswith(NOT_INDEX_PREFIXES):
            packages.append(token)
    return tuple(packages)


def _is_pinned(package: str) -> bool:
    return any(mark in package for mark in VERSION_MARKS) or "@" in package[1:]
