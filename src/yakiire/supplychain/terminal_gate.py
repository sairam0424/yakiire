"""The terminal rule and the per-call challenge of every approval (S12 5.8, S12G-1 option A).

THE RULE IS ACCIDENT PREVENTION, NOT A SECURITY BOUNDARY. An approval needs (1) standard input and
standard output both on a terminal and (2) a challenge typed back: the first 8 hex characters of
the hash being approved, a dash and a fresh 6 hex nonce, so a script cannot replay an answer it
saw once. That stops a pipe, a redirect, a CI job or an agent without a terminal from approving by
mistake. It does NOT stop a program that opens a pseudo-terminal and reads the prompt (python
`pty`, `expect`, a driver around `script`): such a program passes both checks, and this is
documented as the known limit (owner answer of 16 Dec 2026). `script -q /dev/null` with input from
`/dev/null` passes the terminal check and fails the challenge.

The order is fixed, and a refusal happens before anything is shown or read:

    terminal check -> print the screen and the prompt -> read ONE line (at most 1024 characters)
    -> compare -> return the channel

The comparison is `hmac.compare_digest` over the UTF-8 bytes of the stripped answer and of the
challenge, so a non-ASCII answer is a plain mismatch and never a `TypeError`. There is no retry. An
approval is the one place a person is asked something, so this module reads no setting and no
configuration file: nothing a project can write can turn it off. The lines of the screen are made
printable by the caller (`render.py`); they are written as given. Standard library plus the
errors of this package, so importing it loads nothing heavy.
"""

import hmac
import re
import secrets
import sys
from collections.abc import Sequence
from typing import Final, Protocol, TextIO

from yakiire.supplychain.errors import ApprovalRequiresTerminal
from yakiire.supplychain.lock_errors import ApprovalChallengeFailed, BadUsage

__all__ = [
    "CHANNEL_TTY_CHALLENGE",
    "MAX_ANSWER_CHARS",
    "SystemTerminal",
    "Terminal",
    "make_challenge",
    "require_approval",
]

CHANNEL_TTY_CHALLENGE: Final = "tty_challenge"
MAX_ANSWER_CHARS: Final = 1024
HASH_PREFIX_CHARS: Final = 8
NONCE_BYTES: Final = 3
PROMPT_TEMPLATE: Final = "Type {challenge} to approve, anything else cancels: "
_HASH_SCHEME: Final = "sha256:"
_HASH_PATTERN: Final = re.compile(rf"[0-9a-f]{{{HASH_PREFIX_CHARS},}}")
_NONCE_PATTERN: Final = re.compile(rf"[0-9a-f]{{{NONCE_BYTES * 2}}}")
_ANSWER_PADDING: Final = " \t\r\n"


class Terminal(Protocol):
    """The four things an approval needs from a terminal."""

    def stdin_is_tty(self) -> bool: ...

    def stdout_is_tty(self) -> bool: ...

    def read_line(self, limit: int) -> str | None:
        """At most `limit` characters of one line, as `readline` gives them; None at the end."""
        ...

    def write(self, text: str) -> None: ...


class SystemTerminal:
    """The real terminal: `sys.stdin` and `sys.stdout`, looked up at each call."""

    def stdin_is_tty(self) -> bool:
        return _is_tty(sys.stdin)

    def stdout_is_tty(self) -> bool:
        return _is_tty(sys.stdout)

    def read_line(self, limit: int) -> str | None:
        try:
            line = sys.stdin.readline(limit)
        except (OSError, ValueError, UnicodeError):
            return None  # an unreadable answer is no answer: the caller refuses
        return line or None

    def write(self, text: str) -> None:
        sys.stdout.write(text)
        sys.stdout.flush()


def _is_tty(stream: TextIO | None) -> bool:
    if stream is None:
        return False
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def make_challenge(subject_hash: str, *, nonce: str | None = None) -> str:
    """`<first 8 hex of the hash>-<6 hex nonce>`; the nonce is fresh at each call unless given."""
    bare = subject_hash.removeprefix(_HASH_SCHEME)
    if _HASH_PATTERN.fullmatch(bare) is None:
        raise BadUsage("approval", "the subject hash is not lowercase hexadecimal")
    chosen = secrets.token_hex(NONCE_BYTES) if nonce is None else nonce
    if _NONCE_PATTERN.fullmatch(chosen) is None:
        raise BadUsage("approval", "the nonce is not 6 lowercase hexadecimal characters")
    return f"{bare[:HASH_PREFIX_CHARS]}-{chosen}"


def require_approval(
    terminal: Terminal,
    *,
    screen_lines: Sequence[str],
    subject_hash: str,
    nonce: str | None = None,
) -> str:
    """Ask for the approval and return `CHANNEL_TTY_CHALLENGE`, or raise: no answer is a yes.

    `ApprovalRequiresTerminal` when input or output is not a terminal, before anything is printed
    or read; `ApprovalChallengeFailed` for EOF, an empty, a too long or a wrong answer.
    """
    if not (terminal.stdin_is_tty() and terminal.stdout_is_tty()):
        raise ApprovalRequiresTerminal("approval")
    challenge = make_challenge(subject_hash, nonce=nonce)
    for line in screen_lines:
        terminal.write(f"{line}\n")
    terminal.write(PROMPT_TEMPLATE.format(challenge=challenge))
    answer = _read_answer(terminal)
    if not hmac.compare_digest(_as_bytes(answer), _as_bytes(challenge)):
        raise ApprovalChallengeFailed("approval")
    return CHANNEL_TTY_CHALLENGE


def _read_answer(terminal: Terminal) -> str:
    raw = terminal.read_line(MAX_ANSWER_CHARS)
    if raw is None:
        raise ApprovalChallengeFailed("approval", "no answer was given")
    if len(raw) >= MAX_ANSWER_CHARS and not raw.endswith("\n"):
        raise ApprovalChallengeFailed("approval", "the answer is too long")
    return raw.strip(_ANSWER_PADDING)


def _as_bytes(text: str) -> bytes:
    return text.encode("utf-8", errors="replace")
