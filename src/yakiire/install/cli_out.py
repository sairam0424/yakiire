"""The one place the installer apps print (R-2): every string is scrubbed on its way out.

`say` and `say_json` are the only printing functions of the six apps; a static test pins that no
other new module calls `typer.echo`, `print` or writes to a stream. A skill name, a frontmatter
line, the stderr of an agent command or a path can all carry an escape sequence, a forged
`error:` line, a bidirectional override, a lone surrogate or a NUL, so the text is scrubbed
here, once, at the last step.

The scrub is `errors.scrub_text`: it is `core.terminal.printable` without the doubling of a
backslash. It is not followed by a second `printable` pass: that would turn the visible escape of
an unsafe character (`\\x1b`) into `\\\\x1b`, and an `InstallError` message has been through
`scrub_text` already, so the one pass is idempotent where two passes are not.

`say` prints ONE line: a newline inside the text is shown as the two characters backslash and
`n`, so a message can never forge a second line. A caller with several lines calls `say` once per
line. `say_json` prints one compact line of JSON with every string scrubbed and every non-ASCII
character escaped, so the line is plain ASCII.
"""

import json

import typer

from yakiire.install.errors import scrub_text, scrub_value


def scrubbed(text: str) -> str:
    """`text` with every character that could drive a terminal shown as a visible escape."""
    return scrub_text(text)


def say(text: str, *, err: bool = False) -> None:
    """Print `text` as one scrubbed line, on stderr when `err` is true."""
    typer.echo(scrubbed(text), err=err)


def say_json(value: object, *, err: bool = False) -> None:
    """Print `value` as one compact line of ASCII JSON; every string in it is scrubbed first.

    The value holds only JSON types (a mapping, list or tuple of str, int, float, bool or None);
    a NaN or an object JSON cannot hold raises, and `guarded` shows that as an internal error.
    """
    line = json.dumps(scrub_value(value), separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    typer.echo(line, err=err)
