"""The opt-in adapter around `claude plugin validate <plugin root> --json` (S01 2 and 7, D-S01-18).

This is the one place of the lint code that starts a process, and it starts one program: `claude`,
with `plugin validate <absolute plugin root> --json` (and `--version`, to say which claude it was).
The program is Claude Code's own validator: it runs no model and spends no money, and nothing
the plugin says is run by this adapter.

How the program is started: an argument list and `shell=False`, never `--strict`; a path that
starts with a hyphen is refused before anything starts (it could pass for an option); the
standard input is `/dev/null` and the standard error is dropped; the environment is exactly
`PATH`, `HOME`, `LANG`, `LC_ALL` and `TMPDIR` (those of them that are set) plus
`CLAUDE_CONFIG_DIR`, which names a fresh empty folder made for this run and removed after it, and
the program runs in that folder, so the configuration of the user and the settings of the working
folder are not read (KU-S01-3 asks whether that is enough; it is the plan, not a proof). The
program gets 30 seconds (`--version` 10) and what it started is ended with it. What it prints is
read as JSON whatever the exit status, since `1` means "the validation failed" and the JSON is
still printed; up to one mebibyte of it.

The program is looked up by bare name only on the absolute folders of PATH, never in the working
folder: an empty or relative entry of PATH is passed over. The PATH the program gets is not changed.

What comes back is an outcome, never an error: `ok` with the findings, or `skipped` with the
reason (no `claude` on the path, one that cannot be started, a timeout, an exit status other than
0 or 1, output that is too big, is not JSON or is JSON of a shape this adapter does not know). The
rule SK-EXT-001 turns a skip into a skipped rule and the run stays complete: an adapter that could
not run must not fail a gate, and must not pass one either, so its reason is shown.

What is read of the JSON: `success` (a boolean), `manifest` and every item of `contents`, each an
object with a list `errors` and a list `warnings` (and a `file`). An entry is an object with a
`message` (and, if they are text, a `path` and a `code`) or plain text. An `errors` entry is a
finding of severity `error`, a `warnings` entry one of severity `warn`, at line 1 column 1 of the
file the block names as a path below the plugin root (the manifest when it names none that is
inside), with `data` of `code` and `path`. A message is cut to 500 characters and a path to 80. A
`success` of false with no error listed is a skip, not a pass. The `directory` block, the program's
view of a marketplace listing, is not read.
"""

import contextlib
import json
import os
import posixpath
import re
import shutil
import signal
import subprocess
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Final, Literal

from yakiire.core.lint.models import Finding
from yakiire.core.lint.rules.fields import shown
from yakiire.core.lint.rules.plugin import MANIFEST_FILE
from yakiire.core.skillfmt.constants import Severity
from yakiire.core.skillfmt.errors import UsageError
from yakiire.core.terminal import printable

CLAUDE_BINARY: Final = "claude"
VALIDATE_TIMEOUT_S: Final = 30.0
VERSION_TIMEOUT_S: Final = 10.0
MAX_OUTPUT_BYTES: Final = 1_048_576
MAX_MESSAGE_CHARS: Final = 500
ENV_ALLOW_LIST: Final = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR")
CONFIG_DIR_ENV: Final = "CLAUDE_CONFIG_DIR"
SANDBOX_PREFIX: Final = "yakiire-claude-"
RULE_ID: Final = "SK-EXT-001"
SOURCE: Final = "claude-plugin-validate"

_VALIDATE_WORDS: Final = ("plugin", "validate")
_JSON_FLAG: Final = "--json"
_VERSION_FLAG: Final = "--version"
_VALIDATE_LABEL: Final = "claude plugin validate"
_OK_STATUSES: Final = (0, 1)
_LISTS: Final[tuple[tuple[str, Severity], ...]] = (("errors", "error"), ("warnings", "warn"))
_VERSION_RE: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]{0,32}")


@dataclass(frozen=True, slots=True)
class ValidateOutcome:
    """What a run of the adapter came to: `ok` with `findings`, or `skipped` with the `reason` (a
    sentence for stderr) and no findings. `version` is the number `claude --version` printed,
    None when it printed none or could not be asked."""

    status: Literal["ok", "skipped"]
    findings: tuple[Finding, ...] = ()
    reason: str | None = None
    version: str | None = None


class _Unavailable(Exception):
    """The program gave no answer the adapter can use; the message is the reason of the skip."""


@dataclass(frozen=True, slots=True, eq=False)
class _Sandbox:
    """The environment and the folder a call of the program gets."""

    env: Mapping[str, str]
    cwd: str


# --- the public calls ----------------------------------------------------------------------------


def run_validate(
    plugin_root: os.PathLike[str] | str,
    *,
    claude_bin: str | None = None,
    timeout_s: float = VALIDATE_TIMEOUT_S,
) -> ValidateOutcome:
    """Run `claude plugin validate` on `plugin_root` and map what it printed (see the module).

    `claude_bin` is the program (a path, or a name looked up on PATH; `claude` by default).
    Raises UsageError for a root that starts with a hyphen, ValueError for a timeout that is not
    positive and OSError when no temporary folder can be made; whatever the program does, nothing
    else.
    """
    _require_positive(timeout_s)
    root = _absolute_root(plugin_root)
    program = _find(claude_bin)
    if program is None:
        return _skipped(_not_found(claude_bin))
    with _sandbox() as sandbox:
        version = _version(program, sandbox, VERSION_TIMEOUT_S)
        try:
            printed = _validate(program, root, sandbox, timeout_s)
            findings = _read(_document(printed), root)
        except _Unavailable as error:
            return _skipped(str(error), version)
    return ValidateOutcome("ok", findings, None, version)


def claude_version(
    claude_bin: str | None = None, *, timeout_s: float = VERSION_TIMEOUT_S
) -> str | None:
    """The version number `claude --version` prints (`2.1.337` of `2.1.337 (Claude Code)`), or
    None when the program cannot be found or run, exits with a status other than 0, prints more
    than the cap, takes longer than `timeout_s` or prints no number first."""
    _require_positive(timeout_s)
    program = _find(claude_bin)
    if program is None:
        return None
    with _sandbox() as sandbox:
        return _version(program, sandbox, timeout_s)


# --- starting the program ------------------------------------------------------------------------


def _require_positive(timeout_s: float) -> None:
    if not timeout_s > 0:
        raise ValueError(f"timeout_s must be positive, got {timeout_s}")


def _absolute_root(plugin_root: os.PathLike[str] | str) -> str:
    text = os.fspath(plugin_root)
    if text.startswith("-"):
        raise UsageError(f"a path must not start with a hyphen: {printable(text)}")
    return os.path.abspath(text)


def _program_name(claude_bin: str | None) -> str:
    return CLAUDE_BINARY if claude_bin is None else claude_bin


def _absolute_entries(path_text: str) -> str:
    """The entries of a PATH text that are absolute folders, in their order. An empty entry means
    the working folder and a relative one a folder below it, so both are dropped."""
    return os.pathsep.join(item for item in path_text.split(os.pathsep) if os.path.isabs(item))


def _on_absolute_folders(name: str) -> str | None:
    """The first `name` on an absolute folder of PATH. Each folder is given with the name: for a
    bare name Windows searches the working folder first, even when a search path is passed."""
    # with no PATH at all the system default is read the same way, its `.` entry dropped
    for folder in _absolute_entries(os.environ.get("PATH", os.defpath)).split(os.pathsep):
        if folder:
            found = shutil.which(os.path.join(folder, name))
            if found is not None:
                return found
    return None


def _find(claude_bin: str | None) -> str | None:
    """The absolute path of the program, or None. It is made absolute here because the program is
    started in another folder, where a relative path would lead somewhere else."""
    name = _program_name(claude_bin)
    # a name with a folder part was chosen by the caller and is looked for where it says
    found = shutil.which(name) if os.path.dirname(name) else _on_absolute_folders(name)
    return None if found is None else os.path.abspath(found)


def _not_found(claude_bin: str | None) -> str:
    return f'claude was not found or cannot be run: "{printable(_program_name(claude_bin))}"'


def _skipped(reason: str, version: str | None = None) -> ValidateOutcome:
    return ValidateOutcome("skipped", (), reason, version)


@contextmanager
def _sandbox() -> Iterator[_Sandbox]:
    """A fresh empty folder, the configuration folder and the working folder of the program, and
    the environment of the program: the allow-listed variables and where the folder is."""
    with tempfile.TemporaryDirectory(prefix=SANDBOX_PREFIX) as folder:
        env = {name: os.environ[name] for name in ENV_ALLOW_LIST if name in os.environ}
        env[CONFIG_DIR_ENV] = folder
        yield _Sandbox(env, folder)


def _execute(argv: Sequence[str], sandbox: _Sandbox, timeout_s: float) -> tuple[int, bytes]:
    """Run `argv` and return its exit status and what it printed to standard output."""
    try:
        process = subprocess.Popen(
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=sandbox.env,
            cwd=sandbox.cwd,
            start_new_session=True,
        )
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise _Unavailable(f"claude could not be started: {reason}") from error
    with process:
        try:
            stdout, _ = process.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            _end_group(process)
            raise _Unavailable(f"claude timed out after {timeout_s:g} s") from None
    if len(stdout) > MAX_OUTPUT_BYTES:
        raise _Unavailable(f"claude printed more than {MAX_OUTPUT_BYTES:,} bytes")
    return process.returncode, stdout


def _end_group(process: subprocess.Popen[bytes]) -> None:
    """Kill the process and everything it started: the program leads a session of its own."""
    # a group that is already gone (or whose leader is only a zombie) leaves nothing to end
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)


def _validate(program: str, root: str, sandbox: _Sandbox, timeout_s: float) -> bytes:
    argv = [program, *_VALIDATE_WORDS, root, _JSON_FLAG]
    status, printed = _execute(argv, sandbox, timeout_s)
    if status not in _OK_STATUSES:
        raise _Unavailable(f"{_VALIDATE_LABEL} exited with status {status}")
    return printed


def _version(program: str, sandbox: _Sandbox, timeout_s: float) -> str | None:
    try:
        status, printed = _execute([program, _VERSION_FLAG], sandbox, timeout_s)
    except _Unavailable:
        # a version that cannot be read is no reason to give up the validation
        return None
    if status != 0:
        return None
    first_line = printed.decode("utf-8", errors="replace").strip().partition("\n")[0]
    found = _VERSION_RE.match(first_line)
    return None if found is None else found.group()


# --- reading what it printed ---------------------------------------------------------------------


def _drift(detail: str) -> _Unavailable:
    return _Unavailable(f"{_VALIDATE_LABEL} printed JSON this adapter does not know: {detail}")


def _document(printed: bytes) -> dict[str, object]:
    try:
        document = json.loads(printed.decode("utf-8"))
    except (ValueError, RecursionError):
        # a ValueError is bytes that are not UTF-8 or text that is not JSON; the recursion limit
        # is what a document nested thousands of levels deep runs into
        raise _Unavailable(f"{_VALIDATE_LABEL} did not print JSON") from None
    if not isinstance(document, dict):
        raise _drift("the top level is not an object")
    return document


def _read(document: dict[str, object], root: str) -> tuple[Finding, ...]:
    if not isinstance(document.get("success"), bool):
        raise _drift("success is missing or not a boolean")
    manifest = document.get("manifest")
    if not isinstance(manifest, dict):
        raise _drift("manifest is missing or not an object")
    contents = document.get("contents")
    if not isinstance(contents, list):
        raise _drift("contents is missing or not a list")
    roots = (root, os.path.realpath(root))
    blocks = [("manifest", manifest)]
    blocks.extend((f"contents[{index}]", item) for index, item in enumerate(contents))
    found = tuple(item for where, block in blocks for item in _block(where, block, roots))
    if document["success"] is False and not any(item.severity == "error" for item in found):
        raise _drift("success is false but no error is listed")
    return found


def _block(where: str, block: object, roots: tuple[str, ...]) -> Iterator[Finding]:
    if not isinstance(block, dict):
        raise _drift(f"{where} is not an object")
    file = _anchor(block.get("file"), roots)
    for key, severity in _LISTS:
        entries = block.get(key)
        if not isinstance(entries, list):
            raise _drift(f"{where}.{key} is missing or not a list")
        for index, entry in enumerate(entries):
            yield _finding(f"{where}.{key}[{index}]", entry, severity, file)


def _finding(where: str, entry: object, severity: Severity, file: str) -> Finding:
    message: object
    path: object
    code: object
    if isinstance(entry, str):
        message, path, code = entry, None, None
    elif isinstance(entry, dict):
        message, path, code = entry.get("message"), entry.get("path"), entry.get("code")
    else:
        raise _drift(f"{where} is neither text nor an object")
    if not isinstance(message, str) or not message.strip():
        raise _drift(f"{where} has no message")
    return Finding(
        rule_id=RULE_ID,
        severity=severity,
        message=shown(message, MAX_MESSAGE_CHARS),
        file=file,
        line=1,
        col=1,
        data={
            "code": code if isinstance(code, str) else None,
            "path": shown(path) if isinstance(path, str) else "",
        },
        source=SOURCE,
    )


def _anchor(reported: object, roots: tuple[str, ...]) -> str:
    """The file a block names as a path below the plugin root; the manifest when it names none
    there (nothing, a blank, the folder itself, a file outside it or a path that climbs out)."""
    if not isinstance(reported, str) or not reported.strip():
        return MANIFEST_FILE
    rest = _inside(reported, roots) if posixpath.isabs(reported) else reported
    if rest is None:
        return MANIFEST_FILE
    plain = posixpath.normpath(rest)
    if plain in (".", "..") or plain.startswith(("../", "/")):
        return MANIFEST_FILE
    return plain


def _inside(path: str, roots: tuple[str, ...]) -> str | None:
    """`path` below the first of `roots` that holds it (whole names, not a shared prefix)."""
    for root in roots:
        prefix = root.rstrip("/") + "/"
        if path.startswith(prefix):
            return path[len(prefix) :]
    return None
