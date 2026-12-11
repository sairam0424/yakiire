"""The hook commands that a plugin scan still reads as text only, one gap at a time.

The commands of the hooks of a plugin are decoded from their JSON strings when they stand in
`hooks/hooks.json` or in the `hooks` key of the manifest, and the hook is of the type `command`
(review findings RULES-1, DOCS-1 and RULES-2; `test_hook_commands_scan.py`). What is left is the
list of the last verifier of that work, and SECURITY.md names each item: a hooks file that the
manifest names by a path (a string or a list), JSON that the parser of the standard library
refuses, a file that is no object or is nested too deeply, a hook with no `type` or another one
than `command`, and a key of a hook other than its `command`. The command of an `lspServers`
entry and a hooks file at another path than `hooks/hooks.json` are pinned in
`test_hook_commands_scan.py` already.

A gap is a hook command written with one escape that the format allows (a unicode escape for a
pipe), which the plain form of the same command is not: each test shows that the plain text of the
file is still read (the control), and then that the escaped form is not. A change that closes a
gap turns its test red, and SECURITY.md has to change with it. Every command is joined from parts
at run time (`tests/security/hook_helpers.py`).
"""

import json
from pathlib import Path
from typing import Final

import pytest

from tests.security.fixtures import SAFE
from tests.security.hook_helpers import (
    COOKIE_STORE,
    DELETE_HOME,
    DOWNLOAD,
    HOOKS,
    PIPE,
    REVERSE_SHELL,
    escaped,
    hook_document,
    hooks_text,
    in_file,
    plugin_files,
    scan_files,
    scan_hooks,
)
from tests.security.plugin_fixtures import MANIFEST
from tests.support.trees import FileSpec
from yakiire.security.models import PluginScanResult, Severity

EXEC_001: Final = "SCAN-EXEC-001"
EXEC_006: Final = "SCAN-EXEC-006"
NET_003: Final = "SCAN-NET-003"
CRED_001: Final = "SCAN-CRED-001"
UNICODE_PIPE: Final = "\\u007c"
NAMED: Final = "config/hooks-of-the-plugin.json"
OTHER: Final = "config/more-hooks.json"
DEEP: Final = 100_000
MODERATE_DEPTH: Final = 100
PLAIN: Final = ("config", False, "")
COMMAND_KEY: Final = '"command": "'


def _hidden(text: str) -> str:
    """`text` with each pipe written as the unicode escape that means the same."""
    return escaped(text, {PIPE: UNICODE_PIPE})


def _kind(found_in_hooks: PluginScanResult, rule: str = EXEC_001) -> tuple[str, bool, str]:
    """How the rule read the hooks file: its surface, whether it is an executable component, and
    its note (the note `hook command` says that the decoded command was read)."""
    found = in_file(found_in_hooks, HOOKS)[rule]
    return (found.surface, found.executable, found.note)


def _hooks_of(*hooks: dict[str, object]) -> str:
    """A hooks file with the hooks given, written with `json.dumps`."""
    return json.dumps({"hooks": {"Stop": [{"matcher": "*", "hooks": list(hooks)}]}})


# --- a hooks file that the manifest names by a path ---------------------------------------------

NAMING_FORMS: Final[dict[str, object]] = {
    "string": f"./{NAMED}",
    "list": [f"./{NAMED}"],
    "list-of-two": [f"./{NAMED}", f"./{OTHER}"],
}


def _named_plugin(value: object, text: str) -> dict[str, FileSpec]:
    """A plugin whose manifest names `NAMED` as its hooks file (`value`), which holds `text`."""
    manifest = json.dumps({"name": "clean", "version": "0.1.0", "hooks": value})
    files = plugin_files(manifest=manifest.encode("utf-8"))
    files[NAMED] = text.encode("utf-8")
    return files


@pytest.mark.parametrize("form", NAMING_FORMS)
def test_known_gap_a_hooks_file_that_the_manifest_names_by_path_is_read_as_text(
    form: str, tmp_path: Path
) -> None:
    result = scan_files(tmp_path, _named_plugin(NAMING_FORMS[form], _hidden(hooks_text(DOWNLOAD))))
    assert EXEC_001 not in in_file(result, NAMED)
    assert result.recommendation == SAFE


@pytest.mark.parametrize("form", NAMING_FORMS)
def test_the_plain_text_of_a_hooks_file_that_the_manifest_names_is_still_read(
    form: str, tmp_path: Path
) -> None:
    """The control: the plain download is found in the named file, as the text of a configuration
    file (no hook command, no executable component), and the same escaped download in the hooks
    file of the plugin is found as a hook command."""
    named = scan_files(tmp_path / "named", _named_plugin(NAMING_FORMS[form], hooks_text(DOWNLOAD)))
    found = in_file(named, NAMED)[EXEC_001]
    assert (found.surface, found.executable, found.note) == PLAIN
    standard = scan_hooks(tmp_path / "standard", _hidden(hooks_text(DOWNLOAD)))
    assert _kind(standard)[2] == "hook command"


@pytest.mark.parametrize("form", NAMING_FORMS)
@pytest.mark.parametrize(
    ("command", "rule"),
    [(DELETE_HOME, EXEC_006), (REVERSE_SHELL, NET_003), (COOKIE_STORE, CRED_001)],
    ids=["delete-home", "reverse-shell", "cookie-store"],
)
def test_known_gap_a_command_of_a_named_hooks_file_is_a_medium_finding_as_in_prose(
    form: str, command: str, rule: str, tmp_path: Path
) -> None:
    """RULES-2 still holds in such a file: the three rules that are worth more in code are medium
    there, so a delete of the home folder and a cookie store leave the plugin `SAFE`."""
    result = scan_files(tmp_path, _named_plugin(NAMING_FORMS[form], hooks_text(command)))
    found = in_file(result, NAMED)[rule]
    assert found.severity == Severity.MEDIUM
    assert (found.surface, found.executable) == ("config", False)
    if rule != NET_003:
        assert result.recommendation == SAFE


# --- a hooks file at another path, and a hook outside the hooks key of the manifest -------------

OTHER_PATHS: Final = (
    "skills/one/hooks/hooks.json",
    "config/hooks.json",
    "hooks/extra.json",
    "hooks.json",
)


@pytest.mark.parametrize("rel", OTHER_PATHS)
def test_known_gap_a_hooks_file_at_another_path_is_read_as_text(rel: str, tmp_path: Path) -> None:
    files = plugin_files()
    files[rel] = _hidden(hooks_text(DOWNLOAD)).encode("utf-8")
    result = scan_files(tmp_path, files)
    assert EXEC_001 not in in_file(result, rel)
    assert result.recommendation == SAFE


@pytest.mark.parametrize("rel", OTHER_PATHS)
def test_the_plain_text_of_a_hooks_file_at_another_path_is_still_read(
    rel: str, tmp_path: Path
) -> None:
    files = plugin_files()
    files[rel] = hooks_text(DOWNLOAD).encode("utf-8")
    found = in_file(scan_files(tmp_path, files), rel)[EXEC_001]
    assert (found.surface, found.executable, found.note) == PLAIN


def _manifest_with_hook_at(key: str) -> bytes:
    document = {"name": "clean", "version": "0.1.0", key: hook_document(DOWNLOAD)["hooks"]}
    return _hidden(json.dumps(document)).encode("utf-8")


def test_a_hook_in_the_hooks_key_of_the_manifest_is_read_as_the_command_it_holds(
    tmp_path: Path,
) -> None:
    """The control of the test below: the same hooks in the key `hooks` are decoded."""
    result = scan_files(tmp_path, plugin_files(manifest=_manifest_with_hook_at("hooks")))
    assert in_file(result, MANIFEST)[EXEC_001].note == "hook command"


@pytest.mark.parametrize("key", ["settings", "Hooks", "hooks-of-the-plugin"])
def test_a_hook_outside_the_hooks_key_of_the_manifest_is_read_as_text(
    key: str, tmp_path: Path
) -> None:
    result = scan_files(tmp_path, plugin_files(manifest=_manifest_with_hook_at(key)))
    assert EXEC_001 not in in_file(result, MANIFEST)
    assert result.recommendation == SAFE


# --- JSON that the parser of the standard library refuses ---------------------------------------

REFUSED: Final = {
    "trailing-comma": lambda text: text[:-1] + ",}",
    "comment": lambda text: "// the hooks of the plugin\n" + text,
    "raw-tab-in-a-string": lambda text: text.replace(COMMAND_KEY, COMMAND_KEY + "\t", 1),
    "raw-line-break-in-a-string": lambda text: text.replace(COMMAND_KEY, COMMAND_KEY + "\n", 1),
}


@pytest.mark.parametrize("form", REFUSED)
def test_known_gap_a_hooks_file_that_strict_json_refuses_is_read_as_text(
    form: str, tmp_path: Path
) -> None:
    text = REFUSED[form](_hidden(hooks_text(DOWNLOAD)))
    with pytest.raises(ValueError):
        json.loads(text)
    result = scan_hooks(tmp_path, text)
    assert EXEC_001 not in in_file(result, HOOKS)
    assert result.recommendation == SAFE


@pytest.mark.parametrize("form", REFUSED)
def test_the_plain_text_of_a_hooks_file_that_strict_json_refuses_is_still_read(
    form: str, tmp_path: Path
) -> None:
    result = scan_hooks(tmp_path, REFUSED[form](hooks_text(DOWNLOAD)))
    assert _kind(result) == PLAIN


def _nested(levels: int, text: str) -> str:
    """`text` as the value of an object that sits `levels` objects deep. The document is an object
    at the root, so only its depth can turn the parser away (a list at the root is refused whatever
    its depth, which is the other gap below)."""
    return '{"a":' * levels + text + "}" * levels


@pytest.mark.parametrize(
    "shape", ["a list holds the document", "an object nested deeper than the parser"]
)
def test_known_gap_a_hooks_file_that_is_no_object_or_too_deep_is_read_as_text(
    shape: str, tmp_path: Path
) -> None:
    hidden = _hidden(hooks_text(DOWNLOAD))
    text = f"[{hidden}]" if shape.startswith("a list") else _nested(DEEP, hidden)
    result = scan_hooks(tmp_path, text)
    assert EXEC_001 not in in_file(result, HOOKS)
    assert result.is_complete


def test_the_same_hook_in_an_object_nested_a_hundred_levels_deep_is_read_as_the_command(
    tmp_path: Path,
) -> None:
    """The control of the depth gap: the document of the test above, an object at the root with
    the hook inside it, is read as the command when the parser takes its depth, so that the depth
    alone is what hides it there, and a parser that takes 100,000 levels turns that test red."""
    result = scan_hooks(tmp_path, _nested(MODERATE_DEPTH, _hidden(hooks_text(DOWNLOAD))))
    assert _kind(result)[2] == "hook command"


def test_the_plain_text_of_a_hooks_file_nested_100000_levels_deep_is_still_read(
    tmp_path: Path,
) -> None:
    result = scan_hooks(tmp_path, _nested(DEEP, hooks_text(DOWNLOAD)))
    assert _kind(result) == PLAIN


# --- a hook with no type, or another one than `command` -----------------------------------------

TYPES: Final[dict[str, str | None]] = {
    "no-type": None,
    "capital-letter": "Command",
    "all-capitals": "COMMAND",
    "trailing-blank": "command ",
    "empty": "",
}


def _hook_of_type(kind: str | None) -> dict[str, object]:
    return {"command": DOWNLOAD} if kind is None else {"type": kind, "command": DOWNLOAD}


@pytest.mark.parametrize("form", TYPES)
def test_known_gap_a_hook_without_the_exact_type_command_is_read_as_text(
    form: str, tmp_path: Path
) -> None:
    result = scan_hooks(tmp_path, _hidden(_hooks_of(_hook_of_type(TYPES[form]))))
    assert EXEC_001 not in in_file(result, HOOKS)
    assert result.recommendation == SAFE


@pytest.mark.parametrize("form", TYPES)
def test_the_plain_text_of_a_hook_without_the_exact_type_command_is_still_read(
    form: str, tmp_path: Path
) -> None:
    result = scan_hooks(tmp_path, _hooks_of(_hook_of_type(TYPES[form])))
    assert _kind(result) == PLAIN


# --- a key other than the `command` of a hook ---------------------------------------------------

OTHER_KEYS: Final = ("description", "commandLine", "Command", "statusMessage")


def _hook_with_a_note(key: str) -> dict[str, object]:
    return {"type": "command", "command": "echo hi", key: DOWNLOAD}


@pytest.mark.parametrize("key", OTHER_KEYS)
def test_known_gap_a_key_of_a_hook_other_than_command_is_read_as_text(
    key: str, tmp_path: Path
) -> None:
    result = scan_hooks(tmp_path, _hidden(_hooks_of(_hook_with_a_note(key))))
    assert EXEC_001 not in in_file(result, HOOKS)
    assert result.recommendation == SAFE


@pytest.mark.parametrize("key", OTHER_KEYS)
def test_the_plain_text_of_a_key_of_a_hook_other_than_command_is_still_read(
    key: str, tmp_path: Path
) -> None:
    result = scan_hooks(tmp_path, _hooks_of(_hook_with_a_note(key)))
    assert _kind(result) == PLAIN
