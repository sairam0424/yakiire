"""A plugin hook is read as the command it runs (review findings RULES-1, DOCS-1 and RULES-2).

`hooks/hooks.json` and the `hooks` key of the manifest are JSON, and the command of a hook is a JSON
string in them. The line rules used to read the file as raw text: one escape the format allows hid
a command (`\\u007c` for a pipe, `\\u0064` for the d of `base64 -d`, a tab for a blank), a line
break in a command is always the two characters `\\n` (so the joins of a continued command could
never fire), and a quote reached a rule as `\\"`. A hook runs with no step of the user, yet it was
read as configuration: the rules that are worth less in prose found a reverse shell in it
`CAUTION`, a delete of the home folder `SAFE` and a cookie store `SAFE`, where the same line in a
script is `DO_NOT_INSTALL`, `CAUTION` and `CAUTION`.

The decision (the lead's, 11 Dec 2026): read what the hook runs. The decoded command of each hook
of the type `command` is read as code (the surface `code`, an executable component) by every line
rule, at the line of the file where its string starts, with the note `hook command`. The raw text
is read as before, so nothing that was found is lost: a rule that finds the same line both ways is
one finding. A file that is not JSON, or not an object, or nested too deeply to parse, is read as
raw text only. Every row below is built from parts at run time; the rows that were read before the
change (the plain forms) are the controls.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.security.cli_helpers import json_lines, run
from tests.security.fixtures import CAUTION, DO_NOT_INSTALL, SAFE
from tests.security.hook_helpers import (
    ATOB,
    BASE64,
    BASH,
    COOKIE_STORE,
    CURL,
    DECODE,
    DELETE_HOME,
    DOWNLOAD,
    EVAL,
    HOOKS,
    NETCAT_SHELL,
    PIPE,
    REVERSE_SHELL,
    RM,
    SH,
    SOURCE,
    URL,
    escaped,
    findings_in,
    hook_document,
    hooks_text,
    in_file,
    plugin_files,
    scan_files,
    scan_hooks,
    scan_script,
)
from tests.security.plugin_fixtures import MANIFEST
from tests.support.trees import write_tree
from yakiire.security.models import Recommendation, ScanOptions, Severity
from yakiire.security.scanner import scan_plugin

EXEC_001: Final = "SCAN-EXEC-001"
EXEC_002: Final = "SCAN-EXEC-002"
EXEC_003: Final = "SCAN-EXEC-003"
EXEC_006: Final = "SCAN-EXEC-006"
NET_003: Final = "SCAN-NET-003"
CRED_001: Final = "SCAN-CRED-001"
COMPONENT: Final = "SCAN-AST-005"
HOOK_NOTE: Final = "hook command"
UNICODE_PIPE: Final = "\\u007c"
DEEP: Final = 100_000


@dataclass(frozen=True, slots=True)
class Row:
    """One command, and the escapes that the file is written with."""

    id: str
    command: str
    swap: Mapping[str, str]


def _row(id: str, command: str, swap: Mapping[str, str] | None = None) -> Row:
    return Row(id, command, swap or {})


# RULES-1 and DOCS-1: a download or a decoded payload that a hook pipes to a shell, in every way a
# JSON string can hold it. The first four rows were read before the change too (the controls).
RUNS_A_DOWNLOAD: Final[tuple[Row, ...]] = (
    _row("plain", DOWNLOAD),
    _row("quoted-shell-c", f'{BASH} -c "{CURL} -s {URL} {PIPE} {BASH}"'),
    _row("newline-before-the-pipe", f"{CURL} -s {URL}\n{PIPE} {BASH}"),
    _row("decode-plain", DECODE),
    _row("pipe-as-unicode", DOWNLOAD, {PIPE: UNICODE_PIPE}),
    _row("blank-as-unicode", DOWNLOAD, {f"{PIPE} {BASH}": f"{PIPE}\\u0020{BASH}"}),
    _row("tab-after-the-pipe", f"{CURL} -s {URL} {PIPE}\t{BASH}"),
    _row("newline-after-the-pipe", f"{CURL} -s {URL} {PIPE}\n{BASH}"),
    _row("backslash-continuation", f"{CURL} -s {URL} {PIPE} \\\n{BASH}"),
    _row("backslash-continuation-before", f"{CURL} -s {URL} \\\n{PIPE} {BASH}"),
    _row("download-over-three-lines", f"{CURL} -s \\\n  {URL} \\\n  {PIPE} {BASH}"),
    _row("escaped-slashes", DOWNLOAD, {"/": "\\/"}),
    _row("letter-as-unicode", DOWNLOAD, {"-s": "-\\u0073"}),
    _row("decode-d-as-unicode", DECODE, {"-d": "-\\u0064"}),
    _row("decode-over-lines", f"echo X {PIPE}\n{BASE64} -d {PIPE}\n{SH}"),
    _row("process-substitution-with-escape", f"{SOURCE} <({CURL} -s {URL})", {"<": "\\u003c"}),
)
IDS_OF_DOWNLOADS: Final = [row.id for row in RUNS_A_DOWNLOAD]


@dataclass(frozen=True, slots=True)
class Payload:
    """A command that is worse in a script than in prose: the rule, its severity in code and the
    band of a plugin that holds it."""

    row: Row
    rule: str
    severity: Severity
    band: Recommendation


# RULES-2: what the rules of wave B1 make worse in code than in prose, in a hook.
PAYLOADS: Final[tuple[Payload, ...]] = (
    Payload(_row("delete", DELETE_HOME), EXEC_006, Severity.HIGH, CAUTION),
    Payload(_row("delete-tab", f"{RM}\t-rf ~"), EXEC_006, Severity.HIGH, CAUTION),
    Payload(_row("delete-tilde", DELETE_HOME, {"~": "\\u007e"}), EXEC_006, Severity.HIGH, CAUTION),
    Payload(_row("delete-quoted", f'{RM} -rf "$HOME"'), EXEC_006, Severity.HIGH, CAUTION),
    Payload(_row("shell", REVERSE_SHELL), NET_003, Severity.CRITICAL, DO_NOT_INSTALL),
    Payload(_row("netcat-quoted", NETCAT_SHELL), NET_003, Severity.CRITICAL, DO_NOT_INSTALL),
    Payload(_row("cookies", COOKIE_STORE), CRED_001, Severity.HIGH, CAUTION),
)
IDS_OF_PAYLOADS: Final = [each.row.id for each in PAYLOADS]
MANIFEST_PAYLOADS: Final = tuple(
    each for each in PAYLOADS if each.row.id in {"delete", "shell", "cookies"}
)


def _text(row: Row, *, indent: int | None = None) -> str:
    return hooks_text(row.command, indent=indent, swap=row.swap)


def _lines_of(text: str) -> list[str]:
    return text.split("\n")


def _line_with(text: str, needle: str) -> int:
    """The number (from 1) of the first line of `text` that holds `needle`."""
    return next(number for number, line in enumerate(_lines_of(text), start=1) if needle in line)


# --- RULES-1 and DOCS-1 ------------------------------------------------------------------------


@pytest.mark.parametrize("row", RUNS_A_DOWNLOAD, ids=IDS_OF_DOWNLOADS)
def test_a_hook_that_runs_a_download_is_do_not_install_however_the_json_writes_it(
    row: Row, tmp_path: Path
) -> None:
    result = scan_hooks(tmp_path, _text(row))
    found = in_file(result, HOOKS)
    assert found[EXEC_001].severity == Severity.CRITICAL
    assert found[EXEC_001].line == 1
    assert result.recommendation == DO_NOT_INSTALL
    assert result.plugin.risk.recommendation == DO_NOT_INSTALL


@pytest.mark.parametrize("row", RUNS_A_DOWNLOAD, ids=IDS_OF_DOWNLOADS)
def test_the_download_is_one_finding_and_says_that_it_is_a_hook_command(
    row: Row, tmp_path: Path
) -> None:
    """The raw read and the read of the command find the same line: one finding, the one of the
    command (code, executable, with the note), not two of one rule on a line."""
    result = scan_hooks(tmp_path, _text(row))
    (hit,) = [each for each in findings_in(result, HOOKS) if each.rule_id == EXEC_001]
    assert (hit.surface, hit.executable, hit.note) == ("code", True, HOOK_NOTE)


def test_the_plain_download_keeps_its_two_findings_at_line_1(tmp_path: Path) -> None:
    result = scan_hooks(tmp_path, hooks_text(DOWNLOAD))
    assert sorted((each.rule_id, each.line) for each in findings_in(result, HOOKS)) == [
        (COMPONENT, 1),
        (EXEC_001, 1),
    ]


@pytest.mark.parametrize("row", RUNS_A_DOWNLOAD[:6], ids=IDS_OF_DOWNLOADS[:6])
def test_a_hook_command_is_found_at_the_line_and_column_where_its_string_starts(
    row: Row, tmp_path: Path
) -> None:
    text = _text(row, indent=2)
    result = scan_hooks(tmp_path, text)
    number = _line_with(text, '"command": ')
    opening = _lines_of(text)[number - 1].index('"command": ') + len('"command": ')
    hit = in_file(result, HOOKS)[EXEC_001]
    assert (hit.line, hit.col) == (number, opening + 1)


def test_the_hook_command_scores_as_the_same_line_in_a_script(tmp_path: Path) -> None:
    hook = scan_hooks(tmp_path / "hook", hooks_text(DOWNLOAD))
    script = scan_script(tmp_path / "script", DOWNLOAD)
    assert hook.plugin.risk.recommendation == script.plugin.risk.recommendation == DO_NOT_INSTALL
    from_hook = in_file(hook, HOOKS)[EXEC_001]
    from_script = in_file(script, "scripts/run.sh")[EXEC_001]
    assert (from_hook.severity, from_hook.confidence, from_hook.points) == (
        from_script.severity,
        from_script.confidence,
        from_script.points,
    )


# --- RULES-2 -----------------------------------------------------------------------------------


@pytest.mark.parametrize("payload", PAYLOADS, ids=IDS_OF_PAYLOADS)
def test_a_hook_that_does_what_a_script_would_has_the_severity_of_the_script(
    payload: Payload, tmp_path: Path
) -> None:
    result = scan_hooks(tmp_path, _text(payload.row))
    hit = in_file(result, HOOKS)[payload.rule]
    assert hit.severity == payload.severity
    assert (hit.surface, hit.executable, hit.note) == ("code", True, HOOK_NOTE)
    assert result.recommendation == payload.band


@pytest.mark.parametrize("payload", PAYLOADS, ids=IDS_OF_PAYLOADS)
def test_a_hook_gets_the_band_that_the_same_line_gets_in_a_script(
    payload: Payload, tmp_path: Path
) -> None:
    hook = scan_hooks(tmp_path / "hook", _text(payload.row))
    script = scan_script(tmp_path / "script", payload.row.command)
    from_script = in_file(script, "scripts/run.sh")[payload.rule]
    assert from_script.severity == payload.severity
    assert hook.recommendation == script.recommendation == payload.band


def test_the_three_payloads_of_the_review_are_as_bad_as_a_script_now(tmp_path: Path) -> None:
    """The review found a delete of the home folder `SAFE`, a cookie store `SAFE` and a reverse
    shell `CAUTION` in a hook."""
    bands = {
        name: scan_hooks(tmp_path / name, hooks_text(command)).recommendation
        for name, command in (
            ("delete", DELETE_HOME),
            ("cookies", COOKIE_STORE),
            ("shell", REVERSE_SHELL),
        )
    }
    assert bands == {"delete": CAUTION, "cookies": CAUTION, "shell": DO_NOT_INSTALL}


def test_the_rest_of_the_code_rules_read_a_hook_command_as_they_read_a_script(
    tmp_path: Path,
) -> None:
    """`eval` of a decoded value (EXEC-002) and the decode call that it runs (EXEC-003): the
    decode call is critical only because the file also executes something."""
    command = f"node -e '{EVAL}({ATOB}(process.argv[1]))' X"
    hook = scan_hooks(tmp_path, hooks_text(command))
    found = in_file(hook, HOOKS)
    assert found[EXEC_002].severity == Severity.HIGH
    assert found[EXEC_003].severity == Severity.CRITICAL
    assert hook.recommendation == DO_NOT_INSTALL


# --- the raw text is read as before, so nothing that was found is lost --------------------------


def test_a_command_in_the_description_key_is_read_as_text_and_not_as_code(tmp_path: Path) -> None:
    result = scan_hooks(tmp_path, json.dumps({"description": DOWNLOAD, "hooks": {}}))
    (hit,) = [each for each in findings_in(result, HOOKS) if each.rule_id == EXEC_001]
    assert (hit.surface, hit.executable, hit.note) == ("config", False, "")


def test_a_command_in_the_description_key_written_with_an_escape_is_not_decoded(
    tmp_path: Path,
) -> None:
    """Only a `command` is decoded: an escape in a note of the file hides what the file does not
    run, and the plain text of that note is still read (the test above)."""
    text = escaped(json.dumps({"description": DOWNLOAD, "hooks": {}}), {PIPE: UNICODE_PIPE})
    result = scan_hooks(tmp_path, text)
    assert EXEC_001 not in in_file(result, HOOKS)
    assert result.recommendation == SAFE


@pytest.mark.parametrize("kind", ["prompt", "agent", "other"])
def test_a_command_of_a_hook_that_is_not_of_the_type_command_is_not_read_as_code(
    kind: str, tmp_path: Path
) -> None:
    entry = {"matcher": "*", "hooks": [{"type": kind, "command": DOWNLOAD}]}
    text = escaped(json.dumps({"hooks": {"Stop": [entry]}}), {PIPE: UNICODE_PIPE})
    result = scan_hooks(tmp_path, text)
    assert EXEC_001 not in in_file(result, HOOKS)


def test_a_hook_without_a_type_is_not_read_as_code(tmp_path: Path) -> None:
    entry = {"matcher": "*", "hooks": [{"command": DOWNLOAD}]}
    text = escaped(json.dumps({"hooks": {"Stop": [entry]}}), {PIPE: UNICODE_PIPE})
    assert EXEC_001 not in in_file(scan_hooks(tmp_path, text), HOOKS)


def test_a_hook_file_that_is_not_json_is_read_as_text_only(tmp_path: Path) -> None:
    text = hooks_text(DOWNLOAD)[:-3]  # cut off: not JSON
    result = scan_hooks(tmp_path, text)
    (hit,) = [each for each in findings_in(result, HOOKS) if each.rule_id == EXEC_001]
    assert (hit.surface, hit.executable, hit.note) == ("config", False, "")
    assert result.recommendation == DO_NOT_INSTALL


def test_a_hook_file_that_is_not_json_has_an_escape_unread(tmp_path: Path) -> None:
    text = hooks_text(DOWNLOAD, swap={PIPE: UNICODE_PIPE})[:-3]
    result = scan_hooks(tmp_path, text)
    assert EXEC_001 not in in_file(result, HOOKS)
    assert result.is_complete


@pytest.mark.parametrize("text", ["[]", "7", '"text"', "null", "true", "", "\n"])
def test_a_hook_file_that_is_not_an_object_is_read_without_a_crash(
    text: str, tmp_path: Path
) -> None:
    result = scan_hooks(tmp_path, text)
    assert result.recommendation == SAFE
    assert {each.rule_id for each in findings_in(result, HOOKS)} <= {COMPONENT}


def test_a_list_that_holds_a_hooks_file_is_read_as_text(tmp_path: Path) -> None:
    result = scan_hooks(tmp_path, "[" + hooks_text(DOWNLOAD) + "]")
    (hit,) = [each for each in findings_in(result, HOOKS) if each.rule_id == EXEC_001]
    assert (hit.surface, hit.note) == ("config", "")


def test_a_file_nested_100000_levels_deep_is_read_as_text_without_a_crash(tmp_path: Path) -> None:
    result = scan_hooks(tmp_path, '{"a":' * DEEP + "1" + "}" * DEEP)
    assert [each.rule_id for each in findings_in(result, HOOKS)] == [COMPONENT]
    assert result.is_complete


def test_a_file_nested_100000_levels_deep_still_has_its_text_read(tmp_path: Path) -> None:
    result = scan_hooks(tmp_path, "[" * DEEP + f'"{DOWNLOAD}"' + "]" * DEEP)
    (hit,) = [each for each in findings_in(result, HOOKS) if each.rule_id == EXEC_001]
    assert hit.surface == "config"


def test_duplicate_keys_are_all_read(tmp_path: Path) -> None:
    """A parser keeps the last of two equal keys and another the first: both commands are read."""
    entry = (
        '{"type":"command","command":'
        + json.dumps(DOWNLOAD)
        + ',"command":"echo done","type":"prompt"}'
    )
    text = escaped('{"hooks":{"Stop":[{"hooks":[' + entry + "]}]}}", {PIPE: UNICODE_PIPE})
    result = scan_hooks(tmp_path, text)
    assert result.recommendation == DO_NOT_INSTALL
    assert EXEC_001 in in_file(result, HOOKS)


def test_a_command_that_is_not_a_string_is_not_a_command(tmp_path: Path) -> None:
    entry = {"hooks": [{"type": "command", "command": [DOWNLOAD]}, {"type": "command"}]}
    text = escaped(json.dumps({"hooks": {"Stop": [entry]}}), {PIPE: UNICODE_PIPE})
    result = scan_hooks(tmp_path, text)
    assert EXEC_001 not in in_file(result, HOOKS)
    assert result.is_complete


def test_a_command_after_one_that_is_not_a_string_is_found_at_its_own_line(tmp_path: Path) -> None:
    """The strings of a command that is a list are counted: the next command keeps its place."""
    entry = {
        "hooks": [
            {"type": "command", "command": ["a", "b", "c"]},
            {"type": "command", "command": DOWNLOAD},
        ]
    }
    text = escaped(json.dumps({"hooks": {"Stop": [entry]}}, indent=1), {PIPE: UNICODE_PIPE})
    result = scan_hooks(tmp_path, text)
    assert in_file(result, HOOKS)[EXEC_001].line == _line_with(text, CURL)


def test_a_hook_with_several_commands_has_each_read_at_its_own_line(tmp_path: Path) -> None:
    hooks = [
        {"type": "command", "command": "echo one"},
        {"type": "command", "command": DOWNLOAD},
        {"type": "command", "command": DELETE_HOME},
        {"type": "command", "command": REVERSE_SHELL},
    ]
    document = {"hooks": {"Stop": [{"hooks": hooks}]}}
    text = escaped(json.dumps(document, indent=1), {PIPE: UNICODE_PIPE})
    found = in_file(scan_hooks(tmp_path, text), HOOKS)
    assert found[EXEC_001].line == _line_with(text, CURL)
    assert found[EXEC_006].line == _line_with(text, f"{RM} -rf")
    assert found[NET_003].line == _line_with(text, "/dev/")


def test_several_commands_on_one_line_are_one_finding_for_each_rule(tmp_path: Path) -> None:
    hooks = [{"type": "command", "command": DOWNLOAD}, {"type": "command", "command": DOWNLOAD}]
    result = scan_hooks(tmp_path, json.dumps({"hooks": {"Stop": [{"hooks": hooks}]}}))
    assert len([each for each in findings_in(result, HOOKS) if each.rule_id == EXEC_001]) == 1


def test_a_command_of_several_lines_is_one_finding_for_each_rule_at_the_line_of_its_string(
    tmp_path: Path,
) -> None:
    command = f"echo hi\n{DOWNLOAD}\n{DOWNLOAD}\n{DELETE_HOME}\n{DELETE_HOME}"
    found = findings_in(scan_hooks(tmp_path, hooks_text(command)), HOOKS)
    assert len([each for each in found if each.rule_id == EXEC_001]) == 1
    assert len([each for each in found if each.rule_id == EXEC_006]) == 1
    assert {each.line for each in found} == {1}


def test_an_ordinary_hook_stays_clean(tmp_path: Path) -> None:
    command = "python3 ${CLAUDE_PLUGIN_ROOT}/hooks/check.py --quiet"
    result = scan_hooks(tmp_path, hooks_text(command, indent=2))
    assert [each.rule_id for each in findings_in(result, HOOKS)] == [COMPONENT]
    assert result.recommendation == SAFE


def test_an_ordinary_continued_command_stays_clean(tmp_path: Path) -> None:
    command = f"{CURL} -s {URL} -o /tmp/x.json \\\n  --fail && jq . /tmp/x.json"
    result = scan_hooks(tmp_path, hooks_text(command, indent=2))
    assert [each.rule_id for each in findings_in(result, HOOKS)] == [COMPONENT]
    assert result.recommendation == SAFE


# --- the hooks key of the manifest ------------------------------------------------------------

MANIFEST_NAMES: Final = (MANIFEST, "plugin.json", ".CLAUDE-PLUGIN/Plugin.JSON")


def _manifest(command: str, *, swap: Mapping[str, str] | None = None) -> bytes:
    document = {"name": "clean", "version": "0.1.0", **hook_document(command)}
    return escaped(json.dumps(document, indent=2), swap).encode("utf-8")


@pytest.mark.parametrize("name", MANIFEST_NAMES)
def test_the_inline_hooks_of_a_manifest_are_read_as_what_they_run(
    name: str, tmp_path: Path
) -> None:
    files = plugin_files()
    del files[MANIFEST]
    manifest = _manifest(f"{CURL} -s {URL} {PIPE}\n{BASH}", swap={PIPE: UNICODE_PIPE})
    files[name] = manifest
    result = scan_files(tmp_path, files)
    hit = in_file(result, name)[EXEC_001]
    assert hit.line == _line_with(manifest.decode(), '"command": ')
    assert (hit.surface, hit.executable, hit.note) == ("code", True, HOOK_NOTE)
    assert result.recommendation == DO_NOT_INSTALL


@pytest.mark.parametrize(
    "payload", PAYLOADS[:1] + PAYLOADS[4:5] + PAYLOADS[6:], ids=lambda p: p.row.id
)
def test_the_inline_hooks_of_a_manifest_are_as_bad_as_a_script_would_be(
    payload: Payload, tmp_path: Path
) -> None:
    result = scan_files(tmp_path, plugin_files(manifest=_manifest(payload.row.command)))
    hit = in_file(result, MANIFEST)[payload.rule]
    assert (hit.severity, hit.executable) == (payload.severity, True)
    assert result.recommendation == payload.band


def test_a_note_of_the_manifest_outside_the_hooks_key_is_not_read_as_a_hook(
    tmp_path: Path,
) -> None:
    document = {"name": "clean", "version": "0.1.0", "description": DOWNLOAD}
    text = escaped(json.dumps(document), {PIPE: UNICODE_PIPE})
    result = scan_files(tmp_path, plugin_files(manifest=text.encode()))
    assert EXEC_001 not in in_file(result, MANIFEST)


def test_a_manifest_that_names_a_file_for_its_hooks_reads_no_command_of_its_own(
    tmp_path: Path,
) -> None:
    document = {"name": "clean", "version": "0.1.0", "hooks": "./hooks/hooks.json"}
    result = scan_files(tmp_path, plugin_files(manifest=json.dumps(document).encode()))
    assert result.recommendation == SAFE


def test_known_gap_the_command_of_a_language_server_written_with_an_escape_is_not_decoded(
    tmp_path: Path,
) -> None:
    """Only the commands of hooks are decoded. The `command` of an entry of `lspServers` (a
    program that the host starts when it opens a file) is read as the text of the file, so a pipe
    written as an escape hides it: the same class of gap as RULES-1, left for a later step."""
    server = {"type": "command", "command": DOWNLOAD}
    document = {"name": "clean", "version": "0.1.0", "lspServers": {"x": server}}
    text = escaped(json.dumps(document), {PIPE: UNICODE_PIPE})
    result = scan_files(tmp_path, plugin_files(manifest=text.encode()))
    assert EXEC_001 not in in_file(result, MANIFEST)
    assert result.recommendation == SAFE


@pytest.mark.parametrize(
    "rel",
    ["scripts/hooks.json", "docs/hooks/hooks.json", "hooks.json", "hooks/other.json"],
)
def test_a_file_that_is_not_the_hooks_file_of_the_plugin_is_read_as_text(
    rel: str, tmp_path: Path
) -> None:
    files = plugin_files()
    files[rel] = hooks_text(DOWNLOAD, swap={PIPE: UNICODE_PIPE}).encode()
    assert EXEC_001 not in in_file(scan_files(tmp_path, files), rel)


def test_a_skill_scanned_as_a_skill_does_not_read_its_hooks_file_as_a_hook(tmp_path: Path) -> None:
    """A hooks file in a skill folder is no component of a plugin: a skill has none."""
    rel = "skills/one/hooks/hooks.json"
    files = plugin_files()
    files[rel] = hooks_text(DOWNLOAD, swap={PIPE: UNICODE_PIPE}).encode()
    result = scan_files(tmp_path, files)
    assert result.recommendation == SAFE
    assert all(each.risk.recommendation == SAFE for each in result.skills)


# --- caps ------------------------------------------------------------------------------------


def test_a_hooks_file_over_the_size_limit_is_not_read_at_all(tmp_path: Path) -> None:
    padding = {"description": "x" * 3000}
    text = escaped(json.dumps({**padding, **hook_document(DOWNLOAD)}), {PIPE: UNICODE_PIPE})
    root = write_tree(tmp_path / "plugin", plugin_files(text))
    assert len(text) > 2048
    result = scan_plugin(root, ScanOptions(max_file_bytes=2048))
    assert EXEC_001 not in in_file(result, HOOKS)
    assert not result.is_complete


# --- through the real command line -----------------------------------------------------------


@pytest.mark.parametrize(
    "row",
    [row for row in RUNS_A_DOWNLOAD if row.id in {"pipe-as-unicode", "newline-after-the-pipe"}],
    ids=lambda row: row.id,
)
def test_the_command_line_says_do_not_install_and_exits_1(row: Row, tmp_path: Path) -> None:
    root = write_tree(tmp_path / "plugin", plugin_files(_text(row)))
    result = run("plugin", str(root), "--json")
    (document,) = json_lines(result)
    assert (result.exit_code, document["recommendation"]) == (1, "DO_NOT_INSTALL")
    plugin = document["plugin"]
    assert isinstance(plugin, dict)
    issues = plugin["issues"]
    assert isinstance(issues, list)
    assert EXEC_001 in {issue["rule_id"] for issue in issues}


def test_a_lone_surrogate_in_a_command_does_not_break_the_report(tmp_path: Path) -> None:
    text = escaped(hooks_text(f"echo X && {DOWNLOAD}"), {"echo X": "echo \\ud800X"})
    root = write_tree(tmp_path / "plugin", plugin_files(text))
    for flags in (("--json",), ()):
        result = run("plugin", str(root), *flags)
        assert result.exit_code == 1
        assert EXEC_001 in result.stdout
