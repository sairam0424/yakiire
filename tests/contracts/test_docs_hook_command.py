"""The documents say what a plugin scan reads of the command of a hook, and a real scan shows each
sentence (final-review findings RULES-1, DOCS-1 and RULES-2, closed in `hookcmd.py`).

Three things are held here. The sentences that the three documents hold about the command of a
hook are pinned to the place they stand in (`check`), so a deleted or reworded sentence is a red
test. Each sentence is then shown by a scan of a plugin folder that the test builds from parts at
run time (no file of the tests holds a whole attack line): a plugin of a manifest, one clean skill
and one hook. And the numbers of the changelog are the table below: the score after the change is
what a scan of the plugin says now, and the score before it is what the same file scores when it is
read as text only, which is how every hooks file was read until the command was decoded (a file
that the JSON parser refuses gets nothing else), so the 'before' of the changelog can be shown on
this tree. The ledger of the numbers of the changelog takes its ties from `HOOK_SCORES`.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.test_docs_scoped import (
    CHANGELOG,
    README,
    SECURITY,
    Scoped,
    check,
    in_bullet,
    in_section,
)
from tests.security.cli_helpers import json_lines, run
from tests.security.fixtures import CAUTION, DO_NOT_INSTALL, SAFE
from tests.security.hook_helpers import (
    BASH,
    COOKIE_STORE,
    CURL,
    DECODE,
    DELETE_HOME,
    DOWNLOAD,
    HOOKS,
    NETCAT_SHELL,
    PIPE,
    REVERSE_SHELL,
    SCRIPT,
    URL,
    escaped,
    hooks_text,
    in_file,
    plugin_files,
    scan_files,
    scan_hooks,
    scan_script,
)
from tests.security.plugin_fixtures import MANIFEST
from tests.support.trees import write_tree
from yakiire.security.models import Recommendation
from yakiire.security.scanner import scan_skill

UNICODE_PIPE: Final = "\\u007c"
UNICODE_OPTION: Final = "-\\u0064"
HOOK_NOTE: Final = "hook command"
MEMORY_FOLDER: Final = ".cla" + "ude"
EXIT_FOR: Final = {SAFE: 0, CAUTION: 0, DO_NOT_INSTALL: 1}


@dataclass(frozen=True, slots=True)
class HookScore:
    """One plugin of one hook: the command, the escapes its file is written with, and the band and
    score of a scan before the change (the file read as text only) and after it."""

    id: str
    command: str
    swap: Mapping[str, str]
    before: tuple[Recommendation, int]
    after: tuple[Recommendation, int]


HOOK_SCORES: Final[tuple[HookScore, ...]] = (
    HookScore("plain-download", DOWNLOAD, {}, (DO_NOT_INSTALL, 53), (DO_NOT_INSTALL, 66)),
    HookScore(
        "download-with-a-unicode-pipe",
        DOWNLOAD,
        {PIPE: UNICODE_PIPE},
        (SAFE, 8),
        (DO_NOT_INSTALL, 66),
    ),
    HookScore(
        "download-with-an-escaped-line-break-after-the-pipe",
        f"{CURL} -s {URL} {PIPE}\n{BASH}",
        {},
        (SAFE, 8),
        (DO_NOT_INSTALL, 66),
    ),
    HookScore(
        "decoded-payload-with-a-unicode-option",
        DECODE,
        {"-d": UNICODE_OPTION},
        (SAFE, 8),
        (DO_NOT_INSTALL, 66),
    ),
    HookScore("delete-of-the-home-folder", DELETE_HOME, {}, (SAFE, 16), (CAUTION, 34)),
    HookScore("reverse-shell", REVERSE_SHELL, {}, (CAUTION, 22), (DO_NOT_INSTALL, 67)),
    HookScore("netcat-with-a-quoted-shell", NETCAT_SHELL, {}, (SAFE, 8), (DO_NOT_INSTALL, 60)),
    HookScore("cookie-store", COOKIE_STORE, {}, (SAFE, 15), (CAUTION, 30)),
)
SCORES_BY_ID: Final = {row.id: row for row in HOOK_SCORES}
IDS: Final = [row.id for row in HOOK_SCORES]


def _text(row: HookScore) -> str:
    return hooks_text(row.command, swap=row.swap)


def _as_text_only(text: str) -> str:
    """`text` with a trailing comma, which the JSON parser refuses: the file is then read as text
    and nothing else, as every hooks file was before the commands were decoded."""
    return text[:-1] + ",}"


# --- the numbers of the changelog ---------------------------------------------------------------


@pytest.mark.parametrize("row", HOOK_SCORES, ids=IDS)
def test_a_scan_of_the_plugin_says_the_band_and_score_after_the_change(
    row: HookScore, tmp_path: Path
) -> None:
    result = scan_hooks(tmp_path, _text(row))
    assert (result.recommendation, result.plugin.risk.score) == row.after


@pytest.mark.parametrize("row", HOOK_SCORES, ids=IDS)
def test_the_same_file_read_as_text_only_scores_what_the_tree_scored_before(
    row: HookScore, tmp_path: Path
) -> None:
    """The 'before' of the changelog, measured on the tree before the reader of hook commands
    existed (the commit that precedes it), is also what this tree says of a hooks file that it
    reads as text only."""
    result = scan_hooks(tmp_path, _as_text_only(_text(row)))
    assert (result.recommendation, result.plugin.risk.score) == row.before


@pytest.mark.parametrize("row", HOOK_SCORES, ids=IDS)
def test_the_command_line_says_the_band_and_the_score_after_the_change(
    row: HookScore, tmp_path: Path
) -> None:
    root = write_tree(tmp_path / "plugin", plugin_files(_text(row)))
    result = run("plugin", str(root), "--json")
    (document,) = json_lines(result)
    plugin = document["plugin"]
    assert isinstance(plugin, dict)
    assessment = plugin["risk_assessment"]
    assert isinstance(assessment, dict)
    band, score = row.after
    assert (document["recommendation"], assessment["score"]) == (band.value, score)
    assert result.exit_code == EXIT_FOR[band]


def test_a_plain_download_scores_more_after_the_change_because_it_is_an_executable_component(
    tmp_path: Path,
) -> None:
    row = SCORES_BY_ID["plain-download"]
    before = in_file(scan_hooks(tmp_path / "before", _as_text_only(_text(row))), HOOKS)
    after = in_file(scan_hooks(tmp_path / "after", _text(row)), HOOKS)
    assert (before["SCAN-EXEC-001"].executable, after["SCAN-EXEC-001"].executable) == (False, True)
    assert before["SCAN-EXEC-001"].points < after["SCAN-EXEC-001"].points


# --- the places and the escapes the documents name ----------------------------------------------

MANIFEST_NAMES: Final = ("plugin.json", MANIFEST, ".CLAUDE-PLUGIN/Plugin.JSON")


def _manifest_with(command: str) -> bytes:
    document = {"name": "clean", "version": "0.1.0", **json.loads(hooks_text(command))}
    return escaped(json.dumps(document), {PIPE: UNICODE_PIPE}).encode("utf-8")


@pytest.mark.parametrize("rel", ["hooks/hooks.json", "HOOKS/Hooks.JSON", "Hooks/HOOKS.json"])
def test_the_hooks_file_is_read_as_the_command_it_holds_in_any_letter_case(
    rel: str, tmp_path: Path
) -> None:
    files = plugin_files()
    files[rel] = escaped(hooks_text(DOWNLOAD), {PIPE: UNICODE_PIPE}).encode("utf-8")
    result = scan_files(tmp_path, files)
    found = in_file(result, rel)["SCAN-EXEC-001"]
    assert (found.surface, found.executable, found.note) == ("code", True, HOOK_NOTE)
    assert result.recommendation == DO_NOT_INSTALL


@pytest.mark.parametrize("name", MANIFEST_NAMES)
def test_the_hooks_key_of_the_manifest_is_read_as_the_command_it_holds(
    name: str, tmp_path: Path
) -> None:
    files = plugin_files()
    del files[MANIFEST]
    files[name] = _manifest_with(DOWNLOAD)
    result = scan_files(tmp_path, files)
    found = in_file(result, name)["SCAN-EXEC-001"]
    assert (found.surface, found.executable, found.note) == ("code", True, HOOK_NOTE)
    assert result.recommendation == DO_NOT_INSTALL


ESCAPES: Final = {
    "pipe": (DOWNLOAD, {PIPE: UNICODE_PIPE}),
    "blank": (DOWNLOAD, {f"{PIPE} {BASH}": f"{PIPE}\\u0020{BASH}"}),
    "letter": (DOWNLOAD, {"-s": "-\\u0073"}),
    "tab": (f"{CURL} -s {URL} {PIPE}\t{BASH}", {}),
    "slash": (DOWNLOAD, {"/": "\\/"}),
    "quote": (f'{BASH} -c "{CURL} -s {URL} {PIPE} {BASH}"', {}),
    "line-break-after-the-pipe": (f"{CURL} -s {URL} {PIPE}\n{BASH}", {}),
    "continued-over-lines": (f"{CURL} -s \\\n  {URL} \\\n  {PIPE} {BASH}", {}),
}


@pytest.mark.parametrize("form", ESCAPES)
def test_each_escape_the_document_names_is_read_as_the_character_it_stands_for(
    form: str, tmp_path: Path
) -> None:
    command, swap = ESCAPES[form]
    text = hooks_text(command, swap=swap)
    assert json.loads(text)["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == command
    result = scan_hooks(tmp_path, text)
    assert in_file(result, HOOKS)["SCAN-EXEC-001"].line == 1
    assert result.recommendation == DO_NOT_INSTALL


# --- a hook against a script, and a skill ------------------------------------------------------


def test_a_line_at_the_edge_of_a_band_sits_one_band_higher_in_a_hook_than_in_a_script(
    tmp_path: Path,
) -> None:
    """A write to the settings file of the agent: the same findings in both (`SCAN-MEM-001` and
    `SCAN-CRED-001`, high), and the hook has the component finding `SCAN-AST-005` as well."""
    command = f"echo x >> ~/{MEMORY_FOLDER}/settings.json"
    hook = scan_hooks(tmp_path / "hook", hooks_text(command))
    script = scan_script(tmp_path / "script", command)
    in_hook = {each.rule_id for each in hook.plugin.findings}
    in_script = {each.rule_id for each in script.plugin.findings}
    assert in_hook == in_script | {"SCAN-AST-005"}
    assert (script.recommendation, hook.recommendation) == (CAUTION, DO_NOT_INSTALL)
    assert SCRIPT in {each.file for each in script.plugin.findings}


def test_a_skill_scan_reads_a_hooks_file_as_text_only(tmp_path: Path) -> None:
    files = {
        "SKILL.md": plugin_files()["skills/one/SKILL.md"],
        HOOKS: escaped(hooks_text(DOWNLOAD), {PIPE: UNICODE_PIPE}).encode("utf-8"),
    }
    result = scan_skill(write_tree(tmp_path / "skill", files))
    assert result.risk.recommendation == SAFE
    assert [each.rule_id for each in result.findings] == []


# --- the sentences of the three documents ------------------------------------------------------

EXEC_READS: Final = "- **What `SCAN-EXEC-001` reads.**"
NO_RULE_FOR: Final = "- **Kinds of command that no rule is written for.**"
READ_AS_CODE: Final = "- **Which files are read as code.**"
HOOK_ENTRY: Final = "- **The command of a plugin hook.**"
SCAN_SECTION: Final = "Scan a skill"
CHANGELOG_HOOK: Final = "- `yakiire scan plugin` reads the command of a hook as the code it runs."


def _changed(row: str) -> str:
    """`SAFE` 8 to `DO_NOT_INSTALL` 66, as the changelog writes the score of a row."""
    before, after = SCORES_BY_ID[row].before, SCORES_BY_ID[row].after
    return f"from `{before[0].value}` {before[1]} to `{after[0].value}` {after[1]}"


SECURITY_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_bullet(
        SECURITY,
        EXEC_READS,
        "In a plugin scan the command of a hook is decoded from its JSON string before any of "
        "this is read, so a pipe written as an escape, or an escaped line break after a pipe, "
        "does not hide a download (see the entry on the command of a plugin hook).",
        "the decoded command of a hook is read by the rule on downloads",
    ),
    in_bullet(
        SECURITY,
        NO_RULE_FOR,
        "In the command of a hook of a plugin, which is read as a script (see the entry on the "
        "command of a plugin hook), `SCAN-NET-003` is a critical finding and `SCAN-EXEC-006` "
        "and `SCAN-CRED-001` are high ones, as in a script; only a hooks file that is read as "
        "text gives the medium findings of prose.",
        "the three rules that are worth more in code are worth that in a hook command",
    ),
    in_bullet(
        SECURITY,
        READ_AS_CODE,
        "The command of a hook of a plugin, which is a string of a JSON file and no file of its "
        "own, is read as code too (see the next entry).",
        "a hook command is read as code although no file name says so",
    ),
    in_bullet(
        SECURITY,
        HOOK_ENTRY,
        "In a plugin scan (`yakiire scan plugin`), the `command` of each hook of the type "
        "`command` in `hooks/hooks.json` and in the `hooks` key of `plugin.json` or "
        "`.claude-plugin/plugin.json` (the file names in any letter case) is decoded from its "
        "JSON string and read as a script is read: as code, as an executable component "
        "(weighted as a script is), by every rule that reads a script, at the line and the "
        "column where its string starts and with the note `hook command`.",
        "which commands are decoded, and how they are read",
    ),
    in_bullet(
        SECURITY,
        HOOK_ENTRY,
        "A unicode escape for a pipe, a blank or a letter, a tab, an escaped slash and an "
        "escaped quote are read as the characters they stand for, and an escaped line break is "
        "a real line break, so a command that is continued over lines is joined and a download "
        "whose pipe ends a line is read.",
        "the escapes that are decoded",
    ),
    in_bullet(
        SECURITY,
        HOOK_ENTRY,
        "The file is read as text as well, as it always was, and of the two findings of one "
        "rule on one line the stronger stays.",
        "the text of a hooks file is still read, and the stronger finding stays",
    ),
    in_bullet(
        SECURITY,
        HOOK_ENTRY,
        "A plugin with a hook also has the finding `SCAN-AST-005`, which a plain script does "
        "not give, so a line at the edge of a band can sit one band higher in a hook than in a "
        "script.",
        "a hook is one band higher than the same line in a script at the edge of a band",
    ),
    in_bullet(
        SECURITY,
        HOOK_ENTRY,
        "In the command of a hook `SCAN-NET-003` is a critical finding, which makes the plugin "
        "`DO_NOT_INSTALL`, and `SCAN-EXEC-006` and `SCAN-CRED-001` are high ones, which make it "
        "`CAUTION`, as in a script.",
        "the severities of the three rules in a hook command",
    ),
    in_bullet(
        SECURITY,
        HOOK_ENTRY,
        "Still read as text only, so that an escape or a line break written in a command hides "
        "it: a hooks file that the `hooks` key of the manifest names by a path (a string or a "
        "list); a hooks file at any other path than `hooks/hooks.json`, in a skill folder for "
        "one; the `command` of an entry of `lspServers`; a file that the JSON parser of the "
        "standard library refuses (a trailing comma, a comment, a raw tab or line break inside "
        "a string), that is no object or that is nested deeper than that parser allows; a hook "
        "with no `type` or one that is not exactly `command`; a `command` that is not a "
        "string; and every other key of a hook, a `description` for one.",
        "what is still read as text only, each item pinned by a test_known_gap_* or a test",
    ),
    in_bullet(
        SECURITY,
        HOOK_ENTRY,
        "The plain text of such a file is still read, as before, and in it `SCAN-NET-003`, "
        "`SCAN-EXEC-006` and `SCAN-CRED-001` are medium findings, as in prose, so a delete of "
        "the home folder or a cookie store in such a hook can scan `SAFE`.",
        "what the text of such a file still gives",
    ),
    in_bullet(
        SECURITY,
        HOOK_ENTRY,
        "A skill scan (`yakiire scan skill`) reads no hooks file this way.",
        "a skill scan reads a hooks file as text",
    ),
    in_bullet(
        SECURITY,
        HOOK_ENTRY,
        "A hook command costs what the same text costs as a script, and the limits of the scan "
        "hold for it: a hooks file over the limit for a file "
        '(see "The caps, and what happens at one") is not read (`file_too_large`), and the '
        "commands are read under the 60 seconds of the scan, so that when they run out the scan "
        "stops "
        "where it is, says `time_budget` and is incomplete (exit status 3).",
        "the cost of a hook command and the limits that hold for it",
    ),
)

README_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        README,
        SCAN_SECTION,
        "The command of each hook of the type `command` in `hooks/hooks.json` and in the "
        "`hooks` key of the manifest is read as code, with the escapes of its JSON decoded; a "
        "hook of another kind, a hooks file at another path and a file that is not valid JSON "
        "are read as text only ([SECURITY.md](SECURITY.md) lists them).",
        "the plugin paragraph says that the command of a hook is read as code",
    ),
)

CHANGELOG_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_bullet(
        CHANGELOG,
        CHANGELOG_HOOK,
        "The `command` of each hook of the type `command` in `hooks/hooks.json` and in the "
        "`hooks` key of `plugin.json` or `.claude-plugin/plugin.json` is decoded from its JSON "
        "string and read by every rule that reads a script, at the line where its string "
        "starts and with the note `hook command`: a unicode escape for a pipe, a blank or a "
        "letter, a tab, an escaped quote and an escaped line break no longer hide it (an "
        "escaped line break is a real one, so a command that is continued over lines is "
        "joined), and a reverse shell, a delete of the home folder and the cookie store of a "
        "browser have in a hook the severity they have in a script.",
        "what the scan of a plugin reads of a hook command now",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_HOOK,
        "The file is still read as text, so nothing that was found is lost, and SECURITY.md "
        "lists what is still read as text only.",
        "the text of a hooks file is still read, and where the gaps are listed",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_HOOK,
        "The same plugin with one hook, scored before this change and after it: a download "
        "piped to a shell with the pipe written as a unicode escape, the same with an escaped "
        "line break after the pipe, and a payload decoded with `base64` and run by a shell "
        "with the option of the decoder written as a unicode escape go "
        f"{_changed('download-with-a-unicode-pipe')}, and a plain download "
        f"{_changed('plain-download')}, because a hook command now counts as an executable "
        "component; a recursive delete of the home folder goes "
        f"{_changed('delete-of-the-home-folder')}, a reverse shell "
        f"{_changed('reverse-shell')}, netcat told to run a quoted shell "
        f"{_changed('netcat-with-a-quoted-shell')}, and a copy of the cookie store of Chrome "
        f"{_changed('cookie-store')}.",
        "the measured scores of the plugins of one hook, before and after",
    ),
)

ALL_CLAIMS: Final = (*SECURITY_CLAIMS, *README_CLAIMS, *CHANGELOG_CLAIMS)


@pytest.mark.parametrize("claim", ALL_CLAIMS, ids=lambda claim: claim.why)
def test_the_documents_say_what_the_scan_of_a_hook_command_does(claim: Scoped) -> None:
    assert check((claim,)) == []


def test_the_three_rows_of_one_score_in_the_changelog_are_one_score() -> None:
    """The sentence of the changelog says `SAFE` 8 to `DO_NOT_INSTALL` 66 once for three
    plugins: the table must say the same for each of the three."""
    three = [
        "download-with-a-unicode-pipe",
        "download-with-an-escaped-line-break-after-the-pipe",
        "decoded-payload-with-a-unicode-option",
    ]
    assert len({(SCORES_BY_ID[each].before, SCORES_BY_ID[each].after) for each in three}) == 1
