"""The token ledger of README.md (continued): each inline code token and each line of a code block.

An entry is named by the first characters of the line that holds the tokens; each group says what
kind of thing its tokens are, which is how `test_docs_ledger_checks` puts them to the code.
"""

from dataclasses import fields
from typing import Final

import tests.contracts.test_docs_ledger_truth as t
from tests.contracts.test_docs_ledger_checks import (
    chars,
    cmd,
    code,
    exists,
    external,
    literal,
    of,
    opt,
    path,
    pipe,
    printed,
    rule,
    val,
    workflow,
)
from tests.contracts.test_docs_ledger_support import Entry
from yakiire.core.doctor import REGISTRY, UNBUILT_MODULES, Status
from yakiire.core.doctor_core import CONFIG_CHECK, DB_CHECK, HOME_CHECK
from yakiire.core.settings import _NOT_YET, Settings
from yakiire.install.doctor_checks import CHECK_IDS as INSTALL_CHECK_IDS
from yakiire.telemetry.doctor_checks import CHECK_IDS as TELEMETRY_CHECK_IDS
from yakiire.telemetry.doctor_checks import OTEL_LOG_PREFIX

DOCTOR_MODULES: Final = frozenset(REGISTRY) | frozenset(UNBUILT_MODULES)
DOCTOR_CHECKS: Final = frozenset({HOME_CHECK, CONFIG_CHECK, DB_CHECK})
DOCTOR_STATUS: Final = frozenset(status.value for status in Status)
SETTINGS_SECTIONS: Final = frozenset(each.name for each in fields(Settings))
YAML_WORDS: Final = "words of the YAML format, which the settings file is written in"

README_TOKENS_MORE: Final[tuple[Entry, ...]] = (
    Entry(
        "**Output.** Text: a line tha",
        (
            of(t.BAND_NAMES, "SAFE", "CAUTION", "DO_NOT_INSTALL"),
            code(
                "scan_status",
                "complete",
                "<",
                ">",
                "<redacted>",
                "report_sha256",
                "reason: partial_coverage",
            ),
            opt("scan skill", "--json"),
            val("scan skill", "--format json"),
            path("yakiire.security.scan-report/1"),
            printed("error: ..."),
        ),
    ),
    Entry(
        "| 0 | no result reaches `--f",
        (opt("scan skill", "--fail-on"),),
    ),
    Entry(
        "| 1 | some folder's band rea",
        (
            opt("scan skill", "--fail-on"),
            of(t.SCAN_FAIL_ON, "do-not-install"),
            of(t.BAND_NAMES, "CAUTION"),
            val("scan skill", "--fail-on caution"),
        ),
    ),
    Entry(
        "| 2 | a usage error, a path",
        (
            code("PATH"),
            exists("."),
            printed("error: internal error (TypeName)"),
            opt("scan skill", "--home", "--record", "--baseline", "--skillspector"),
            opt("scan plugin", "--home", "--record", "--baseline", "--skillspector"),
        ),
    ),
    Entry(
        "| 3 | nothing reaches `--fai",
        (
            opt("scan skill", "--fail-on"),
            code("reason: partial_coverage"),
            printed("scan_status fail"),
            of(t.BAND_NAMES, "SAFE"),
        ),
    ),
    Entry(
        "The precedence is 2, then 1,",
        (cmd("", "scan text"),),
    ),
    Entry(
        "**Exit status 3 is not a pas",
        (code("SKILL.md"),),
    ),
    Entry(
        "**A plugin.** `yakiire scan",
        (
            cmd("", "yakiire scan plugin PATH...", "lint", "scan"),
            code("skills", "SKILL.md", "Skills", "command", "hooks", "hooks/hooks.json"),
            literal(
                "the text of a guard or hygiene hook that the rules read as the thing it only "
                "names (test_known_false_alarms_hook)",
                "rm -rf /",
                ".env",
            ),
            of(t.BAND_NAMES, "CAUTION", "DO_NOT_INSTALL"),
            rule("SCAN-AST-003"),
        ),
    ),
    Entry(
        "**A text.** `yakiire scan te",
        (
            cmd("", "yakiire scan text [FILE]"),
            code("FILE"),
            opt("scan text", "--max-chars"),
            val("scan text", "--surface code"),
        ),
    ),
    Entry(
        "**Comments that allow a find",
        (
            cmd("", "lint"),
            rule("SCAN-INJ-003"),
        ),
    ),
    Entry(
        "**A folder you do not trust.",
        (
            cmd("", "yakiire", "yk"),
            cmd("", "yakiire scan skill path/to/folder", args=("path/to/folder",)),
            external(
                "a command of the shell, uv or Python, shown to the reader", "python -m yakiire"
            ),
            path("yakiire/"),
            literal(
                "a file name that Python would import from the current folder",
                "typer.py",
                "json.py",
            ),
        ),
    ),
    Entry(
        "`yakiire lock` keeps `skills",
        (cmd("", "yakiire lock"), code("skills.lock")),
    ),
    Entry(
        "| `lock status` | Show what",
        (cmd("", "lock status"),),
    ),
    Entry(
        "| `lock ledger show` | Check",
        (cmd("", "lock ledger show"),),
    ),
    Entry(
        "| `lock ledger verify` | Rec",
        (cmd("", "lock ledger verify"),),
    ),
    Entry(
        "| `lock policy show` | Show",
        (cmd("", "lock policy show"),),
    ),
    Entry(
        "| `lock policy check FILE` |",
        (cmd("", "lock policy check FILE"),),
    ),
    Entry(
        "| `lock check PATH` | Ask th",
        (cmd("", "lock check PATH"),),
    ),
    Entry(
        "| `lock approve KEY` | Appro",
        (cmd("", "lock approve KEY"),),
    ),
    Entry(
        "| `lock remove KEY` | Remove",
        (cmd("", "lock remove KEY"),),
    ),
    Entry(
        "| `lock add PATH` | Scan a s",
        (cmd("", "lock add PATH"),),
    ),
    Entry(
        "| `lock verify` | Check that",
        (cmd("", "lock verify"),),
    ),
    Entry(
        "| `lock diff KEY` | List the",
        (cmd("", "lock diff KEY"),),
    ),
    Entry(
        "| `lock revoke` | Revoke a h",
        (cmd("", "lock revoke"),),
    ),
    Entry(
        "| `scan baseline add` | Turn",
        (cmd("", "scan baseline add"),),
    ),
    Entry(
        "## Related: Claude Code's ow",
        (external("a name in Claude Code documentation, not in yakiire", "/skill-doctor"),),
    ),
    Entry(
        "Claude Code has a built-in `",
        (
            external(
                "a name in Claude Code documentation, not in yakiire",
                "/skill-doctor",
                "DISABLE_TELEMETRY",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
                "CLAUDE_CODE_DISABLE_FEATURE_FLAGS",
            ),
            code("DO_NOT_TRACK", "skillOverrides"),
            opt("lint check", "--json"),
        ),
    ),
    Entry(
        "`top` and `unused` are read-",
        (
            cmd("", "top", "unused", "top --all"),
            path("~/.claude/projects", "$CLAUDE_CONFIG_DIR/projects", "<--config-dir>/projects"),
            opt("top", "--projects-dir"),
        ),
    ),
    Entry(
        "- the `settings.json` in you",
        (code("settings.json", "skillOverrides", "enabledPlugins"),),
    ),
    Entry(
        "- whether `settings.json` in",
        (
            code("settings.json"),
            path(".claude/settings.local.json"),
        ),
    ),
    Entry(
        "- the plugin registry (`plug",
        (
            path("plugins/installed_plugins.json", "skills/"),
            opt("top", "--skills-dir"),
            code("SKILL.md"),
        ),
    ),
    Entry(
        "`lint check` and the `scan`",
        (
            cmd("", "lint check", "scan", "lint", "lint check --output"),
            code("yakiire-lint.toml", "settings.json"),
            opt("lint check", "--record"),
            opt("scan skill", "--output", "--record", "--baseline", "--skillspector"),
            opt("scan plugin", "--output", "--record", "--baseline", "--skillspector"),
        ),
    ),
    Entry(
        "Message text, tool inputs an",
        (
            exists("."),
            code("_", "-", "unreadable", "scanning", "settings.json"),
            literal("an example of a name with a plugin prefix, as the samples show", "plugin:"),
            of(t.INVALID_NAME_FORMS, "invalid:<hash>"),
            chars(t.NAME_PUNCTUATION, ". _ - :"),
        ),
    ),
    Entry(
        "Results go to stdout. `scann",
        (
            printed("scanning...", "showing N of M"),
            code(
                "note:",
                "transcript_files_read",
                "eval_excluded",
                "unreadable_files",
                "symlinks_skipped",
                "special_skipped",
                "oldest_session_file",
                "spool_capped",
                "settings.json",
                "settings.local.json",
                "truncated",
                "skills_total",
                "never_used",
                "by",
                "window_days",
                "available",
                "switched_off",
                "switched_off_skills",
                "plugins_read",
                "plugins_disabled",
                "disabled_plugin_skills",
                "unreadable",
                "settings_readable",
                "skills_dirs_without_skills",
                "origin",
                "null",
                "(no skill invocations in the window)",
            ),
            opt(
                "unused",
                "--json",
                "--limit",
                "--all",
                "--skills-dir",
                "--config-dir",
                "--projects-dir",
            ),
            cmd(
                "",
                "unused",
                "top",
                "top --all",
                "unused --json",
                "top --json",
                "scan hash --verify",
                "lint",
                "scan",
            ),
            opt("top", "--only"),
            cmd("", "top --by agent|user", args=t.SORT_FIELDS),
            val("top", "--by usage", allowed=t.SORT_FIELDS),
            of(t.SORT_FIELDS, "usage"),
            pipe(("head",), "yakiire ... | head"),
            external("a command of the shell, uv or Python, shown to the reader", "pipefail"),
            cmd("telemetry", "hooks verify", args=("verify",)),
        ),
    ),
    Entry(
        "- **Claude Code only**, and",
        (
            external("a name in Claude Code documentation, not in yakiire", "cleanupPeriodDays"),
            opt("top", "--days", "--json"),
            code("oldest_session_file"),
        ),
    ),
    Entry(
        '- **Little data looks like "',
        (
            printed("note: read N transcript file(s)"),
            opt("unused", "--json"),
            code("transcript_files_read"),
        ),
    ),
    Entry(
        "- **Links are not followed.*",
        (code("symlinks_skipped", "special_skipped"),),
    ),
    Entry(
        "- **Typed commands are recog",
        (
            chars(t.NAME_PUNCTUATION, ". _ - :"),
            of(t.INVALID_NAME_FORMS, "invalid:<hash>"),
        ),
    ),
    Entry(
        "- **Project skills** in `<pr",
        (
            path("<project>/.claude/skills"),
            opt("top", "--skills-dir"),
        ),
    ),
    Entry(
        "- Custom commands you wrote",
        (cmd("", "top"),),
    ),
    Entry(
        "- **`lint` and `scan` are st",
        (
            cmd("", "lint", "scan"),
            printed("gate PASS"),
            of(t.BAND_NAMES, "SAFE"),
        ),
    ),
    Entry(
        "- **A limit that makes a res",
        (
            cmd("", "lint"),
            code("skills", "yakiire-lint.toml", "skipped"),
            printed("complete no: ..."),
        ),
    ),
    Entry(
        "- **The pattern rules flag s",
        (
            literal(
                "a shell command that the pattern rules misread (known-gap tests)",
                "curl URL | python3 -m json.tool --sort-keys",
            ),
            external("names of programs of the shell, shown to the reader", "curl", "wget"),
            external(
                "a command of the shell that runs a program given inline, shown to the reader",
                "python3 -c",
                "node -e",
            ),
            rule("SCAN-EXEC-001", "SCAN-AST-002"),
            code("MZ"),
        ),
    ),
    Entry(
        "- **`lint` and `scan` list a",
        (
            cmd("", "lint", "scan", "yakiire"),
            external(
                "a command of the shell, uv or Python, shown to the reader", "python -m yakiire"
            ),
        ),
    ),
    Entry(
        "| `yakiire doctor` | Check y",
        (cmd("", "yakiire doctor"),),
    ),
    Entry(
        "`yakiire doctor` looks at ya",
        (
            cmd("", "yakiire doctor"),
            of(DOCTOR_CHECKS, "home", "config", "db"),
            of(
                INSTALL_CHECK_IDS,
                "agents-detected",
                "marketplace-fresh",
                "drift",
                "lock-consistent",
                "duplicates",
                "listing-budget",
            ),
            of(TELEMETRY_CHECK_IDS, "db-modes", "pseudonym-key", "otel-log-env"),
            of(DOCTOR_MODULES, "core", "install", "telemetry", "gateway", "papercut", "scan"),
            of(DOCTOR_STATUS, "pass", "warn", "fail", "skip"),
            val("doctor", "--module NAME", "--home PATH"),
            opt("doctor", "--json"),
            code("yakiire.doctor-report/1", "$YAKIIRE_HOME"),
            path("~/.yakiire"),
        ),
    ),
    Entry(
        "`doctor` reads `config.yaml`",
        (
            cmd("", "doctor"),
            code("config.yaml", "yakiire.db", "settings.json"),
            path("~/.claude", "state/"),
            of(DOCTOR_CHECKS, "db"),
            of((f"{OTEL_LOG_PREFIX}*",), "OTEL_LOG_*"),
        ),
    ),
    Entry(
        "What `doctor` does not do: i",
        (
            cmd("", "doctor", "lint", "scan"),
            code("config.yaml"),
            opt("doctor", "--module", "--json"),
        ),
    ),
    Entry(
        "The settings file is `config",
        (
            code("config.yaml"),
            opt("scan skill", "--skillspector"),
            opt("scan plugin", "--skillspector"),
            path(".yakiire"),
            external(YAML_WORDS, "true", "false", "True", "TRUE", "False", "FALSE"),
            external(YAML_WORDS, "yes", "on", '"false"'),
            literal("a spelling in a wrong letter case, named as the example of one", "tRUE"),
            of(SETTINGS_SECTIONS, "discover", "papercuts", "signals", "scanner", "ablate"),
            of(_NOT_YET, "trace", "route"),
            cmd("", "yakiire doctor"),
            of(DOCTOR_STATUS, "fail"),
        ),
    ),
    Entry(
        "- **Not built yet:** a comma",
        (
            opt("scan skill", "--home", "--json", "--skillspector"),
            opt("scan plugin", "--home", "--json", "--skillspector"),
            cmd("", "scan", "lint"),
            literal(
                "a report field that is null without --skillspector; test_docs_report_field "
                "runs it",
                "external.skillspector",
            ),
            code("null"),
            cmd("", "market gates"),
        ),
    ),
    Entry(
        "Reading transcripts needs no",
        (code("yakiire-hook"),),
    ),
    Entry(
        "yakiire telemetry init",
        (cmd("", "yakiire telemetry init"),),
    ),
    Entry(
        "yakiire telemetry enable",
        (cmd("", "yakiire telemetry enable"),),
    ),
    Entry(
        "yakiire telemetry hooks prin",
        (cmd("", "yakiire telemetry hooks print", args=("print",)),),
    ),
    Entry(
        "yakiire telemetry hooks veri",
        (cmd("", "yakiire telemetry hooks verify", args=("verify",)),),
    ),
    Entry(
        "yakiire telemetry status",
        (cmd("", "yakiire telemetry status"),),
    ),
    Entry(
        "yakiire telemetry disable",
        (cmd("", "yakiire telemetry disable"),),
    ),
    Entry(
        "- It never edits Claude Code",
        (
            cmd("telemetry", "hooks print", "hooks print --home", args=("print",)),
            cmd("telemetry", "hooks", "enable"),
            cmd("telemetry", "hooks verify", args=("verify",)),
            code("DO_NOT_TRACK=1"),
            cmd("", "yakiire telemetry top --source spool", args=("spool",)),
        ),
    ),
    Entry(
        "- Each event appends at most",
        (
            path("~/.yakiire/telemetry/spool/YYYYMMDD.jsonl", "telemetry/emitter-errors.jsonl"),
            cmd("", "telemetry"),
            of(t.USAGE_SOURCES, "spool"),
            cmd("telemetry", "status"),
            printed("emitting NO"),
            external("a command of the shell, uv or Python, shown to the reader", "cp -al"),
        ),
    ),
    Entry(
        "- It stores only an allowlis",
        (
            code("args_len"),
            cmd("telemetry", "hooks print --all-tools", args=("print",)),
            chars(t.TOKEN_PUNCTUATION, ". _ - : / [ ]"),
            cmd("", "top", "unused"),
        ),
    ),
    Entry(
        "- The state directory holds",
        (
            cmd("", "install", "plugin", "skill", "agent run", "sync"),
            path(
                "telemetry/identity.json",
                "telemetry/emitter-errors.jsonl",
                "telemetry/dropped.count",
                "state/installed-skills.json",
            ),
            code("enabled", "team", "endpoint"),
            cmd("", "telemetry"),
            of(t.USAGE_SOURCES, "spool"),
        ),
    ),
    Entry(
        "- `DO_NOT_TRACK=1` or `YAKII",
        (
            code(
                "DO_NOT_TRACK=1", "YAKIIRE_TELEMETRY=off", "YAKIIRE_EVAL=1", "NO", "identity.json"
            ),
            cmd("", "top --source spool", "unused --source spool", args=("spool",)),
            cmd("telemetry", "status", "enable", "disable"),
            cmd("", "telemetry"),
            of(t.USAGE_SOURCES, "spool"),
        ),
    ),
    Entry(
        "- `top` and `unused` with `-",
        (
            cmd("", "top", "unused"),
            val("top", "--source spool", allowed=t.USAGE_SOURCES),
        ),
    ),
    Entry(
        "- A day's file is capped at",
        (
            cmd("telemetry", "disable"),
            path("~/.yakiire"),
            opt("telemetry disable", "--home"),
            code("YAKIIRE_HOME"),
            external(
                "a command of the shell, uv or Python, shown to the reader",
                "uv tool uninstall yakiire",
            ),
        ),
    ),
    Entry(
        "uv sync",
        (workflow("uv sync"),),
    ),
    Entry(
        'uv run pytest -m "not slow"',
        (workflow('uv run pytest -m "not slow"'),),
    ),
    Entry(
        "uv run pytest",
        (workflow("uv run pytest"),),
    ),
    Entry(
        "uv run ruff check src tests",
        (
            workflow(
                "uv run ruff check src tests && uv run ruff format --check src tests "
                "&& uv run mypy src tests"
            ),
        ),
    ),
    Entry(
        "Identifiers in comments such",
        (
            literal(
                "design identifiers in comments, which the README says to ignore",
                "D-S05-9",
                "[OWN:typed-dedupe]",
            ),
        ),
    ),
    Entry(
        "The tests marked `slow` (red",
        (
            of(t.PYTEST_MARKERS, "slow"),
            exists(
                "tests/contracts/test_ratio_slow.py",
                "tests/security/test_cost.py",
                "tests/security/test_hook_commands_cost.py",
            ),
        ),
    ),
    Entry(
        "Apache-2.0, see `LICENSE`. T",
        (exists("LICENSE", "NOTICE"),),
    ),
    Entry(
        "`YAKIIRE_TELEMETRY=off` stop",
        (
            code("YAKIIRE_TELEMETRY=off", "DO_NOT_TRACK=1"),
            cmd("", "telemetry ingest", "telemetry serve"),
        ),
    ),
)
