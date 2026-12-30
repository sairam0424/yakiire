"""The token ledger of CHANGELOG.md: each inline code token and each line of a code block.

An entry is named by the first characters of the line that holds the tokens; each group says what
kind of thing its tokens are, which is how `test_docs_ledger_checks` puts them to the code.
"""

import inspect
from dataclasses import fields
from typing import Final

import tests.contracts.test_docs_ledger_truth as t
from tests.contracts.test_docs_ledger_checks import (
    absent,
    cmd,
    code,
    exists,
    external,
    literal,
    module,
    of,
    opt,
    path,
    pipe,
    printed,
    rule,
    val,
)
from tests.contracts.test_docs_ledger_support import Entry
from yakiire.core import stats
from yakiire.core.doctor import REGISTRY, UNBUILT_MODULES, Status
from yakiire.core.doctor_core import CONFIG_CHECK, DB_CHECK, HOME_CHECK
from yakiire.core.settings import _NOT_YET, Settings

STATS_HELPERS: Final = frozenset(
    name
    for name, member in vars(stats).items()
    if inspect.isfunction(member) and member.__module__ == stats.__name__ and name[0] != "_"
)
DOCTOR_MODULES: Final = frozenset(REGISTRY) | frozenset(UNBUILT_MODULES)
DOCTOR_CHECKS: Final = frozenset({HOME_CHECK, CONFIG_CHECK, DB_CHECK})
DOCTOR_STATUS: Final = frozenset(status.value for status in Status)
SETTINGS_SECTIONS: Final = frozenset(each.name for each in fields(Settings))
YAML_WORDS: Final = "words of the YAML format, which the settings file is written in"

CHANGELOG_TOKENS: Final[tuple[Entry, ...]] = (
    Entry(
        "All notable changes are list",
        (
            literal("the heading of the one section of the changelog", "Unreleased"),
            code("0.0.0"),
        ),
    ),
    Entry(
        "- `yakiire unused` (also `ya",
        (
            cmd("", "yakiire unused", "yakiire telemetry unused"),
            val("unused", "--source spool", allowed=t.USAGE_SOURCES),
            code("settings.json", "skillOverrides"),
            literal(
                "an example of a name with a plugin prefix, as the samples show", "plugin:skill"
            ),
            external(
                "a settings.json entry as Claude Code writes it (skillOverrides is read)", '"off"'
            ),
            opt("unused", "--skills-dir"),
        ),
    ),
    Entry(
        "- `yakiire top` (also `yakii",
        (
            cmd("", "yakiire top", "yakiire telemetry top"),
            val("top", "--source spool", "--source transcripts", allowed=t.USAGE_SOURCES),
            cmd("telemetry", "init"),
            opt("top", "--home", "--projects-dir"),
        ),
    ),
    Entry(
        "- `yakiire scan hash`: the c",
        (
            cmd("", "yakiire scan hash"),
            code("yakiire-tree-sha256-v2", "symlinks_skipped", "special_skipped"),
            opt("scan hash", "--files", "--json", "--verify", "--allow-links"),
        ),
    ),
    Entry(
        "- `yakiire lint check PATH..",
        (
            cmd(
                "",
                "yakiire lint check PATH...",
                "yakiire lint rules",
                "lint explain RULE_ID",
                "lint stages PATH...",
            ),
            code(
                "skills", "yakiire-lint.toml", "tier", "targets", "ignore", "claude plugin validate"
            ),
            val(
                "lint check",
                "--tier domain|core|always-on",
                "--fail-on blocking|error|warn",
                "--format text|json",
                "--output FILE",
            ),
            of(t.TIER_NAMES, "domain"),
            opt(
                "lint check",
                "--target",
                "--select",
                "--ignore",
                "--max-findings",
                "--config",
                "--json",
                "--record",
                "--home",
                "--claude-validate",
            ),
            path("yakiire.lint-report/1"),
            literal(
                "the template of a suppression comment (grammar: IGNORE_RE, IC-05)",
                '<!-- yakiire:ignore RULE reason="..." -->',
            ),
        ),
    ),
    Entry(
        "- `yakiire scan skill`, `yak",
        (
            cmd(
                "",
                "yakiire scan skill",
                "yakiire scan plugin",
                "yakiire scan text",
                "yakiire scan rules",
                "yakiire scan explain",
                "yakiire scan hash",
            ),
            of(t.BAND_NAMES, "SAFE", "CAUTION", "DO_NOT_INSTALL"),
            of(t.RISK_CLASSES, "R0", "R3"),
            opt("scan skill", "--json", "--fail-on", "--output", "--record", "--skillspector"),
            opt("scan plugin", "--output", "--record", "--skillspector"),
            path("yakiire.security.scan-report/1"),
            val("scan skill", "--fail-on caution|do-not-install"),
            code("reason: partial_coverage", "PATH", "file_too_large"),
            rule("SCAN-AST-003", "SCAN-AST-004"),
            of(
                t.REASON_TOKENS,
                "not_utf8",
                "contains_nul",
                "unreadable_member",
                "changed_during_scan",
                "ast_too_large",
                "time_budget",
            ),
        ),
    ),
    Entry(
        "- An exception that a comman",
        (printed("error: internal error (TypeName)"),),
    ),
    Entry(
        "- The root help says that `l",
        (
            cmd("", "install", "agent run"),
            code("sync.auto_update"),
            cmd("", "lint check", "scan skill", "scan plugin"),
            cmd("", "market", "sync"),
            opt("lint check", "--output", "--record"),
            opt("scan skill", "--output", "--record", "--skillspector"),
            opt("scan plugin", "--output", "--record", "--skillspector"),
        ),
    ),
    Entry(
        "- The README has the section",
        (
            exists("tests/fixtures/"),
            external(
                "a command of the shell, uv or Python, shown to the reader", "python -m yakiire"
            ),
        ),
    ),
    Entry(
        "- An experimental opt-in hoo",
        (
            cmd("telemetry", "init", "enable", "disable", "status"),
            cmd(
                "telemetry",
                "hooks print",
                "hooks print --all-tools",
                "hooks print --home",
                args=("print",),
            ),
            cmd("telemetry", "hooks verify", args=("verify",)),
            code("yakiire-hook", "DO_NOT_TRACK=1", "YAKIIRE_TELEMETRY=off", "YAKIIRE_EVAL=1"),
        ),
    ),
    Entry(
        "- `yakiire.core.redact`: a b",
        (
            module("yakiire.core.redact"),
            cmd("", "scan", "lint check --record"),
            rule("SCAN-SECRET-001"),
            code("<redacted>"),
        ),
    ),
    Entry(
        "- `yk` as a short alias for",
        (
            cmd("", "yk", "yakiire"),
            opt("", "--version", "-h"),
            external(
                "a command of the shell, uv or Python, shown to the reader", "python -m yakiire"
            ),
        ),
    ),
    Entry(
        "- Notes on stderr in text ou",
        (
            cmd("", "top", "unused"),
            opt("top", "--limit", "--skills-dir", "--json"),
            code(
                "settings.json",
                "eval_excluded",
                "skills_total",
                "settings_readable",
                "transcript_files_read",
                "unreadable_files",
                "spool_capped",
            ),
            printed("showing N of M"),
        ),
    ),
    Entry(
        "- Notes (and matching `--jso",
        (
            opt("top", "--json", "--config-dir", "--limit"),
            code(
                "oldest_session_file",
                "symlinks_skipped",
                "special_skipped",
                "attempt_only",
                "settings.json",
                "switched_off_skills",
                "plugins_read",
                "plugins_disabled",
                "truncated",
                "never used",
            ),
            path(".claude/settings.local.json"),
            cmd("", "top", "unused"),
        ),
    ),
    Entry(
        "- `yakiire top --all`: also",
        (
            cmd("", "yakiire top --all", "unused", "top --all", "top"),
            code("from", "origin", "by"),
            opt("top", "--json", "--limit", "--skills-dir", "--all", "--by"),
            cmd("", "top --by agent|user", args=t.SORT_FIELDS),
        ),
    ),
    Entry(
        "- In `top` and `unused`, a p",
        (
            cmd("", "top", "unused"),
            opt("top", "--config-dir", "--projects-dir", "--home"),
            path("$CLAUDE_CONFIG_DIR"),
            literal(
                "an example of a name with a plugin prefix, as the samples show", "plugin:skill"
            ),
        ),
    ),
    Entry(
        "- `yakiire top` and `yakiire",
        (
            cmd("", "install", "agent run"),
            cmd(
                "",
                "yakiire top",
                "yakiire unused",
                "yakiire telemetry top",
                "yakiire telemetry unused",
                "telemetry",
                "unused --help",
                "top",
            ),
            cmd("telemetry", "init", "enable", "disable", "hooks", "status"),
            path("$CLAUDE_CONFIG_DIR"),
        ),
    ),
    Entry(
        "- `top --all --only typed-no",
        (
            cmd("", "top --all --only typed-not-chosen", args=("typed-not-chosen",)),
            opt("top", "--limit", "--json", "--only", "--all"),
            code("only", "only_without_origin"),
        ),
    ),
    Entry(
        "- A closed pipe (`yakiire ..",
        (
            pipe(("head",), "yakiire ... | head"),
            external("a command of the shell, uv or Python, shown to the reader", "pipefail"),
            opt("telemetry hooks", "--exe"),
            cmd("telemetry", "init", "enable", "status"),
            cmd("telemetry", "hooks verify", args=("verify",)),
            cmd("", "top", "unused"),
            opt("telemetry init", "--home"),
        ),
    ),
    Entry(
        "- `--home` refuses an empty",
        (
            opt("telemetry hooks", "--home"),
            path("~", "~/x"),
            cmd("telemetry", "hooks print", args=("print",)),
        ),
    ),
    Entry(
        "- Continuous integration on",
        (
            of(t.PYTEST_MARKERS, "slow"),
            exists("LICENSE", "NOTICE"),
            path("live/"),
        ),
    ),
    Entry(
        "- `lint check`: a file of a",
        (cmd("", "lint check"),),
    ),
    Entry(
        "- `lint check`: a skill body",
        (
            cmd("", "lint check"),
            rule("SK-WF-001", "SK-WF-004"),
            printed("gate PASS"),
        ),
    ),
    Entry(
        "- `SK-REF-001` counts a path",
        (
            rule("SK-REF-001"),
            path("scripts/", "references/", "assets/"),
        ),
    ),
    Entry(
        "- `--ignore`, and the `ignor",
        (
            opt("lint check", "--ignore"),
            code("ignore", "yakiire-lint.toml", "checks", "n/a"),
        ),
    ),
    Entry(
        "- `SCAN-EXEC-001` reads a do",
        (
            rule("SCAN-EXEC-001", "SCAN-NET-001"),
            external(
                "a redirect and a pipe of the shell, shown to the reader", "2>&1", "&>file", "|&"
            ),
            external(
                "names of programs of the shell, shown to the reader",
                "env",
                "sudo",
                "tee",
                "base64",
                "xxd",
                "openssl",
                "eval",
                "source",
            ),
        ),
    ),
    Entry(
        "- `SK-REF-001` compares the",
        (rule("SK-REF-001"),),
    ),
    Entry(
        "- `lint check` and `lint sta",
        (
            cmd("", "lint check", "lint stages", "scan"),
            code("PATH"),
        ),
    ),
    Entry(
        "- `exec` or `eval` in a fenc",
        (
            code("exec", "eval", "SKILL.md"),
            of(t.BAND_NAMES, "SAFE"),
        ),
    ),
    Entry(
        "- a download whose pipe is f",
        (of(t.BAND_NAMES, "SAFE"),),
    ),
    Entry(
        "- a download or a decoded pa",
        (
            external(
                "a command of the shell that runs a program given inline, shown to the reader",
                "python3 -c",
                "node -e",
            ),
        ),
    ),
    Entry(
        "- a file that starts with an",
        (
            code("SKILL.md"),
            printed("complete yes"),
        ),
    ),
    Entry(
        "- a file is read as code onl",
        (
            code("#!"),
            literal(
                "the extension of a Python file that the scan does not read as code", ".pyw", ".txt"
            ),
        ),
    ),
    Entry(
        "Listed in [SECURITY.md](SECU",
        (
            cmd("", "scan hash", "lint", "scan"),
            code("skipped"),
        ),
    ),
    Entry(
        "- `yakiire doctor`: a line f",
        (
            cmd("", "yakiire doctor"),
            of(DOCTOR_STATUS, "pass", "warn", "fail", "skip"),
            val("doctor", "--module NAME", "--home PATH"),
            opt("doctor", "--json", "--module"),
            code("yakiire.doctor-report/1", "config.yaml", "yakiire.db"),
            absent("doctor", "-q"),
            of(DOCTOR_MODULES, "core", "gateway", "papercut", "scan"),
            of(DOCTOR_CHECKS, "home", "config", "db"),
        ),
    ),
    Entry(
        "- `config.yaml` in the state",
        (
            code("config.yaml", "$YAKIIRE_HOME"),
            path("~/.yakiire"),
            of(SETTINGS_SECTIONS, "discover", "papercuts", "signals", "scanner", "ablate"),
            of(_NOT_YET, "trace", "route"),
            cmd("", "yakiire doctor"),
            opt("scan skill", "--skillspector"),
            opt("scan plugin", "--skillspector"),
            external(YAML_WORDS, "true", "false", "True", "TRUE", "False", "FALSE"),
            external(YAML_WORDS, "yes", "on"),
            exists(
                "src/yakiire/core/settings.py",
                "src/yakiire/core/settings_file.py",
                "src/yakiire/core/config.py",
            ),
        ),
    ),
    Entry(
        "- `yakiire.core.stats`: stat",
        (
            module("yakiire.core.stats"),
            cmd("", "market gates"),
            of(
                STATS_HELPERS,
                "wilson_interval",
                "pass_hat_k",
                "pass_at_k",
                "cohen_kappa",
                "mean_se",
            ),
            external("a name of the built-in errors of Python, shown to the reader", "ValueError"),
        ),
    ),
    Entry(
        "- `SCAN-NET-003` reads a rev",
        (
            rule("SCAN-NET-003", "SCAN-EXEC-006", "SCAN-CHAIN-001", "SCAN-DOC-001"),
            cmd("", "yakiire scan explain SCAN-NET-003"),
            code("SKILL.md"),
        ),
    ),
    Entry(
        "- `SCAN-CRED-001` reads the",
        (rule("SCAN-CRED-001"),),
    ),
    Entry(
        "- `SCAN-INJ-001`, `SCAN-INJ-",
        (rule("SCAN-INJ-001", "SCAN-INJ-004", "SCAN-INJ-007"),),
    ),
    Entry(
        "- `yakiire lock` (status, le",
        (cmd("", "yakiire lock", "yakiire scan baseline add", "scan baseline add"),),
    ),
    Entry(
        "- `yakiire scan plugin` read",
        (
            cmd("", "yakiire scan plugin"),
            code(
                "command",
                "hooks",
                "hooks/hooks.json",
                "plugin.json",
                ".claude-plugin/plugin.json",
                "hook command",
            ),
            external("a program of the shell, shown to the reader", "base64"),
            literal(
                "the text of a guard or hygiene hook that the rules read as the thing it only "
                "names (test_known_false_alarms_hook)",
                "rm -rf /",
                ".env",
            ),
            of(t.BAND_NAMES, "SAFE", "DO_NOT_INSTALL", "CAUTION"),
        ),
    ),
    # the section "Differences from the design document": the bullets that hold a code token
    Entry(
        "- **A continued command is r",
        (rule("SCAN-EXEC-001", "SCAN-NET-001", "SCAN-NET-003", "SCAN-EXEC-006"),),
    ),
    Entry(
        "- **Three regular expression",
        (
            rule("SCAN-NET-001", "SCAN-EXEC-001"),
            external(
                "commands of the shell that the rule reads or no longer reads, shown to the reader",
                "curl -f",
                "curl -F",
                "curl -d",
                "curl -T",
            ),
            literal(
                "a shell command that the pattern rules misread (known-gap tests)",
                "curl URL | python -m json.tool",
            ),
        ),
    ),
    Entry(
        "- **The shadow copy of a lin",
        (rule("SCAN-INJ-001", "SCAN-INJ-004", "SCAN-INJ-007"),),
    ),
    Entry(
        "- **What the design document",
        (
            opt("scan baseline add", "--tier"),
            cmd("", "scan baseline add"),
            code("lock_write_failed"),
        ),
    ),
    Entry(
        "- The folder hash has a new",
        (
            code("yakiire-tree-sha256-v2", "skills.lock", "forbidden_indicators", "content_hash"),
            absent("", "adr-skill-sha256-v1"),
            printed("reason: lock_corrupt"),
        ),
    ),
)
