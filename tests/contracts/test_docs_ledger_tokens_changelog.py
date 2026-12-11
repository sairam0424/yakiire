"""The token ledger of CHANGELOG.md: each inline code token and each line of a code block.

An entry is named by the first characters of the line that holds the tokens; each group says what
kind of thing its tokens are, which is how `test_docs_ledger_checks` puts them to the code.
"""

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
            code("adr-skill-sha256-v1", "symlinks_skipped", "special_skipped"),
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
            opt("scan skill", "--json", "--fail-on"),
            path("yakiire.security.scan-report/1"),
            absent("scan skill", "--output", "--record", "--baseline", "--tier"),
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
            cmd("", "lint"),
            opt("lint check", "--output", "--record"),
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
        "- no rule for a reverse shel",
        (
            code("exec", "eval", "SKILL.md"),
            of(t.BAND_NAMES, "SAFE"),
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
            absent("", "yakiire doctor", "config.yaml"),
        ),
    ),
)
