"""The token ledger of README.md: each inline code token and each line of a code block.

An entry is named by the first characters of the line that holds the tokens; each group says what
kind of thing its tokens are, which is how `test_docs_ledger_checks` puts them to the code.
"""

from typing import Final

import tests.contracts.test_docs_ledger_truth as t
from tests.contracts.test_docs_ledger_checks import (
    absent,
    cmd,
    code,
    escape,
    exists,
    external,
    literal,
    of,
    opt,
    path,
    printed,
    rule,
    val,
)
from tests.contracts.test_docs_ledger_support import Entry

README_TOKENS: Final[tuple[Entry, ...]] = (
    Entry(
        "yakiire reads the session fi",
        (
            cmd(
                "",
                "lint",
                "scan",
                "lint check",
                "top",
                "unused",
                "telemetry",
                "lint check --claude-validate",
                "scan skill",
                "scan plugin",
                "sync",
            ),
            opt("lint check", "--output", "--record"),
            opt("scan skill", "--output", "--record", "--skillspector"),
            opt("scan plugin", "--output", "--record", "--skillspector"),
            cmd("telemetry", "init", "enable", "disable", "hooks", "status"),
            code("claude"),
            cmd("", "install", "agent run", "agent detect", "plugin", "skill"),
            cmd("", "plugin add", "plugin remove", "skill add", "skill remove"),
            cmd("", "persona set", "persona unset"),
            cmd("", "mcp register", "mcp register --agent cursor", args=("cursor",)),
            cmd("", "mcp register --agent codex", args=("codex",)),
            external("the command of Codex that mcp register starts", "codex mcp add"),
            code("local.yaml", "sync.auto_update"),
            cmd("", "lock", "scan baseline add", "lock verify"),
        ),
    ),
    Entry(
        "uv tool install .",
        (
            external(
                "a command of the shell, uv or Python, shown to the reader", "uv tool install ."
            ),
        ),
    ),
    Entry(
        "yakiire unused",
        (cmd("", "yakiire unused"),),
    ),
    Entry(
        "yakiire top --all",
        (cmd("", "yakiire top --all"),),
    ),
    Entry(
        "That gives you three command",
        (
            cmd("", "yakiire", "yk"),
            code("yakiire-hook"),
            external(
                "a command of the shell, uv or Python, shown to the reader",
                "python -m yakiire",
                "uv tool update-shell",
                "uv tool install --reinstall .",
                "uv tool uninstall yakiire",
            ),
        ),
    ),
    Entry(
        "The commands, with the words",
        (cmd("", "yakiire --help"),),
    ),
    Entry(
        "| `yakiire top` | Skills ran",
        (cmd("", "yakiire top"),),
    ),
    Entry(
        "| `yakiire unused` | Skills",
        (cmd("", "yakiire unused"),),
    ),
    Entry(
        "| `yakiire telemetry` | The",
        (cmd("", "yakiire telemetry"),),
    ),
    Entry(
        "| `yakiire scan` | Checks on",
        (cmd("", "yakiire scan"),),
    ),
    Entry(
        "| `yakiire lint` | Check a s",
        (cmd("", "yakiire lint"),),
    ),
    Entry(
        "| `yakiire lock` | Keep skil",
        (cmd("", "yakiire lock"),),
    ),
    Entry(
        "`top` and `unused` read your",
        (cmd("", "top", "unused", "lint", "scan"),),
    ),
    Entry(
        "A *skill* here is a folder w",
        (
            code("SKILL.md", "<config>"),
            path(
                "<config>/skills/", "skills/", ".claude/skills", "~/.claude", "$CLAUDE_CONFIG_DIR"
            ),
            literal(
                "an example of a name with a plugin prefix, as the samples show", "plugin:skill"
            ),
            opt("telemetry top", "--skills-dir"),
        ),
    ),
    Entry(
        "`from` is `yours` for your o",
        (
            code("from", "yours", "project", "used", "never used"),
            opt("top", "--skills-dir", "--limit", "--json", "--all"),
            val("top", "--days N", "--days 7"),
        ),
    ),
    Entry(
        'Skills you switched off (`"s',
        (
            external(
                "a settings.json entry as Claude Code writes it (skillOverrides is read)",
                '"skillOverrides": {"<skill>": "off"}',
            ),
            code(
                "settings.json",
                "enabledPlugins",
                "settings.local.json",
                "note:",
                "switched_off_skills",
                "plugins_read",
                "plugins_disabled",
                "not_in_available",
                "attempt_only",
                "available",
                "scanning",
            ),
            path("/skills", ".claude/settings.local.json", "/loop"),
            cmd("", "unused", "top --all"),
            opt("unused", "--json"),
        ),
    ),
    Entry(
        "`top` reads your session fil",
        (
            cmd("", "top", "unused", "top --all", "telemetry init"),
            opt("top", "--config-dir", "--projects-dir", "--all", "--home"),
            path("$CLAUDE_CONFIG_DIR", "~/.claude", "$YAKIIRE_HOME"),
            code("projects"),
            val("top", "--source spool", allowed=t.USAGE_SOURCES),
        ),
    ),
    Entry(
        "`--by agent` ranks by model-",
        (
            val("top", "--by agent", "--by user", allowed=t.SORT_FIELDS),
            of(t.SORT_FIELDS, "usage"),
            opt("top", "--all", "--json", "--skills-dir", "--limit", "--config-dir"),
            code("from", "origin", "yours", "project", "-"),
            cmd("", "top", "unused"),
            val("top", "--only typed-not-chosen", allowed=t.ONLY_VALUES),
        ),
    ),
    Entry(
        "| `usage` | typed commands p",
        (of(t.SORT_FIELDS, "usage"),),
    ),
    Entry(
        "| `agent` | model-chosen cal",
        (of(t.SORT_FIELDS, "agent"),),
    ),
    Entry(
        "| `user` | slash commands yo",
        (
            of(t.SORT_FIELDS, "user"),
            path("/model"),
        ),
    ),
    Entry(
        "| `attempts` | model-chosen",
        (
            code("attempts"),
            of(t.SORT_FIELDS, "usage"),
            cmd("", "unused"),
        ),
    ),
    Entry(
        "| `users` | distinct people:",
        (code("users"),),
    ),
    Entry(
        "| `from` | only with `--all`",
        (
            code("from", "yours", "project", "-"),
            opt("top", "--all"),
        ),
    ),
    Entry(
        "The split between `agent` an",
        (
            of(t.SORT_FIELDS, "agent", "user"),
            val("top", "--only typed-not-chosen", allowed=t.ONLY_VALUES),
            opt("top", "--all", "--config-dir"),
            path("~/.claude"),
        ),
    ),
    Entry(
        "It keeps the skills found on",
        (
            opt("unused", "--skills-dir", "--limit", "--json", "--days", "--config-dir"),
            external(
                "a name in Claude Code documentation, not in yakiire",
                "user-invocable-only",
                "name-only",
            ),
            code(
                "skillOverrides",
                "off",
                "review",
                "skills_total",
                "only",
                "only_without_origin",
                "by",
            ),
            literal(
                "an example of a name with a plugin prefix, as the samples show",
                "team-tools:review",
            ),
            printed("showing N of M"),
            opt("top", "--by"),
            cmd("", "yakiire unused --all", "top"),
        ),
    ),
    Entry(
        "(This one is a real run on a",
        (
            exists("tests/fixtures/"),
            literal("the shape of a report line, run by test_docs_examples", "# exit status N"),
        ),
    ),
    Entry(
        "The hash covers the regular",
        (
            absent("", "adr-skill-sha256-v1"),
            printed("reason: lock_corrupt"),
            code(
                "yakiire-tree-sha256-v2",
                "skills.lock",
                "forbidden_indicators",
                "symlinks_skipped",
                "special_skipped",
                "x",
                "verified",
                "false",
                "null",
            ),
            exists("NOTICE"),
            opt("scan hash", "--json", "--verify", "--allow-links", "--files"),
            escape("\\x1b", "\\n", "\\\\"),
            val("scan hash", "--verify HASH"),
            printed('"refused": "links_not_covered"'),
        ),
    ),
    Entry(
        "`yakiire lint check PATH...`",
        (
            cmd(
                "",
                "yakiire lint check PATH...",
                "yakiire lint rules",
                "yakiire lint explain SK-WF-002",
                "yakiire lint stages PATH...",
            ),
            code("PATH", "skills", "skill.md", "SKILL.md"),
            rule("SK-LAY-001"),
            of(t.SKIPPED_EXACT, ".git", "node_modules", ".venv"),
            of(t.SKIPPED_FOLDED, "__pycache__"),
            val("lint rules", "--tag @spec", allowed=t.RULE_TAGS),
            val("lint check", "--format json"),
            opt("lint check", "--json"),
        ),
    ),
    Entry(
        "| `yakiire lint check PATH..",
        (cmd("", "yakiire lint check PATH..."),),
    ),
    Entry(
        "| `yakiire lint rules` | Lis",
        (cmd("", "yakiire lint rules"),),
    ),
    Entry(
        "| `yakiire lint explain RULE",
        (cmd("", "yakiire lint explain RULE_ID"),),
    ),
    Entry(
        "| `yakiire lint stages PATH.",
        (cmd("", "yakiire lint stages PATH..."),),
    ),
    Entry(
        "**What passes.** Every findi",
        (
            of(t.LINT_FAIL_ON, "error", "warn"),
            of(t.LINT_SEVERITIES, "info"),
            code("BLOCKS-AT"),
            cmd("", "yakiire lint rules"),
            val("lint check", "--tier domain", "--tier core", "--tier always-on"),
            of(t.TIER_NAMES, "core", "always-on"),
            printed("gate PASS"),
        ),
    ),
    Entry(
        "**What it reads, and what it",
        (
            cmd("", "lint"),
            code("PATH", "SKILL.md", "yakiire-lint.toml", "skills", "claude --version", "claude"),
            path(".claude-plugin/plugin.json"),
            cmd("", "yakiire lint check linkedskill", args=("linkedskill",)),
            literal(
                "an example of a name with a plugin prefix, as the samples show", "linkedskill"
            ),
            rule("SK-LAY-003", "SK-EXT-001"),
            opt("lint check", "--claude-validate", "--no-claude-validate"),
            external(
                "the command of Claude Code that --claude-validate starts",
                "claude plugin validate <plugin root> --json",
            ),
        ),
    ),
    Entry(
        "**What it writes.** Nothing,",
        (
            val("lint check", "--output FILE"),
            printed("note: report written to FILE"),
            opt("lint check", "--record", "--no-record", "--home"),
            code("yakiire.db"),
            path("$YAKIIRE_HOME", "~/.yakiire"),
        ),
    ),
    Entry(
        "**Settings.** `--target` (re",
        (
            opt("lint check", "--target", "--select", "--ignore", "--config"),
            of(
                t.TARGET_NAMES,
                "claude-code",
                "agent-skills",
                "claude-ai",
                "codex",
                "gemini",
                "cursor",
                "opencode",
            ),
            rule("SK-FM", "SK-FM-001", "@spec"),
            val("lint check", "--ignore RULE", "--config FILE"),
            code("yakiire-lint.toml", "PATH", "tier", "targets", "ignore", "checks", "n/a"),
        ),
    ),
    Entry(
        "**Suppressing a finding.** A",
        (
            code(
                '<!-- yakiire:ignore SK-WF-002 reason="user-facing summary, no command" -->',
                "no numbered steps found",
                "SKILL.md",
            ),
            rule("SK-CFG-001", "SK-PORT-002", "SK-WF-003"),
            val("lint check", "--tier always-on"),
        ),
    ),
    Entry(
        "**Paths in the text.** `SK-R",
        (
            rule("SK-REF-001"),
            path("scripts/", "references/", "assets/"),
            literal("an illustrative path of a made-up skill folder", "my-skill/scripts/x.py"),
        ),
    ),
    Entry(
        "**Names are compared as writ",
        (rule("SK-REF-001"),),
    ),
    Entry(
        "**Output, notes and exit sta",
        (
            literal(
                "the shape of a report line, run by test_docs_examples",
                "<file>:<line>:<col>: <severity> <rule> <message>",
            ),
            code("hint:", "[suppressed]", "generated_at", "note:", "error:"),
            printed("[blocking at core]"),
            opt("lint check", "--max-findings", "--json"),
            val("lint check", "--format json"),
            path("yakiire.lint-report/1"),
        ),
    ),
    Entry(
        "| 1 | a gate fails: with the",
        (val("lint check", "--fail-on blocking", "--fail-on error", "--fail-on warn"),),
    ),
    Entry(
        "| 2 | a usage error: no `PAT",
        (
            code("PATH", "SKILL.md", "yakiire-lint.toml"),
            exists("."),
            opt("lint check", "--output", "--home", "--record"),
            printed("error: internal error (TypeName)"),
        ),
    ),
    Entry(
        "| 3 | the coverage is partia",
        (
            code("skills"),
            rule("SK-LAY-003"),
        ),
    ),
    Entry(
        "When the gate fails and the",
        (
            opt("lint check", "--fail-on"),
            code("gate"),
        ),
    ),
    Entry(
        "**A file that cannot be read",
        (
            cmd("", "lint"),
            printed("error: cannot read"),
        ),
    ),
    Entry(
        "**A long body.** The four wo",
        (
            rule("SK-WF-001", "SK-WF-004"),
            printed("gate PASS"),
        ),
    ),
    Entry(
        "**An empty path.** `lint che",
        (
            cmd("", "lint check", "lint stages", "scan", "lint rules", "lint explain"),
            code("PATH", "measure"),
            printed("error: empty path: name a folder to check (use . for the working folder)"),
            opt("lint check", "--output", "--record"),
            exists("."),
        ),
    ),
    Entry(
        "`yakiire scan skill PATH...`",
        (
            cmd(
                "",
                "yakiire scan skill PATH...",
                "yakiire scan rules",
                "yakiire scan explain SCAN-EXEC-001",
            ),
            of(t.BAND_NAMES, "SAFE", "CAUTION", "DO_NOT_INSTALL"),
            of(t.RISK_CLASSES, "R0", "R3"),
        ),
    ),
    Entry(
        "| `yakiire scan hash PATH` |",
        (cmd("", "yakiire scan hash PATH"),),
    ),
    Entry(
        "| `yakiire scan skill PATH..",
        (cmd("", "yakiire scan skill PATH..."),),
    ),
    Entry(
        "| `yakiire scan plugin PATH.",
        (cmd("", "yakiire scan plugin PATH..."),),
    ),
    Entry(
        "| `yakiire scan text [FILE]`",
        (cmd("", "yakiire scan text [FILE]"),),
    ),
    Entry(
        "| `yakiire scan rules` | Lis",
        (cmd("", "yakiire scan rules"),),
    ),
    Entry(
        "| `yakiire scan explain RULE",
        (cmd("", "yakiire scan explain RULE"),),
    ),
    Entry(
        "| `yakiire scan baseline` |",
        (cmd("", "yakiire scan baseline"),),
    ),
    Entry(
        "**What SAFE means.** `SAFE`",
        (
            of(t.BAND_NAMES, "SAFE", "CAUTION"),
            code("scan_status", "pass", "SKILL.md"),
            rule("SCAN-PERM-001"),
            literal(
                "the frontmatter line of the skill that test_docs_safe_meaning scans for real",
                "allowed-tools: Bash",
            ),
        ),
    ),
    Entry(
        "**What it reads, and what it #2",
        (
            code(".pyc", "PATH", "file_too_large", "folder_hash refused"),
            rule("SCAN-AST-002", "SCAN-AST-003", "SCAN-AST-004"),
            cmd("", "yakiire scan skill linkedskill", args=("linkedskill",)),
            literal(
                "an example of a name with a plugin prefix, as the samples show", "linkedskill"
            ),
            of(
                t.REASON_TOKENS,
                "not_utf8",
                "contains_nul",
                "unreadable_member",
                "changed_during_scan",
                "ast_too_large",
                "time_budget",
                "hash_refused",
            ),
            cmd("", "scan hash"),
            printed("complete no: ..."),
        ),
    ),
)
