"""The token ledger of SECURITY.md: each inline code token and each line of a code block.

An entry is named by the first characters of the line that holds the tokens; each group says what
kind of thing its tokens are, which is how `test_docs_ledger_checks` puts them to the code.
"""

from typing import Final

import tests.contracts.test_docs_ledger_truth as t
from tests.contracts.test_docs_ledger_checks import (
    absent,
    chars,
    cmd,
    code,
    escape,
    exists,
    external,
    literal,
    module,
    of,
    opt,
    path,
    printed,
    rule,
    val,
)
from tests.contracts.test_docs_ledger_support import Entry
from yakiire.core.doctor import Status
from yakiire.telemetry.doctor_checks import OTEL_LOG_PREFIX

DOCTOR_STATUS: Final = frozenset(status.value for status in Status)

SECURITY_TOKENS: Final[tuple[Entry, ...]] = (
    Entry(
        "- `yakiire-hook` blocking, c",
        (code("yakiire-hook"),),
    ),
    Entry(
        "- `yakiire scan hash` or the",
        (cmd("", "yakiire scan hash"),),
    ),
    Entry(
        "- `yakiire lint` or `yakiire",
        (
            cmd("", "yakiire lint", "yakiire scan", "lint"),
            opt("lint check", "--output", "--record"),
            opt("scan skill", "--output", "--record", "--skillspector"),
            opt("scan plugin", "--output", "--record", "--skillspector"),
        ),
    ),
    Entry(
        "- a `lint` run or a scan tha",
        (cmd("", "lint"),),
    ),
    Entry(
        "- `unused` and `top --all` r",
        (
            cmd("", "unused", "top --all", "top"),
            code("settings.json", "skillOverrides", "enabledPlugins", "SKILL.md"),
            opt("unused", "--skills-dir"),
        ),
    ),
    Entry(
        "- The experimental hook coll",
        (
            path("~/.yakiire", "telemetry/identity.json"),
            cmd("telemetry", "init", "enable", "disable"),
            code("emitter-errors.jsonl", "dropped.count"),
        ),
    ),
    Entry(
        "- `lint check` and the `scan",
        (
            cmd("", "lint check", "scan", "lint", "scan baseline add"),
            code("yakiire-lint.toml", "claude", "settings.json", "yakiire.db"),
            opt("lint check", "--claude-validate", "--output", "--record", "--home"),
            opt("scan skill", "--output", "--record", "--skillspector"),
            opt("scan plugin", "--output", "--record", "--skillspector"),
            path("$YAKIIRE_HOME", "~/.yakiire"),
        ),
    ),
    Entry(
        "- `yakiire doctor` reads `co",
        (
            cmd("", "yakiire doctor", "doctor", "scan"),
            code(
                "config.yaml",
                "yakiire.db",
                "settings.json",
                "$YAKIIRE_HOME",
                "scanner.skillspector.enabled",
                "scanner.skillspector.osv_ack",
            ),
            path("state/"),
            of((f"{OTEL_LOG_PREFIX}*",), "OTEL_LOG_*"),
            opt("doctor", "--home"),
            opt("scan skill", "--skillspector"),
            opt("scan plugin", "--skillspector"),
            path("~/.yakiire"),
            of(DOCTOR_STATUS, "warn"),
        ),
    ),
    Entry(
        "- yakiire starts no outside",
        (
            cmd("", "sync", "sync --background", "yakiire sync"),
            cmd("telemetry", "hooks verify", args=("verify",)),
            code(
                "yakiire-hook",
                "claude",
                "claude --version",
                "PATH",
                "HOME",
                "LANG",
                "LC_ALL",
                "TMPDIR",
                "CLAUDE_CONFIG_DIR",
                "--version",
            ),
            opt("telemetry hooks", "--exe"),
            cmd("", "lint check --claude-validate"),
            cmd("", "scan skill", "scan plugin"),
            code("skillspector"),
            opt("scan skill", "--skillspector"),
            opt("scan plugin", "--skillspector"),
            external(
                "the command of Claude Code that --claude-validate starts",
                "claude plugin validate <plugin root> --json",
            ),
            cmd("", "install", "agent run", "agent detect", "plugin", "skill"),
            code("local.yaml", "sync.auto_update", "codex", "opencode", "gemini"),
            code("cursor-agent", "agent"),
            cmd("", "mcp register --agent codex", args=("codex",)),
            external("the command of Codex that mcp register starts", "codex mcp add"),
            code("yakiire"),
            opt("mcp register", "--dry-run"),
            val("mcp register", "--scope project", allowed=("user", "project")),
            external("the command of git that a change in project scope starts", "git rev-parse"),
        ),
    ),
    Entry(
        "- No yakiire source file imp",
        (
            external("a name of Python or its standard library", "urllib.parse", "multiprocessing"),
            code("socket", "endpoint", "identity.json"),
        ),
    ),
    Entry(
        "`yakiire lint check` and `ya",
        (cmd("", "yakiire lint check", "yakiire scan"),),
    ),
    Entry(
        "- **Run, import or evaluate",
        (
            external("a name of Python or its standard library", "ast.parse"),
            exists("tests/contracts/test_ic_15_never_execute.py"),
        ),
    ),
    Entry(
        "- **Make them wait, or fill",
        (
            module("core.safeio"),
            code("O_NONBLOCK", "O_NOFOLLOW", "SKILL.md"),
            exists("/dev/zero"),
        ),
    ),
    Entry(
        "- **Make them follow a link",
        (
            code("lstat", "PATH", "FILE", "skills", "SKILL.md"),
            rule("SCAN-AST-003", "SK-LAY-003", "SK-LAY-001"),
            cmd(
                "",
                "yakiire scan skill linkedskill",
                "yakiire lint check linkedskill",
                args=("linkedskill",),
            ),
            literal(
                "an example of a name with a plugin prefix, as the samples show", "linkedskill"
            ),
            cmd("", "scan plugin", "scan hash", "scan text", "scan", "lint"),
            of(t.SKIPPED_EXACT, ".git"),
            of(t.REASON_TOKENS, "escapes_root"),
        ),
    ),
    Entry(
        "- **Make them write anywhere",
        (
            cmd("", "scan", "lint", "scan baseline add"),
            opt("lint check", "--output", "--record"),
            opt("scan skill", "--output", "--record", "--skillspector"),
            opt("scan plugin", "--output", "--record", "--skillspector"),
        ),
    ),
    Entry(
        "`lint` and `scan` find the s",
        (
            cmd("", "lint", "scan"),
            code("skills", "Skills", "SKILL.md"),
            rule("SCAN-AST-003"),
            of(t.SKIPPED_EXACT, ".git", "node_modules", ".venv"),
            literal(
                "a folder spelled in capitals, which lint walks (the example of SECURITY.md)",
                ".GIT",
            ),
            of(t.SKIPPED_FOLDED, "__pycache__"),
        ),
    ),
    Entry(
        "What a limit ends in depends",
        (cmd("", "lint"),),
    ),
    Entry(
        "- **Scan.** A limit that is",
        (
            opt("lint check", "--fail-on"),
            code("scan_status", "fail", "file_too_large"),
            rule("SCAN-AST-004", "SCAN-INJ-006"),
            of(
                t.REASON_TOKENS,
                "ast_too_large",
                "not_utf8",
                "contains_nul",
                "unreadable_member",
                "changed_during_scan",
                "tree_over_caps",
                "hash_refused",
                "findings_cap",
                "time_budget",
                "skills_truncated",
            ),
            cmd("", "scan text"),
            opt("scan text", "--max-chars"),
        ),
    ),
    Entry(
        "- **Lint.** A `SKILL.md` ove",
        (
            code("SKILL.md", "skills", "yakiire-lint.toml", "claude", "--version"),
            rule("SK-LAY-002", "SK-FM-003"),
            opt("lint check", "--claude-validate"),
            cmd("", "lint"),
        ),
    ),
    Entry(
        "  - Partial coverage and a n",
        (
            rule("SK-SEC-001", "SK-WF-001", "SK-WF-004"),
            code("skills"),
            printed("gate PASS"),
        ),
    ),
    Entry(
        "  - A usage error, exit stat",
        (code("yakiire-lint.toml"),),
    ),
    Entry(
        "  - A note and nothing else,",
        (code("coverage", "complete"),),
    ),
    Entry(
        "  - Not even a note, exit st",
        (
            code("skipped", "checks", "coverage", "complete"),
            rule("SK-REF-002", "SK-REF-003", "SK-SCRIPT-001", "SK-LAY-003"),
            cmd("", "scan"),
        ),
    ),
    Entry(
        "- **Anything unexpected.** A",
        (
            printed("error: internal error (TypeName)"),
            cmd("", "scan"),
        ),
    ),
    Entry(
        "The scan is static analysis:",
        (of(t.KNOWN_GAP_TESTS, "test_known_gap_*"),),
    ),
    Entry(
        "- **The caps.** A file over",
        (code("SKILL.md"),),
    ),
    Entry(
        "- **Anything that happens at",
        (rule("SCAN-EXEC-001", "SCAN-EXT-001"),),
    ),
    Entry(
        "- **The frontmatter reader i",
        (
            cmd("telemetry", "hooks"),
            code("allowed-tools", '\\"', "Bash"),
            cmd("", "lint"),
            literal(
                "a form the scan misses: test_docs_blind_spots, test_known_gap_*",
                "{name: demo, hooks: {}}",
                '"ho\\u006fks"',
                "? hooks",
                ": {}",
                "&anchor",
                "!!map",
                "x: &a Bash",
                "allowed-tools: *a",
                "*a",
                "*h : {}",
                "<<: {hooks: {}}",
                '"B\\u0061sh"',
                '"\\x42ash"',
            ),
            escape("\\\\"),
            rule("SCAN-PERM-001", "SK-FM-003", "SK-FM-006"),
        ),
    ),
    Entry(
        "- **Regular expressions see",
        (
            literal(
                "a shell command that the pattern rules misread (known-gap tests)",
                "curl URL | python3 -m json.tool --sort-keys",
            ),
            literal(
                "a shell command that the pattern rules misread (known-gap tests, second review)",
                "curl URL | python3 -m json.tool | jq .",
                "| less",
                "| head",
                "| jq .",
            ),
            literal(
                "the text of a guard or hygiene hook that the rules read as the thing it only "
                "names (test_known_false_alarms_hook)",
                "rm -rf /",
                ".env",
                "test -f ~/.aws/credentials",
                "ls ~/.ssh/*.pub",
                "env | grep -c CLAUDE",
            ),
            of(t.BAND_NAMES, "CAUTION", "DO_NOT_INSTALL"),
            opt("scan plugin", "--fail-on"),
            literal(
                "a shell command that the pattern rule misses (known-miss tests of NET-001)",
                "curl -sd @f URL",
            ),
            external("names of programs of the shell, shown to the reader", "curl", "wget"),
            external(
                "commands of the shell that the rule reads, shown to the reader",
                "curl -d",
                "curl -F",
                "curl -T",
            ),
            external(
                "a command of the shell that runs a program given inline, shown to the reader",
                "python3 -c",
                "node -e",
            ),
            literal(
                "a shell command that the pattern rules misread (known-gap tests)",
                "base64 -d | python3 -c",
                "openssl enc -d | python3",
            ),
            rule(
                "SCAN-EXEC-001",
                "SCAN-NET-001",
                "SCAN-EXEC-006",
                "SCAN-CRED-001",
                "SCAN-ENV-001",
            ),
            code("MZ"),
        ),
    ),
    Entry(
        "- **What `SCAN-EXEC-001` rea",
        (
            rule("SCAN-EXEC-001"),
            code("SKILL.md"),
            external(
                "names of programs of the shell, of Python and of PowerShell, shown to the reader",
                "curl",
                "wget",
                "sh",
                "bash",
                "zsh",
                "dash",
                "ksh",
                "python",
                "node",
                "perl",
                "ruby",
                "php",
                "env",
                "sudo",
                "tee",
                "source",
                "iex",
                "Invoke-Expression",
                "cat",
                "base64",
                "xxd",
                "openssl",
                "eval",
            ),
            external(
                "redirects, pipes and separators of the shell, shown to the reader",
                "2>&1",
                ">&2",
                "&>file",
                "|&",
                "&&",
                ";",
            ),
            exists("."),
            of(t.BAND_NAMES, "DO_NOT_INSTALL"),
            opt("scan skill", "--fail-on"),
            cmd("", "yakiire scan explain SCAN-EXEC-001"),
        ),
    ),
    Entry(
        "- **What `SCAN-EXEC-001` doe",
        (
            rule("SCAN-EXEC-001", "SCAN-EXEC-002"),
            external(
                "names of programs of the shell and of Python, shown to the reader",
                "env",
                "sudo",
                "tee",
                "curl",
                "wget",
                "iex",
                "Invoke-Expression",
            ),
            external("redirects and pipes of the shell, shown to the reader", "2>&1", "|&"),
            of(t.BAND_NAMES, "SAFE", "CAUTION"),
            code("eval", "SKILL.md"),
            val("scan skill", "--fail-on caution"),
        ),
    ),
    Entry(
        "- **Kinds of command that no",
        (
            rule("SCAN-NET-003", "SCAN-EXEC-006", "SCAN-CRED-001", "SCAN-EXEC-002"),
            external(
                "redirects and operators of the shell, and a netcat option, shown to the reader",
                "2>&3",
                "-e/bin/sh",
                "&&",
                "||",
            ),
            of(t.BAND_NAMES, "SAFE", "CAUTION", "DO_NOT_INSTALL"),
            code("exec", "eval", "SKILL.md"),
        ),
    ),
    Entry(
        "- **Unicode tricks.** The sc",
        (
            rule("SCAN-INJ-001", "SCAN-INJ-002", "SCAN-INJ-004", "SCAN-INJ-007"),
            literal("the Cyrillic letter that looks like a Latin o", "о"),
            of(t.BAND_NAMES, "SAFE"),
        ),
    ),
    Entry(
        "- **Files taken for somethin",
        (
            code("#!", "%PDF-", "GIF8", "SKILL.md"),
            printed("complete yes"),
        ),
    ),
    Entry(
        "- **Which files are read as",
        (
            of(
                t.CODE_EXTENSION_NAMES,
                ".py",
                ".sh",
                ".bash",
                ".zsh",
                ".js",
                ".mjs",
                ".cjs",
                ".ts",
                ".rb",
                ".pl",
                ".ps1",
                ".bat",
                ".cmd",
                ".lua",
                ".php",
            ),
            code("#!"),
            literal(
                "the extension of a Python file that the scan does not read as code",
                ".pyw",
                ".txt",
            ),
            rule(
                "SCAN-EXEC-002",
                "SCAN-EXEC-003",
                "SCAN-CRED-001",
                "SCAN-NET-003",
                "SCAN-EXEC-006",
            ),
        ),
    ),
    Entry(
        "- **The command of a plugin",
        (
            cmd("", "yakiire scan plugin", "yakiire scan skill"),
            code(
                "command",
                "hooks",
                "hooks/hooks.json",
                "plugin.json",
                ".claude-plugin/plugin.json",
                "hook command",
                "lspServers",
                "type",
                "description",
                "file_too_large",
                "time_budget",
            ),
            external("the exception of Python that the JSON parser raises", "RecursionError"),
            rule("SCAN-AST-005", "SCAN-NET-003", "SCAN-EXEC-006", "SCAN-CRED-001"),
            of(t.BAND_NAMES, "DO_NOT_INSTALL", "CAUTION", "SAFE"),
        ),
    ),
    Entry(
        "- **Python and other code.**",
        (
            external(
                "a name of Python or its standard library",
                "getattr",
                "builtins",
                "from x import *",
                "**options",
                "# coding: unicode_escape",
            ),
            code("pip", "npm", "yarn", ";", "&", "|", "sudo", "allowed-tools"),
            literal(
                "a form the scan misses: test_docs_blind_spots, test_known_gap_*",
                "RUN pip install ...",
                "- pip install ...",
                "1. pip install ...",
                "Bash(python3.12 *)",
            ),
        ),
    ),
    Entry(
        "- **Suppression comments.**",
        (
            code("yakiire:ignore"),
            cmd("", "lint"),
            rule("SK-CFG-001", "SCAN-INJ-003"),
        ),
    ),
    Entry(
        "- **Secrets.** `SCAN-SECRET-",
        (
            rule("SCAN-SECRET-001"),
            module("yakiire.core.redact"),
            exists("/"),
            code("password=", "AKIA", "<redacted>"),
            literal("a secret prefix or key name that the rules match", "token:", "xoxb-"),
            opt("scan skill", "--record"),
            opt("scan plugin", "--record"),
        ),
    ),
    Entry(
        "`SAFE`, a `scan_status` of `",
        (
            of(t.BAND_NAMES, "SAFE", "CAUTION"),
            code("scan_status", "pass"),
            printed("gate PASS"),
            val("scan plugin", "--fail-on caution"),
            of(t.RISK_CLASSES, "R3"),
        ),
    ),
    Entry(
        "Scan a folder you do not tru",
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
            code("python -m"),
            exists("tests/contracts/test_ic_15_never_execute.py"),
        ),
    ),
    Entry(
        "- **The hook's privacy comes",
        (
            chars(t.TOKEN_PUNCTUATION, ". _ - : / [ ]"),
            cmd("", "top", "unused", "scan", "lint check --record"),
            module("yakiire.core.redact"),
            exists("/"),
            rule("SCAN-SECRET-001"),
        ),
    ),
    Entry(
        "- **What the collector recor",
        (
            cmd("telemetry", "hooks print --all-tools", args=("print",)),
            code("emitter-errors.jsonl"),
        ),
    ),
    Entry(
        "- **Skill names are model-co",
        (of(t.INVALID_NAME_FORMS, "invalid:<12 hex of its SHA-256>"),),
    ),
    Entry(
        "- **Printed text is validate",
        (
            of(t.INVALID_NAME_FORMS, "invalid:<hash>"),
            code("team", "-", "note:", "refused:", "<", ">"),
            cmd("telemetry", "status", "init", "enable"),
            chars(t.TOKEN_PUNCTUATION, ". _ - : / [ ]"),
            cmd("", "scan hash --files", "top", "unused", "lint", "scan"),
            escape("\\x1b", "\\n", "\\u202e", "\\\\"),
            opt("telemetry status", "--home"),
            path("$YAKIIRE_HOME", "$CLAUDE_CONFIG_DIR"),
            opt("telemetry hooks", "--exe"),
            opt("top", "--config-dir", "--projects-dir", "--skills-dir"),
            cmd("telemetry", "hooks verify", args=("verify",)),
            literal(
                "the placeholder of the escape of a non-ASCII character in scan JSON", "\\uXXXX"
            ),
        ),
    ),
    Entry(
        "- **`scan hash` is a content",
        (
            cmd("", "scan hash"),
            code("yakiire-tree-sha256-v2", "skills.lock"),
            absent("", "adr-skill-sha256-v1"),
            opt("scan hash", "--json", "--verify", "--allow-links"),
        ),
    ),
    Entry(
        "- **Spool reading is bounded",
        (
            cmd("", "top", "unused"),
            val("top", "--source spool", allowed=t.USAGE_SOURCES),
            code("is_eval"),
            opt("top", "--days"),
        ),
    ),
    Entry(
        "- **The state directory is t",
        (
            val("top", "--source spool", allowed=t.USAGE_SOURCES),
            cmd("", "top", "unused", "telemetry"),
            cmd("telemetry", "status", "enable", "disable"),
            code(
                "emitter-errors.jsonl",
                "dropped.count",
                "spool_write_failed",
                "identity.json",
                "installed-skills.json",
                "not a plain file",
                "unreadable",
            ),
            of(t.USAGE_SOURCES, "spool"),
            printed("emitting NO"),
            external("a command of the shell, uv or Python, shown to the reader", "cp -al"),
            path("~/.yakiire", "state/installed-skills.json"),
            opt("top", "--home"),
        ),
    ),
    Entry(
        "- **The config directory is",
        (
            cmd("", "unused", "top --all"),
            code("installPath", "SKILL.md", "settings.json"),
            opt("unused", "--all"),
        ),
    ),
    Entry(
        "- **Policy keys that change",
        (
            cmd("", "lock policy check", "lock policy show"),
            code("fail_on", "tenant_domains", "unsanctioned"),
        ),
    ),
    Entry(
        "- **A revocation feed is not",
        (
            cmd("", "lock revoke"),
            opt("lock revoke", "--import"),
        ),
    ),
    Entry(
        "- **The ledger has no key.**",
        (
            code("ledger_tampered", "mirror_truncated"),
            cmd("", "lock ledger verify"),
            opt("lock ledger verify", "--anchor"),
        ),
    ),
    Entry(
        "- **What the opt-out switche",
        (
            code("DO_NOT_TRACK=1", "YAKIIRE_TELEMETRY=off"),
            cmd("", "telemetry ingest", "telemetry serve"),
        ),
    ),
)
