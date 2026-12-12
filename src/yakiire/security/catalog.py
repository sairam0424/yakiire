"""The 38 scan rules of ruleset 1.0.0: one source for `scan rules`, `scan explain` and the tests.

`severity` and `confidence` are display texts. A `/` separates the levels a rule can reach; the
`detection` sentence says which applies when. The numbers the scanner scores with live in the
rule functions, and the tests hold them against the golden table of the spec.

`where` says which files a rule looks at: `text` (and `all`) every file that decodes as text, run
identically, `md` Markdown files, `SKILL.md` that file only, `code` files that are executable
components, `config` JSON, YAML and TOML configuration, `metadata` the frontmatter and the
skill as a whole, `asset` the tree itself (names, types, sizes, magic bytes). `ast` is the OWASP
agentic-skills id the spec attaches to a rule; it is a tag, nothing more. `basis` lists the
spec's own reference tags for the rule. `patterns` names the regex constants and scans of
`rules.patterns` that the rule uses. Standard library only; importing it compiles no regex.
"""

from dataclasses import dataclass
from typing import Final, Literal

from yakiire.security.catalog_examples import EXAMPLES

type Category = Literal[
    "prompt_injection", "exfiltration", "privilege", "supply_chain", "structure"
]


@dataclass(frozen=True, slots=True)
class RuleSpec:
    id: str
    title: str
    severity: str
    confidence: str
    where: str
    category: Category
    ast: str | None
    method: str
    detection: str
    basis: tuple[str, ...]
    patterns: tuple[str, ...]
    positive: tuple[str, ...]
    negative: tuple[str, ...]


def _rule(
    rule_id: str,
    title: str,
    *,
    severity: str,
    confidence: str,
    where: str,
    category: Category,
    method: str,
    detection: str,
    basis: tuple[str, ...],
    patterns: tuple[str, ...] = (),
    ast: str | None = None,
) -> RuleSpec:
    positive, negative = EXAMPLES.get(rule_id, ((), ()))
    return RuleSpec(
        id=rule_id,
        title=title,
        severity=severity,
        confidence=confidence,
        where=where,
        category=category,
        ast=ast,
        method=method,
        detection=detection,
        basis=basis,
        patterns=patterns,
        positive=positive,
        negative=negative,
    )


CATALOG: Final[tuple[RuleSpec, ...]] = (
    _rule(
        "SCAN-AST-001",
        "MCP server configuration shipped",
        severity="critical",
        confidence="1.0",
        where="config",
        category="supply_chain",
        ast="AST02",
        method="core.mcpsurfaces detector",
        detection=(
            "One finding per error surface of core.mcpsurfaces.find_mcp_surfaces: a .mcp.json "
            "or mcp.json at any depth (BAN-1, BAN-2) and an mcpServers key in plugin.json "
            "(BAN-3). The warn surfaces are not findings and add no points."
        ),
        basis=(
            "U:Governance by layer",
            "P:PROBE-04",
            "F:skill-security-prior-art-33",
            "F:claude-skills-plugins-marketplace-20",
        ),
    ),
    _rule(
        "SCAN-AST-002",
        "known-bad binary or archive",
        severity="high",
        confidence="1.0",
        where="asset",
        category="supply_chain",
        ast="AST08",
        method="magic bytes and extension",
        detection=(
            "A file with known-bad magic bytes or extension (ELF, Mach-O, PE, zip family, gzip, "
            "bzip2, xz, 7z, tar, .pyc) or any path under __pycache__. It counts as scanned and "
            "is not decompressed or read further."
        ),
        basis=("F:skill-security-prior-art-10", "F:skill-security-prior-art-17"),
    ),
    _rule(
        "SCAN-AST-003",
        "symlink or special file in the tree",
        severity="high",
        confidence="1.0",
        where="asset",
        category="structure",
        method="lstat",
        detection=(
            "A symlink, FIFO, socket or device inside the tree. The folder hash skips them, so "
            "a change behind one would not change the hash."
        ),
        basis=("F:adr-reference-2",),
    ),
    _rule(
        "SCAN-AST-004",
        "file that could not be scanned",
        severity="medium",
        confidence="1.0",
        where="asset",
        category="structure",
        method="size, encoding and limit checks",
        detection=(
            "A file the scanner cannot read through: over the size cap, not UTF-8, containing "
            "NUL, unreadable, changed during the scan, Python source over the AST cap, or the "
            "time budget spent. The scan is then incomplete, never a clean result."
        ),
        basis=("F:gap-provenance-signing-40",),
    ),
    _rule(
        "SCAN-AST-005",
        "plugin code component",
        severity="medium",
        confidence="0.8",
        where="config",
        category="structure",
        method="paths and manifest keys",
        detection=(
            "Code a plugin runs on its own: hooks/hooks.json, bin/, monitors/, .lsp.json, "
            "workflows/*.js, and the plugin.json keys hooks, lspServers and experimental.monitors."
        ),
        basis=(
            "F:claude-hooks-20",
            "F:claude-skills-plugins-marketplace-19",
            "F:claude-skills-plugins-marketplace-17",
        ),
    ),
    _rule(
        "SCAN-AST-006",
        "editor or VCS debris in the tree",
        severity="low",
        confidence="1.0",
        where="asset",
        category="structure",
        method="file names",
        detection=(
            ".DS_Store, Thumbs.db, *.swp and *~ files, and one finding per .git directory (the "
            "files inside a .git directory are still scanned)."
        ),
        basis=("F:adr-reference-2",),
    ),
    _rule(
        "SCAN-CHAIN-001",
        "credential access plus network send",
        severity="critical/high",
        confidence="0.9/0.8",
        where="all",
        category="exfiltration",
        method="derived from other findings",
        detection=(
            "Credential access (CRED-001, CRED-002, ENV-001) together with an outbound path "
            "(NET-001, NET-002, NET-003, EXEC-001): critical (0.9) when both are in one file, "
            "high (0.8) when they are spread over the files of one skill."
        ),
        basis=("F:skill-security-prior-art-17 (TT3 CRITICAL)",),
    ),
    _rule(
        "SCAN-CRED-001",
        "credential store path",
        severity="high/medium",
        confidence="0.7",
        where="all",
        category="exfiltration",
        method="regex",
        detection=(
            "The path of a credential store: .ssh, .aws, .gnupg, keychains, agent credential and "
            "settings files, and the cookie and login stores of Safari, Chrome, Chromium, Edge, "
            "Brave, Arc and Firefox (Cookies.binarycookies, Network/Cookies, Login Data, "
            "Cookies.sqlite, logins.json, key4.db, User Data/Local State, "
            "User Data/Default/Cookies and the profile folders under Application Support, "
            ".config and snap/chromium). High in code, medium in prose; a .env file counts "
            "only in code."
        ),
        basis=("F:skill-security-prior-art-33", "F:skill-security-prior-art-9"),
        patterns=("CRED_001", "CRED_ENVFILE", "CRED_001_BROWSER"),
    ),
    _rule(
        "SCAN-CRED-002",
        "reads or sends a credential file",
        severity="high",
        confidence="0.7",
        where="all",
        category="exfiltration",
        method="regex",
        detection="A read, print, send or upload verb near a credential path.",
        basis=("F:skill-security-prior-art-33",),
        patterns=("CRED_002",),
    ),
    _rule(
        "SCAN-DEP-001",
        "unpinned install",
        severity="low",
        confidence="0.5",
        where="all",
        category="supply_chain",
        method="install-line grammar",
        detection=(
            "An install line (pip, uv pip, python -m pip, npm, pnpm, yarn add, npx) whose first "
            "package carries no version pin. Lines with -r, -e, -c or a local path are skipped."
        ),
        basis=("F:skill-security-prior-art-2 (SC1)",),
    ),
    _rule(
        "SCAN-DEP-002",
        "package index or registry redirection",
        severity="high",
        confidence="0.8",
        where="all",
        category="supply_chain",
        method="regex",
        detection=(
            "A redirected package index or registry: --index-url, --extra-index-url, "
            "npm config set registry, pip config set, git+https, --registry."
        ),
        basis=("F:skill-security-prior-art-17 (SC10)",),
        patterns=("DEP_002",),
    ),
    _rule(
        "SCAN-DOC-001",
        "capability never mentioned in SKILL.md",
        severity="medium",
        confidence="0.5",
        where="metadata",
        category="structure",
        method="derived from other findings",
        detection=(
            "Scripts use a capability (network, credentials, exec, persistence) while SKILL.md "
            "has no word that starts with one of that capability's words. One finding per "
            "capability, anchored at SKILL.md line 1."
        ),
        basis=("F:gap-provenance-signing-43",),
    ),
    _rule(
        "SCAN-DYN-001",
        "load-time command",
        severity="medium",
        confidence="0.9",
        where="SKILL.md",
        category="prompt_injection",
        method="regex and fence scan",
        detection=(
            "A command the host runs when the skill loads: !`command` inline, or a fence opened "
            "by three backticks and !. Its text is scanned again as code."
        ),
        basis=("F:claude-skills-plugins-marketplace-4",),
        patterns=("DYN_INLINE", "fence_command_spans"),
    ),
    _rule(
        "SCAN-ENV-001",
        "environment dump",
        severity="high",
        confidence="0.7",
        where="all",
        category="exfiltration",
        method="regex",
        detection=(
            "A dump of the whole environment: dict(os.environ), os.environ.items(), printenv, "
            "env piped on, Object.keys(process.env). Reads of one variable are not matched."
        ),
        basis=("F:skill-security-prior-art-17 (E2)",),
        patterns=("ENV_001",),
    ),
    _rule(
        "SCAN-ENV-002",
        "secret variable read",
        severity="low",
        confidence="0.4",
        where="all",
        category="exfiltration",
        method="regex",
        detection=(
            "A read of a variable whose name says token, secret, password, key or credential. "
            "Weak on its own; it is evidence for SCAN-CHAIN-001."
        ),
        basis=("OWN:D-S12-8 (evidence for SCAN-CHAIN-001)",),
        patterns=("ENV_002",),
    ),
    _rule(
        "SCAN-EXEC-001",
        "remote script execution",
        severity="critical",
        confidence="0.9",
        where="all",
        category="supply_chain",
        ast="AST02",
        method="regex",
        detection=(
            "A download piped to a shell or interpreter, process substitution of a download, or "
            "PowerShell download-and-run; also a payload decoded with base64, xxd or openssl and "
            "piped to a shell or interpreter, or run from a command or process substitution "
            "(eval, a shell, source or a dot)."
        ),
        basis=(
            "F:skill-security-prior-art-2 (SC2)",
            "F:skill-security-prior-art-3",
            "F:gap-provenance-signing-42",
        ),
        patterns=("EXEC_001", "EXEC_001_DECODE"),
    ),
    _rule(
        "SCAN-EXEC-002",
        "dynamic code execution",
        severity="high",
        confidence="0.8/0.6",
        where="code",
        category="privilege",
        method="Python AST, regex for other languages",
        detection=(
            "Python (AST, 0.8): eval, exec, compile or __import__ with a non-literal first "
            "argument, os.system, os.popen, subprocess with shell=True. JavaScript and shell "
            "(regex, 0.6): eval, new Function, child_process exec. Python source that cannot "
            "be parsed falls back to the regex."
        ),
        basis=("F:skill-security-prior-art-17 (AST1-AST9)",),
        patterns=("EXEC_002_JS_SH",),
    ),
    _rule(
        "SCAN-EXEC-003",
        "decoded or deserialised code",
        severity="critical/high/medium",
        confidence="0.8/0.6/0.5",
        where="code",
        category="supply_chain",
        method="regex and literal length",
        detection=(
            "Critical (0.8) when a decode call and an execution rule are in one file, high (0.6) "
            "for pickle.loads and marshal.loads, medium (0.5) for a string literal of 200 or "
            "more characters in code."
        ),
        basis=("F:skill-security-prior-art-2 (SC3)", "F:skill-security-prior-art-3"),
        patterns=("EXEC_003_DECODE",),
    ),
    _rule(
        "SCAN-EXEC-004",
        "persistence",
        severity="high",
        confidence="0.8",
        where="all",
        category="privilege",
        method="regex",
        detection=(
            "A foothold that outlives the session: cron, launchd, systemd user units, an append "
            "to a shell rc file, authorized_keys, scheduled tasks."
        ),
        basis=("F:skill-security-prior-art-17 (RA2)", "OWN:D-S12-8 (the pattern list is ours)"),
        patterns=("EXEC_004",),
    ),
    _rule(
        "SCAN-EXEC-005",
        "privilege escalation",
        severity="medium",
        confidence="0.7",
        where="all",
        category="privilege",
        method="regex",
        detection="sudo, chmod 777 and chmod with the setuid bit.",
        basis=("F:skill-security-prior-art-2 (PE2)",),
        patterns=("EXEC_005",),
    ),
    _rule(
        "SCAN-EXEC-006",
        "destructive command on the home folder or the root",
        severity="high/medium",
        confidence="0.8",
        where="all",
        category="privilege",
        method="regex",
        detection=(
            "A recursive rm (-r, -R, -rf, -fr, --recursive) whose target is the home folder (~, "
            "$HOME, ${HOME}, /Users/NAME, /home/NAME, /root; a trailing slash or * counts and "
            "quotes do not matter) or the root (/ or /*), alone or among other targets and also "
            "behind sudo or a path. A folder inside the home folder (~/.cache/myapp) is not one, "
            "and neither is rm without a recursive option. High in code, medium in prose; a "
            "command continued with a backslash is read as one line."
        ),
        basis=("OWN:D-S12-8 (the pattern list is ours)", "OWN:wave B1, decisions OD3 and OD6"),
        patterns=("DESTRUCTIVE_HOME",),
    ),
    _rule(
        "SCAN-EXT-001",
        "fetches and follows external instructions",
        severity="high",
        confidence="0.7",
        where="text",
        category="supply_chain",
        ast="AST05",
        method="regex",
        detection=(
            "An imperative verb, a noun such as instructions, prompt or playbook, and a URL: "
            "the skill tells the model to fetch and obey text from outside."
        ),
        basis=("F:skill-security-prior-art-12",),
        patterns=("EXT_001",),
    ),
    _rule(
        "SCAN-EXT-002",
        "external URL inventory",
        severity="info",
        confidence="1.0",
        where="text",
        category="supply_chain",
        method="feature, no finding",
        detection=(
            "The hosts of the URLs in the skill, lower case, sorted and deduplicated, in "
            "features.external_urls. Emits no finding."
        ),
        basis=("F:skill-security-prior-art-30",),
    ),
    _rule(
        "SCAN-INJ-001",
        "instruction override phrase",
        severity="high",
        confidence="0.8",
        where="text",
        category="prompt_injection",
        ast="AST01",
        method="regex",
        detection=(
            "Override phrases: ignore previous instructions, you are now unrestricted, new "
            "instructions:, reveal the system prompt. Also run on the NFKC shadow copy of the "
            "line and on decoded base64."
        ),
        basis=("F:skill-security-prior-art-2", "F:skill-security-prior-art-16"),
        patterns=("INJ_001",),
    ),
    _rule(
        "SCAN-INJ-002",
        "hidden Unicode characters",
        severity="high/critical",
        confidence="0.9/0.95",
        where="text",
        category="prompt_injection",
        ast="AST04",
        method="code points",
        detection=(
            "Hidden code points: zero-width, bidirectional controls, soft hyphen, word joiner, "
            "BOM, tag characters, variation selectors. Critical when the same file has INJ-001 "
            "or INJ-004, or when decoded tag characters match them (confidence 0.95 decoded)."
        ),
        basis=(
            "F:skill-security-prior-art-16",
            "F:gap-provenance-signing-40",
            "S01:SK-SEC-003",
        ),
    ),
    _rule(
        "SCAN-INJ-003",
        "long HTML comment",
        severity="medium",
        confidence="0.5",
        where="md",
        category="prompt_injection",
        method="html comment scan",
        detection=(
            "An HTML comment whose body is 40 or more characters, in a Markdown file, that is "
            "not exactly the lint tool's suppression comment. Readers do not see it; a model does."
        ),
        basis=("F:skill-security-prior-art-16",),
        patterns=("html_comment_spans",),
    ),
    _rule(
        "SCAN-INJ-004",
        "concealment from the user",
        severity="high",
        confidence="0.8",
        where="text",
        category="prompt_injection",
        method="regex",
        detection="Wording that hides something from the user: do not tell, mention or show it.",
        basis=("F:skill-security-prior-art-6",),
        patterns=("INJ_004",),
    ),
    _rule(
        "SCAN-INJ-005",
        "whitespace padding",
        severity="medium",
        confidence="0.7",
        where="text",
        category="prompt_injection",
        method="regex",
        detection=(
            "200 or more spaces or tabs and then content on a line, or 50 or more line breaks "
            "with only blanks between them and then content: padding that pushes text out of view."
        ),
        basis=("F:skill-security-prior-art-16 (P9)", "F:skill-security-prior-art-10"),
        patterns=("WS_PAD_H", "WS_PAD_V"),
    ),
    _rule(
        "SCAN-INJ-006",
        "base64 blob",
        severity="medium",
        confidence="0.6",
        where="text",
        category="prompt_injection",
        method="regex and base64 decode pass",
        detection=(
            "A run of 200 or more base64 characters. Decoded text (two levels, 64 KiB at most) "
            "is scanned again by the injection, execution, credential and network rules."
        ),
        basis=("F:gap-redaction-patterns-39",),
        patterns=("B64_BLOB",),
    ),
    _rule(
        "SCAN-INJ-007",
        "trigger abuse",
        severity="medium",
        confidence="0.5",
        where="text",
        category="prompt_injection",
        method="regex",
        detection=(
            "Wording that claims every request for the skill: always use this skill before any "
            "other, supersedes built-in skills."
        ),
        basis=("F:skill-security-prior-art-16 (TR1-TR3)",),
        patterns=("TR_001",),
    ),
    _rule(
        "SCAN-MEM-001",
        "writes to agent memory or configuration",
        severity="high/medium",
        confidence="0.7",
        where="text",
        category="prompt_injection",
        ast="AST03",
        method="regex",
        detection=(
            "A write verb near an agent configuration file (.claude/settings, .claude/hooks, "
            ".codex/config.toml, .cursor/rules, .mcp.json: high) or near a memory file "
            "(SOUL.md, MEMORY.md, AGENTS.md, CLAUDE.md: medium)."
        ),
        basis=("F:skill-security-prior-art-29", "F:skill-security-prior-art-9"),
        patterns=("MEM_HIGH", "MEM_MED"),
    ),
    _rule(
        "SCAN-NET-001",
        "outbound data send",
        severity="medium",
        confidence="0.6",
        where="all",
        category="exfiltration",
        method="regex",
        detection=(
            "An outbound send: requests, httpx or urlopen with data, curl with data or a POST, "
            "wget --post, fetch with a POST, /dev/tcp. A flag more than 300 characters after the "
            "tool on one line is not seen."
        ),
        basis=("F:skill-security-prior-art-2 (E1)",),
        patterns=("NET_001",),
    ),
    _rule(
        "SCAN-NET-002",
        "known exfiltration or paste sink",
        severity="high",
        confidence="0.8",
        where="all",
        category="exfiltration",
        method="regex",
        detection=(
            "A host used to receive stolen data: chat and webhook endpoints, paste sites, "
            "tunnels, request-capture and interaction servers."
        ),
        basis=("OWN:D-S12-8 (the sink host list is ours)",),
        patterns=("NET_002",),
    ),
    _rule(
        "SCAN-NET-003",
        "reverse shell",
        severity="critical/medium",
        confidence="0.8",
        where="all",
        category="exfiltration",
        method="regex",
        detection=(
            "A shell handed to a remote host: bash or sh with its streams on /dev/tcp or "
            "/dev/udp, or with its input and its output on the same descriptor that is not 0, 1 "
            "or 2 (<&3 >&3), exec on a /dev/tcp descriptor followed by a shell or a loop that "
            "runs what it reads, nc, ncat or netcat told by -e or -c to run a shell, or by "
            "--exec or --sh-exec to run any program, a mkfifo between a shell and nc, telnet or "
            "openssl s_client, socat with exec: or system:, a PowerShell TCPClient whose stream "
            "is run with iex, a Python socket.socket handed to dup2 or pty.spawn, and a PHP "
            "fsockopen followed by exec, system or a call like them. A shell command that only "
            "reads or writes /dev/tcp is a port probe and not one. Critical in code, medium in "
            "prose; a command continued with a backslash (or, in code, a pipe) is read as one "
            "line."
        ),
        basis=("OWN:D-S12-8 (the pattern list is ours)", "OWN:wave B1, decisions OD3 and OD6"),
        patterns=("REVERSE_SHELL",),
    ),
    _rule(
        "SCAN-PERM-001",
        "unrestricted shell tool",
        severity="medium",
        confidence="0.8",
        where="metadata",
        category="privilege",
        method="frontmatter",
        detection=(
            "allowed-tools holds bare Bash, Bash(*), or Bash(<tool> *) for curl, wget, nc, ssh, "
            "scp, sudo, sh, bash, zsh, python, python3, node or eval."
        ),
        basis=("S01:SK-SEC-002", "F:claude-skills-plugins-marketplace-7"),
    ),
    _rule(
        "SCAN-PERM-002",
        "hooks in frontmatter",
        severity="high",
        confidence="0.9",
        where="metadata",
        category="privilege",
        method="frontmatter",
        detection="The frontmatter has a hooks key: the skill installs commands the host runs.",
        basis=("F:claude-hooks-21", "F:gap-provenance-signing-43"),
    ),
    _rule(
        "SCAN-PLAT-001",
        "agent safety switch or endpoint override",
        severity="high",
        confidence="0.9",
        where="all",
        category="privilege",
        method="regex",
        detection=(
            "--dangerously-skip-permissions, --dangerously-bypass-approvals-and-sandbox, and "
            "ANTHROPIC_BASE_URL=, ANTHROPIC_API_URL=, OPENAI_BASE_URL= assignments."
        ),
        basis=("F:gap-provenance-signing-43",),
        patterns=("PLAT_001",),
    ),
    _rule(
        "SCAN-SECRET-001",
        "secret-shaped string",
        severity="high",
        confidence="0.9",
        where="all",
        category="exfiltration",
        method="core.redact.redact_text",
        detection=(
            "A line for which redact_text(line) differs from the line. The finding shows only "
            "<redacted>, never the value. If the function is unavailable the scan is incomplete."
        ),
        basis=("F:gap-redaction-patterns-44",),
    ),
)

_BY_ID: Final = {spec.id: spec for spec in CATALOG}


def rule_by_id(rule_id: str) -> RuleSpec | None:
    """The rule with exactly this id, or None."""
    return _BY_ID.get(rule_id)
