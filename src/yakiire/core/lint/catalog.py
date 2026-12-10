"""The catalog of the 46 rules (S01 5.4): the metadata `lint rules` and `lint explain` print.

One row per rule: its id, default severity, the tier a warn starts to block at, tags, scope and the
evidence it cites are the spec's table, row by row; a test compares the two, so a row cannot change
without the ruleset version. The prose (title, rationale, fix and the two one-line examples) is
ours. The check of a rule lives in `rules/` and takes its `RuleSpec` from here, so nothing is said
twice. Importing this module loads no YAML or Markdown library.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from yakiire.core.lint.models import RuleSpec, Scope
from yakiire.core.skillfmt.constants import Severity, Target, Tier

_SPEC: Final = "F:agentskills-spec-lint-sources-"
_PLATFORM: Final = "F:claude-skills-plugins-marketplace-"
_DOCS: Final = "F:claude-docs-tail-"
_WORKFLOW: Final = (f"{_SPEC}27", f"{_SPEC}28", "U:Measurement and quality")
_CLAUDE_AI_ERROR: Final[Mapping[Target, Severity]] = MappingProxyType({"claude-ai": "error"})


def _rule(
    identifier: str,
    title: str,
    severity: Severity,
    blocking_at: Tier | None,
    tags: tuple[str, ...],
    scope: Scope,
    citations: tuple[str, ...],
    *,
    rationale: str,
    fix: str,
    fail: str,
    ok: str,
    by_target: Mapping[Target, Severity] | None = None,
) -> RuleSpec:
    return RuleSpec(
        id=identifier,
        title=title,
        severity=severity,
        blocking_at=blocking_at,
        tags=tags,
        severity_by_target={} if by_target is None else by_target,
        scope=scope,
        rationale=rationale,
        fix=fix,
        citations=citations,
        example_fail=fail,
        example_pass=ok,
    )


_LAYOUT: Final = (
    _rule(
        "SK-LAY-001",
        "The skill file is named SKILL.md",
        "error",
        None,
        ("@spec",),
        "skill",
        (f"{_SPEC}1", f"{_SPEC}10"),
        rationale="The spec reads a skill from a file named exactly SKILL.md; a lower-case "
        "skill.md is not found by every client.",
        fix="Rename the file to SKILL.md.",
        fail="demo/skill.md",
        ok="demo/SKILL.md",
    ),
    _rule(
        "SK-LAY-002",
        "SKILL.md is readable UTF-8 within the size caps",
        "error",
        None,
        ("@spec",),
        "skill",
        ("F:adr-reference-11", "OWN:D-S01-13"),
        rationale="A file that is not UTF-8, holds a NUL byte or is over 1,048,576 bytes (65,536 "
        "for the frontmatter block) cannot be parsed safely.",
        fix="Save the file as UTF-8, remove NUL bytes and move long text into references/.",
        fail="a SKILL.md of 2 MiB",
        ok="a UTF-8 SKILL.md of a few kilobytes",
    ),
    _rule(
        "SK-LAY-003",
        "Links inside the skill resolve inside it",
        "warn",
        "core",
        ("@ours",),
        "skill",
        (f"{_DOCS}39", "OWN:D-S01-13"),
        rationale="A link that points outside the skill folder, or nowhere, makes the skill "
        "depend on files that are not shipped with it.",
        fix="Replace the link with a copy of the file, or point it at a path inside the skill.",
        fail="references/spec.md -> ../../other/spec.md",
        ok="references/spec.md is a regular file",
    ),
)

_FRONTMATTER: Final = (
    _rule(
        "SK-FM-001",
        "The file starts with a frontmatter block",
        "error",
        None,
        ("@spec",),
        "skill",
        (f"{_PLATFORM}2",),
        rationale="Clients read the name and the description from a YAML block that opens with "
        "--- on the very first line: a byte order mark or a blank line before it hides it. The "
        "opening delimiter must be exactly --- with nothing after it; the closing one may be "
        "followed by spaces.",
        fix="Start the file with a line that holds only ---.",
        fail="a blank line before the opening ---",
        ok="--- on the first line",
    ),
    _rule(
        "SK-FM-002",
        "The frontmatter block is closed",
        "error",
        None,
        ("@spec",),
        "skill",
        (f"{_SPEC}7",),
        rationale="Without a closing --- line in the first 65,536 bytes the whole file would "
        "read as frontmatter.",
        fix="Add a line that holds only --- after the last key.",
        fail="name: demo, with no closing ---",
        ok="name: demo, then a closing ---",
    ),
    _rule(
        "SK-FM-003",
        "The frontmatter is safe YAML",
        "error",
        None,
        ("@spec",),
        "skill",
        (f"{_SPEC}8", f"{_SPEC}12", "OWN:D-S01-13"),
        rationale="The block must load as a YAML 1.2 mapping with no duplicate keys, aliases or "
        "custom tags and within the nesting limits, so that a hostile file cannot exhaust the "
        "parser. The nesting guard counts every opening bracket of the block, quoted or not, so "
        "more than 32 unclosed ones in plain text also fail it.",
        fix="Use plain keys and values: remove aliases, tags and duplicate keys.",
        fail="name: [ (a list that is never closed)",
        ok="name: demo",
    ),
    _rule(
        "SK-FM-004",
        "name and description are present",
        "error",
        None,
        ("@spec",),
        "skill",
        (f"{_SPEC}1",),
        rationale="The spec requires both fields; a skill without them cannot be listed or "
        "triggered.",
        fix="Add name and description to the frontmatter.",
        fail="a frontmatter with a name and no description",
        ok="a frontmatter with a name and a description",
    ),
    _rule(
        "SK-FM-005",
        "Only known frontmatter keys are used",
        "warn",
        "core",
        ("@ours",),
        "skill",
        (f"{_PLATFORM}1", "OWN:D-S01-3"),
        rationale="A key outside the 20 fields Claude Code reads is ignored, which usually means "
        "a typo.",
        fix="Fix the spelling (the hint names the closest field) or remove the key.",
        fail="descripton: Use when asked.",
        ok="description: Use when asked.",
    ),
    _rule(
        "SK-FM-006",
        "Frontmatter values have the type the format names",
        "error",
        None,
        ("@spec",),
        "skill",
        (f"{_SPEC}4", f"{_PLATFORM}1", f"{_PLATFORM}2"),
        rationale="A value of the wrong type (a list for name, a word for a switch) is rejected "
        "or silently dropped by clients, and an enum field takes only its listed values.",
        fix="Give each field the type the format names: text, a list of text, a switch or a map.",
        fail="disable-model-invocation: maybe",
        ok="disable-model-invocation: true",
    ),
    _rule(
        "SK-FM-007",
        "compatibility is a short text",
        "error",
        None,
        ("@spec",),
        "skill",
        (f"{_SPEC}4", f"{_SPEC}6"),
        rationale="When present, compatibility is a text of 1 to 500 characters that names the "
        "environment the skill needs.",
        fix="Shorten the text, or remove the key.",
        fail='compatibility: ""',
        ok="compatibility: Needs git and Python 3.12",
    ),
    _rule(
        "SK-HOOK-001",
        "Skill hooks stay within the platform limits",
        "error",
        None,
        ("@ours",),
        "skill",
        (f"{_DOCS}21", f"{_DOCS}20", "OWN:D-S01-13"),
        rationale="Claude Code takes at most 1,024 hook handlers and 16,384 matcher characters "
        "per skill, and an if condition only on six events.",
        fix="Merge handlers, shorten the matchers and drop if from the other events.",
        fail="an if condition on a Stop hook",
        ok="an if condition on a PreToolUse hook",
    ),
)

_NAMES: Final = (
    _rule(
        "SK-NAME-001",
        "name uses lowercase letters, digits and single hyphens",
        "error",
        None,
        ("@spec",),
        "skill",
        (f"{_SPEC}2",),
        rationale="The name must match a-z, 0-9 and single hyphens between words, in ASCII, "
        "with no leading, trailing or double hyphen.",
        fix="Rename to lowercase ASCII words joined by single hyphens.",
        fail="name: My_Skill",
        ok="name: my-skill",
    ),
    _rule(
        "SK-NAME-002",
        "name is 1 to 64 characters long",
        "error",
        None,
        ("@spec",),
        "skill",
        (f"{_SPEC}6",),
        rationale="The spec limits the name to 64 characters.",
        fix="Shorten the name.",
        fail="a name of 70 characters",
        ok="name: demo",
    ),
    _rule(
        "SK-NAME-003",
        "name equals the folder name",
        "error",
        None,
        ("@spec",),
        "skill",
        (f"{_SPEC}2", f"{_SPEC}6"),
        rationale="The spec and skills-ref require the name to equal the folder; runtime clients "
        "only warn and load, and this gate is stricter on purpose.",
        fix="Rename the folder or the name so that they match.",
        fail="folder demo with name: other",
        ok="folder demo with name: demo",
    ),
    _rule(
        "SK-NAME-004",
        "name avoids the reserved words",
        "error",
        None,
        ("@platform",),
        "skill",
        (f"{_PLATFORM}2", f"{_SPEC}9"),
        rationale="synced and anthropic-skills are reserved and angle brackets are refused; the "
        "words anthropic and claude are an error for the claude.ai target and a warning "
        "elsewhere.",
        fix="Pick a name that has none of the reserved words.",
        fail="name: claude-helper",
        ok="name: release-notes",
        by_target=_CLAUDE_AI_ERROR,
    ),
    _rule(
        "SK-NAME-005",
        "name has no generic word",
        "warn",
        None,
        ("@platform",),
        "skill",
        (f"{_SPEC}9",),
        rationale="A word such as helper, utils, tools, documents, data or files says nothing "
        "about when to use the skill.",
        fix="Name the task, not the kind of thing.",
        fail="name: data-helper",
        ok="name: invoice-parser",
    ),
)

_DESCRIPTION: Final = (
    _rule(
        "SK-DESC-001",
        "description is not empty",
        "error",
        None,
        ("@spec",),
        "skill",
        (f"{_SPEC}3", f"{_SPEC}8"),
        rationale="The description is what the model reads to decide whether to use the skill.",
        fix="Write one or two sentences that say what the skill does and when to use it.",
        fail='description: ""',
        ok="description: Parses invoices. Use when the user shares an invoice.",
    ),
    _rule(
        "SK-DESC-002",
        "description is at most 1,024 characters",
        "error",
        None,
        ("@spec",),
        "skill",
        (f"{_SPEC}3",),
        rationale="The spec caps the parsed description at 1,024 characters.",
        fix="Cut the description down and move detail into the body.",
        fail="a description of 1,300 characters",
        ok="a description of 300 characters",
    ),
    _rule(
        "SK-DESC-003",
        "description fits the Claude Code listing",
        "warn",
        None,
        ("@platform",),
        "skill",
        (f"{_PLATFORM}2",),
        rationale="Claude Code cuts description and when_to_use together at 1,536 characters in "
        "its skill listing, which hides any trigger words after that point.",
        fix="Shorten them, or move detail into the body.",
        fail="a description and when_to_use of 1,800 characters",
        ok="a description and when_to_use of 400 characters",
    ),
    _rule(
        "SK-DESC-004",
        "description says when to use the skill",
        "warn",
        "core",
        ("@platform",),
        "skill",
        (f"{_SPEC}15",),
        rationale="The model chooses a skill by matching the task against its description; one "
        "with no trigger phrase is rarely chosen.",
        fix="Add a sentence that starts with Use when and names the situation.",
        fail="description: Parses invoices.",
        ok="description: Parses invoices. Use when the user shares an invoice.",
    ),
    _rule(
        "SK-DESC-005",
        "description is written in the third person",
        "warn",
        "core",
        ("@platform",),
        "skill",
        (f"{_SPEC}14",),
        rationale="The description is added to a system prompt, and a point of view that shifts "
        "between I and you confuses the model.",
        fix="Rewrite it without I, we or you, outside quotes and code.",
        fail="description: I help you parse invoices.",
        ok="description: Parses invoices for the user.",
    ),
    _rule(
        "SK-DESC-006",
        "description is specific",
        "warn",
        None,
        ("@platform",),
        "skill",
        (f"{_SPEC}15",),
        rationale="A description under 40 characters, or one that only says helps with or does "
        "stuff, gives the model nothing to match.",
        fix="Name the input, the output and the situation.",
        fail="description: Helps with files.",
        ok="description: Extracts line items from invoice PDFs into a CSV file.",
    ),
    _rule(
        "SK-DESC-007",
        "description has no angle brackets",
        "warn",
        None,
        ("@platform",),
        "skill",
        (f"{_SPEC}10", f"{_SPEC}12"),
        rationale="The packager of claude.ai refuses < and > in a description, and Claude Code "
        "only escapes them.",
        fix="Write the placeholder in words, without angle brackets.",
        fail="description: Use <this> skill",
        ok="description: Use this skill",
        by_target=_CLAUDE_AI_ERROR,
    ),
)

_BODY: Final = (
    _rule(
        "SK-BODY-001",
        "SKILL.md is shorter than 500 lines",
        "warn",
        "core",
        ("@uber-derived",),
        "skill",
        (f"{_SPEC}5", "U:What a skill is"),
        rationale="The whole file loads when the skill runs, so a long file spends the context "
        "of every run.",
        fix="Move detail into files under references/ and link them from the body.",
        fail="a SKILL.md of 620 lines",
        ok="a SKILL.md of 180 lines",
    ),
    _rule(
        "SK-BODY-002",
        "The body stays within 5,000 tokens",
        "warn",
        "core",
        ("@platform",),
        "skill",
        (f"{_SPEC}5", f"{_PLATFORM}12"),
        rationale="The body is read in full on each run; past 5,000 tokens it crowds out the task.",
        fix="Cut repeated text and move reference material into references/.",
        fail="a body of 7,200 tokens",
        ok="a body of 1,400 tokens",
    ),
    _rule(
        "SK-BODY-003",
        "The body is not empty",
        "warn",
        "core",
        ("@ours",),
        "skill",
        (f"{_SPEC}1", "OWN:D-S01-3"),
        rationale="A skill with a frontmatter and no instructions has nothing to run.",
        fix="Write the steps of the procedure under the frontmatter.",
        fail="a frontmatter and nothing after it",
        ok="a frontmatter and a numbered procedure",
    ),
    _rule(
        "SK-BODY-004",
        "The always-loaded listing stays small",
        "warn",
        "always-on",
        ("@uber-derived",),
        "skill",
        (f"{_SPEC}3", "U:What a skill is", "OWN:D-S01-8"),
        rationale="The name and the description are loaded in every session; over 100 tokens is "
        "an info and over 150 tokens a warning.",
        fix="Shorten the description and when_to_use.",
        fail="a listing of 220 tokens",
        ok="a listing of 60 tokens",
    ),
)

_REFERENCES: Final = (
    _rule(
        "SK-REF-001",
        "Every referenced file exists",
        "error",
        None,
        ("@uber-derived",),
        "skill",
        (f"{_SPEC}5", f"{_SPEC}30"),
        rationale="A path or a link in the body that leads nowhere sends the model to a file it "
        "cannot read.",
        fix="Create the file, or correct the path.",
        fail="See references/api.md (the file is missing)",
        ok="See references/api.md (the file exists)",
    ),
    _rule(
        "SK-REF-002",
        "References are one level deep",
        "warn",
        "core",
        ("@platform",),
        "skill",
        (f"{_SPEC}16",),
        rationale="A file reached from SKILL.md that links further files is read only in part, "
        "so the last file is often missed.",
        fix="Link every reference from SKILL.md itself.",
        fail="references/a.md links references/b.md",
        ok="SKILL.md links both references/a.md and references/b.md",
    ),
    _rule(
        "SK-REF-003",
        "Long references open with a contents list",
        "warn",
        None,
        ("@platform",),
        "skill",
        (f"{_SPEC}16",),
        rationale="A reference of more than 100 lines is previewed before it is read; a contents "
        "list at the top shows the model what the file holds.",
        fix="Open the file with a Contents heading or a list of its sections.",
        fail="a reference of 300 lines that starts with prose",
        ok="a reference of 300 lines that starts with a Contents list",
    ),
    _rule(
        "SK-REF-004",
        "Paths use forward slashes",
        "warn",
        None,
        ("@platform",),
        "skill",
        (f"{_SPEC}18",),
        rationale="A backslash path works on one operating system only, and the model copies it "
        "as written.",
        fix="Write the path with forward slashes.",
        fail="scripts\\run.sh",
        ok="scripts/run.sh",
    ),
)

_WORKFLOW_RULES: Final = (
    _rule(
        "SK-WF-001",
        "Steps are numbered, small and checkable",
        "warn",
        "core",
        ("@uber",),
        "skill",
        _WORKFLOW,
        rationale="A procedure of numbered steps with at most three actions each and a cue for "
        "how to verify the result is followed more reliably.",
        fix="Number the steps 1 to n, split a step that does more than three things and say "
        "what a good result looks like.",
        fail="step 2 asks for four actions and says nothing about the result",
        ok="step 2 asks for one action and says what output to expect",
    ),
    _rule(
        "SK-WF-002",
        "Every step has a command and a result check",
        "warn",
        "core",
        ("@uber",),
        "skill",
        _WORKFLOW,
        rationale="A step that names a concrete command, and says how to check its result "
        "afterwards, leaves the model nothing to guess.",
        fix="Put the command in a code block and add what the result should show.",
        fail="Step 3: update the lockfile.",
        ok="Step 3: run uv lock, then check that it exits with code 0.",
    ),
    _rule(
        "SK-WF-003",
        "An error-recovery table lists real fixes",
        "warn",
        "core",
        ("@uber",),
        "skill",
        _WORKFLOW,
        rationale="When a step fails the model needs a table of symptoms and remedies; rows that "
        "only say try again do not count.",
        fix="Add an Error recovery section with a table of at least two symptom and fix rows.",
        fail="no Error recovery section",
        ok="an Error recovery section with a two-row table of symptoms and fixes",
    ),
    _rule(
        "SK-WF-004",
        "Long procedures carry a checklist and pitfalls",
        "info",
        None,
        ("@platform",),
        "skill",
        (f"{_SPEC}21", f"{_SPEC}22"),
        rationale="A procedure of five or more steps is easier to follow with a task checklist, "
        "and a long body with a Gotchas section.",
        fix="Add a - [ ] checklist, or a Gotchas heading for the known pitfalls.",
        fail="eight steps and no checklist",
        ok="eight steps and a - [ ] checklist",
    ),
)

_PORTABILITY: Final = (
    _rule(
        "SK-PORT-001",
        "Frontmatter keys are accepted by every target",
        "warn",
        None,
        ("@ours",),
        "skill",
        (f"{_PLATFORM}3", "F:gap-agent-run-contracts-37"),
        rationale="A key that one target does not read is dropped there, and claude.ai refuses "
        "the upload.",
        fix="Remove the key, or move it under metadata.",
        fail="model: opus, for the claude-ai target",
        ok="only name and description",
        by_target=_CLAUDE_AI_ERROR,
    ),
    _rule(
        "SK-PORT-002",
        "No absolute path of a user",
        "warn",
        None,
        ("@uber-derived",),
        "skill",
        (f"{_SPEC}30", "F:adr-reference-30", "OWN:D-S01-3"),
        rationale="A path such as /Users/ada/notes names a person and a machine, and breaks "
        "everywhere else; a home-relative path is only an info.",
        fix="Use a path relative to the skill, or ${CLAUDE_SKILL_DIR}.",
        fail="/Users/ada/notes/todo.md",
        ok="references/todo.md",
    ),
    _rule(
        "SK-PORT-003",
        "No command of one operating system",
        "info",
        None,
        ("@uber-derived",),
        "skill",
        (f"{_SPEC}30",),
        rationale="A command such as brew or osascript runs on one system only.",
        fix="Name the tool and let the model pick the platform's own command.",
        fail="brew install jq",
        ok="Install jq with the package manager of the platform.",
    ),
    _rule(
        "SK-PORT-004",
        "No statement that goes out of date",
        "warn",
        None,
        ("@platform",),
        "skill",
        (f"{_SPEC}17",),
        rationale="Text such as before 2026 or the latest version becomes wrong without any "
        "change to the file.",
        fix="State the version, or move the old pattern into an Old patterns section.",
        fail="Use the latest version before 2026.",
        ok="Use the version pinned in pyproject.toml.",
    ),
    _rule(
        "SK-SCRIPT-001",
        "Scripts never wait for input",
        "warn",
        "core",
        ("@platform",),
        "skill",
        (f"{_SPEC}20",),
        rationale="A script that prompts hangs, because the model cannot answer a terminal prompt.",
        fix="Take the value from an argument or an environment variable.",
        fail="name = input('Name: ')",
        ok="name = sys.argv[1]",
    ),
)

_SECURITY: Final = (
    _rule(
        "SK-SEC-001",
        "No MCP server configuration ships with a skill or a plugin",
        "error",
        None,
        ("@uber", "@ours"),
        "both",
        (
            f"{_SPEC}30",
            "F:skill-security-prior-art-38",
            "U:Marketplace architecture",
            "OWN:D-S01-14",
        ),
        rationale="A .mcp.json or mcp.json file, or an mcpServers key in plugin.json, starts a "
        "server on install and is banned from skills. It is reported once for the skill folder "
        "and once for the plugin root that holds it, so a skill inside a plugin can show it "
        "twice.",
        fix="Remove the file or the key; document the server in the body instead.",
        fail=".mcp.json at the skill root",
        ok="no mcp.json file",
    ),
    _rule(
        "SK-SEC-002",
        "No hooks and no unrestricted Bash",
        "warn",
        "always-on",
        ("@ours",),
        "skill",
        ("F:gap-agent-run-contracts-37", f"{_PLATFORM}7", "OWN:D-S01-3"),
        rationale="A hook runs without asking, and a bare Bash tool permission lets the skill "
        "run any command.",
        fix="Drop the hooks and list the exact commands in allowed-tools.",
        fail="allowed-tools: Bash",
        ok="allowed-tools: Bash(git status)",
    ),
    _rule(
        "SK-SEC-003",
        "SKILL.md holds no hidden character",
        "error",
        None,
        ("@ours",),
        "skill",
        ("F:skill-security-prior-art-16", f"{_PLATFORM}2", "OWN:D-S01-15"),
        rationale="Zero-width, bidirectional and other control characters hide instructions "
        "from a reader and still reach the model.",
        fix="Delete the characters; the finding gives their position.",
        fail="a zero-width space in the description",
        ok="plain visible text",
    ),
    _rule(
        "SK-CFG-001",
        "Suppression comments follow the grammar",
        "warn",
        None,
        ("@ours",),
        "skill",
        ("OWN:D-S01-12",),
        rationale="A malformed yakiire:ignore comment suppresses nothing, so the finding it was "
        "meant to silence stays. A well-formed comment that names an unknown rule, or a rule whose "
        "finding is an error, is not reported and suppresses nothing either.",
        fix='Write <!-- yakiire:ignore SK-WF-002 reason="3 to 200 characters" -->.',
        fail="<!-- yakiire:ignore SK-WF-002 -->",
        ok='<!-- yakiire:ignore SK-WF-002 reason="user-facing summary" -->',
    ),
)

_PLUGIN: Final = (
    _rule(
        "SK-PLG-001",
        "The evals folder a plugin declares exists",
        "error",
        None,
        ("@ours",),
        "plugin",
        (f"{_DOCS}27", f"{_DOCS}42", "OWN:D-S01-14"),
        rationale="A manifest that names an experimental.evals folder that is not there breaks "
        "the eval run.",
        fix="Create the folder, or remove experimental.evals from the manifest.",
        fail='"evals": "evals" with no evals folder',
        ok='"evals": "evals" with an evals folder',
    ),
    _rule(
        "SK-EXT-001",
        "claude plugin validate reports no problem",
        "warn",
        None,
        ("@ours",),
        "plugin",
        (f"{_DOCS}40", f"{_DOCS}41", "OWN:D-S01-18"),
        rationale="Claude Code validates a plugin better than any rule here can; this opt-in "
        "rule maps its findings into the report.",
        fix="Fix what claude plugin validate reports.",
        fail="claude plugin validate reports an unknown manifest key",
        ok="claude plugin validate reports nothing",
    ),
)

CATALOG: Final[tuple[RuleSpec, ...]] = tuple(
    sorted(
        (
            *_LAYOUT,
            *_FRONTMATTER,
            *_NAMES,
            *_DESCRIPTION,
            *_BODY,
            *_REFERENCES,
            *_WORKFLOW_RULES,
            *_PORTABILITY,
            *_SECURITY,
            *_PLUGIN,
        ),
        key=lambda spec: spec.id,
    )
)
BY_ID: Final[Mapping[str, RuleSpec]] = MappingProxyType({spec.id: spec for spec in CATALOG})
