"""Every help string of the lock and baseline commands, in one place (CT-22).

Module-level `Final` strings and nothing else: no function, no class, no computed text, so a test
can read them from the syntax tree and one changed word shows up as one failing comparison. The
command modules put them into the help of their Typer apps, in this order for the group help:
`GROUP_HELP`, `TERMINAL_RULE_NOTE`, `INERT_KEY_NOTE`, `HOME_NOTE`, `REVOKE_REMOVE_NOTE`,
`WRITE_ORDER_NOTE`, `EXIT_CODE_PARAGRAPH`, each as a paragraph of its own. The text of every
command and option is added below by the unit that builds that command; the rendered help is then
frozen byte for byte, so a word changed here is a decision, not an accident.

The shared paragraphs state the limits plainly: the terminal rule prevents accidents and is not a
defense against a program that drives a pseudo-terminal (S12G-1); the new commands refuse an unsafe
home and the other callers of the home are a known limit (S12G-2); a later remove withdraws the
approvals of the same kind and name at the same hash, a revoke withdraws none, and the gate reads
an approval by hash and tier only (S12G-10).
"""

from typing import Final

GROUP_HELP: Final = (
    "Keep skills.lock, the record of the skills you reviewed and approved, and check what is "
    "installed against it. Each approval and each change is also written to an append-only "
    "ledger in the yakiire home. A lock entry records a review; it does not show that a skill is "
    "harmless, because the scan behind it is static: it reads files, runs nothing and calls no "
    "model."
)

EXIT_CODE_PARAGRAPH: Final = (
    "Exit status: 0 for success, an allow, a valid file or a clean result; 1 for a negative "
    "result: a denied check, a verify --frozen with any finding, a ledger that does not verify, "
    "an invalid policy file, an add that is denied or a diff with differences; 3 when a check or "
    "an add needs an approval that nobody gave (reason security_refusal); 2 for a usage error, "
    "any refusal and an internal error. Standard output holds the result; standard error holds "
    "error:, reason: and, for unsafe_home and feed_rejected, detail:. The reasons of exit 2 are "
    "approval_requires_terminal, approval_challenge_failed, unsafe_home, lock_corrupt, "
    "lock_version_unsupported, lock_busy, lock_write_failed, ledger_write_failed, "
    "ledger_tampered, store_error, policy_invalid, bad_text, bad_usage, unknown_key, "
    "hash_mismatch, resolver_unavailable, rescan_unavailable, diff_hex_unavailable, "
    "plugin_unsupported, source_path_unsupported and feed_rejected."
)

TERMINAL_RULE_NOTE: Final = (
    "The terminal rule prevents accidents; it is not a security boundary. An approval needs both "
    "standard input and standard output on a terminal, and the challenge printed in the prompt "
    "typed back: it is new at each call, so a pipe, a redirect, a CI job or a script that does "
    "not read the prompt cannot approve by mistake. A program that opens a pseudo-terminal and "
    "reads the prompt (python pty, expect, a driver around script) passes both checks. That is "
    "a known limit, not a defense: script with input from /dev/null passes the terminal check "
    "and fails the challenge. Approve at your own terminal."
)

INERT_KEY_NOTE: Final = (
    "The configuration key scanner.approve_without_tty is still accepted and does nothing here: "
    "these commands never read it, and no config.yaml, in a project or in the home, can turn the "
    "approval off."
)

HOME_NOTE: Final = (
    "Each command checks the yakiire home before it reads or writes anything: a real folder "
    "owned by you with no group or other permission bits. Otherwise it stops with reason "
    "unsafe_home and the cause as detail. The one exception is a read of a home that does not "
    "exist yet, which counts as an empty store; nothing is created. Other callers of the home "
    "(scan --record, the installer, doctor) are not changed here, which is a known limit."
)

REVOKE_REMOVE_NOTE: Final = (
    "lock remove, and removing an installed item, withdraw the approvals of the same kind and "
    "name at the same folder hash, from any origin and at any tier: their rows stay in the ledger "
    "and are no longer honoured, so the next time that folder needs an approval it is asked for "
    "again. The gate reads an approval by folder hash and tier only, so an approval under another "
    "name still counts for the same folder. lock revoke withdraws no approval: a revoked hash, "
    "name, publisher or signer is denied before any approval is read. The ruleset version and the "
    "report hash that an approval also stores are kept for a later gate and are not read today (a "
    "known limit)."
)

WRITE_ORDER_NOTE: Final = (
    "Write order. lock add and lock remove write the ledger rows and skills.lock under one lock, "
    "and the change is announced only after both succeeded. When skills.lock cannot be written "
    "after the ledger rows were, the rows stay, a fail row follows them and the command exits 2 "
    "with lock_write_failed: an approval that lock add wrote stands even then (a known limit), "
    "and so does a withdrawal that lock remove wrote. lock approve writes "
    "one ledger row and no lock bytes. lock revoke writes the revocation store first and the "
    "ledger row second; if the row fails the revocation stays. scan baseline add writes the "
    "baseline file first and its ledger event second; a file without a verified event approves "
    "nothing. skills.lock and scan-baseline.json are created with mode 0666 minus your umask: "
    "0644 under umask 022, 0664 under 002, 0666 under 000. The ledger copy is mode 0600 in a "
    "folder of mode 0700."
)

# --- the read side: status, ledger, policy (unit U5) --------------------------------------------

LOCK_APP_NAME: Final = "lock"
LEDGER_GROUP_NAME: Final = "ledger"
POLICY_GROUP_NAME: Final = "policy"

OPT_HOME: Final = (
    "The yakiire home to use instead of $YAKIIRE_HOME or ~/.yakiire. It must be an absolute path."
)
OPT_JSON: Final = "Print one line of JSON instead of text."
OPT_SCOPE: Final = (
    "Which skills.lock to use: user (in the yakiire home) or project (.yakiire/skills.lock "
    "under the current folder)."
)
OPT_LIMIT: Final = "How many of the newest ledger events to list, at least 1."
OPT_ANCHOR: Final = (
    "The head hash you saved earlier, 64 hex characters. The chain fails if its head differs."
)
ARG_POLICY_FILE: Final = "The policy file to check. Nothing else is read."

STATUS_SUMMARY: Final = "Show what skills.lock holds and whether anything in it is revoked."
STATUS_HELP: Final = (
    "List each entry of skills.lock with its approval tier, folder hash, risk class, scan "
    "recommendation and provenance level, and say whether the revocation store marks it as "
    "revoked. It only reads: it creates no file, and a yakiire home that does not exist yet "
    "counts as an empty store."
)

LEDGER_GROUP_HELP: Final = "Read the append-only ledger of approvals and changes."
LEDGER_SHOW_SUMMARY: Final = "Check the ledger chain, then list the newest events."
LEDGER_SHOW_HELP: Final = (
    "Check the ledger chain first and print chain: ok or chain: tampered, then list the newest "
    "events, oldest first, as the ledger copy holds them. The exit status is 0 even when the "
    "chain is tampered; use ledger verify for a status that fails."
)
LEDGER_VERIFY_SUMMARY: Final = "Recompute the ledger chain and compare it with its copy."
LEDGER_VERIFY_HELP: Final = (
    "Recompute every hash and link of the ledger and compare the copy of the ledger line by "
    "line. Exit 0 when the chain holds, 1 when it is tampered, 2 when the store cannot be read. "
    "With --anchor the head hash must also be the one you saved."
)

POLICY_GROUP_HELP: Final = "Show or check the security policy."
POLICY_SHOW_SUMMARY: Final = "Show the policy in force: the user policy tightened by the project's."
POLICY_SHOW_HELP: Final = (
    "Print the policy that applies here: the user policy in the yakiire home, tightened by the "
    "project policy in .yakiire/security-policy.json. A project policy can only tighten; each "
    "key it would loosen is ignored and named in a note. A missing file is the default policy."
)
POLICY_CHECK_SUMMARY: Final = "Check that one policy file is valid."
POLICY_CHECK_HELP: Final = (
    "Read one policy file and say whether it is valid. Exit 0 when it is, 1 when it is not "
    "(the message names the place and the kind of problem, never the value), 2 when the file "
    "cannot be read."
)

# --- lock check (unit U6) -----------------------------------------------------------------------

ARG_CHECK_PATH: Final = "The skill folder to check. It is scanned and hashed; it is not changed."
OPT_TIER: Final = (
    "The tier to check at: always-on, core, domain or external. The default is external, "
    "where every folder needs an approval."
)
OPT_ORIGIN: Final = "Where the skill comes from, as a name such as local. The default is local."
OPT_VERSION: Final = "The version of the skill, if you want it noted."
OPT_AS_CHECK: Final = (
    "A name to show as as: in the text output. A check records nobody and writes nothing."
)

CHECK_SUMMARY: Final = "Ask the install gate what it would do with a skill folder."
CHECK_HELP: Final = (
    "Scan the folder PATH and print what the install gate decides for it at the given tier: "
    "allow, ask or deny, the reason, what the tier requires and what was seen. The scan is "
    "static: it reads files, runs nothing and calls no model. A check only reads: it writes no "
    "ledger row, no lock, no store, no folder and no event, and a yakiire home that does not "
    "exist yet counts as an empty store. Exit status: 0 for allow, 1 for deny, 3 for an ask that "
    "nobody answered (reason security_refusal, with the decision still on standard output), 2 "
    "for a usage error or a refusal. An approval that the ledger holds for exactly this folder "
    "hash at exactly this tier turns an ask into an allow; the same hash at another tier still "
    "asks."
)

# --- lock approve and lock remove (unit U7) -----------------------------------------------------

ARG_KEY: Final = "The key of the lock entry, kind:name@origin, for example skill:basic@local."
OPT_HASH: Final = (
    "Required. The folder hash of the entry, 64 hex characters, with or without sha256:. It must "
    "be the hash the entry holds, so you approve what you looked at."
)
OPT_AS_ACTOR: Final = (
    "The name to record as the actor of this change, instead of $YAKIIRE_ACTOR or local. It is a "
    "label you give, not a proof of who you are."
)
OPT_NOTE: Final = (
    "A note to record with the approval, such as why you reviewed it. Up to 200 characters."
)

APPROVE_SUMMARY: Final = "Approve one lock entry by its exact folder hash, at your terminal."
APPROVE_HELP: Final = (
    "Record that you reviewed the entry KEY of skills.lock and approve exactly its folder hash at "
    "the tier the entry was locked at. The tier is never an option. --hash must be the hash of the "
    "entry. The approval is one ledger row (the note, the channel tty_challenge, and the ruleset "
    "version and report hash when the entry carries them); skills.lock is not changed. It needs "
    "standard input and standard output on a terminal and the challenge typed back, as the "
    "terminal rule in lock --help says. The screen shows the tier, origin, key, risk class, scan "
    "recommendation, file and URL counts and the first 12 characters of the hash; it cannot show "
    "the findings, because the lock does not store them. All of it is what skills.lock says, not "
    "a new scan, and in the project scope that file belongs to the repository: run lock check "
    "on the folder first. Later, the same hash at the same tier is "
    "allowed by this row. Exit status: 0 approved; 2 for a bad option, an unknown key, a hash that "
    "does not match, no terminal, a wrong answer, an unsafe home or a ledger that cannot be "
    "written."
)

REMOVE_SUMMARY: Final = "Remove one entry from skills.lock."
REMOVE_HELP: Final = (
    "Remove the entry KEY from skills.lock and write a remove row to the ledger, under one lock. "
    "It needs no terminal, because it only tightens. The remove row withdraws the approvals of the "
    "same kind and name at the hash of the entry: see the notes in lock --help. Exit status: 0 "
    "removed; 2 for a bad option, an unknown key, an "
    "unsafe home, or a lock or ledger that cannot be written."
)

# --- lock add (unit U8) -------------------------------------------------------------------------

ARG_ADD_PATH: Final = (
    "The skill folder to lock. It must be a real folder inside the current folder, not a link and "
    "not the current folder itself. It is scanned and hashed; it is not changed."
)
OPT_KEY: Final = (
    "The key of the entry, skill:name@origin. The default is skill:<folder name>@<origin>. "
    "Plugin keys are not supported yet."
)
OPT_COMMIT: Final = "The commit the folder came from, 40 lowercase hex characters, to be noted."
OPT_SOURCE_URL: Final = "The address the folder came from, to be noted. Up to 200 characters."
OPT_APPROVE: Final = (
    "When the gate says ask, show the scan on your terminal and approve it by typing the "
    "challenge back. It needs standard input and standard output on a terminal. It does nothing "
    "when the gate allows, and it never changes a deny."
)

ADD_SUMMARY: Final = "Scan a skill folder and lock it, when the install gate allows it."
ADD_HELP: Final = (
    "Scan the folder PATH once, ask the install gate about it at the given tier, and when the gate "
    "allows it write the entry to skills.lock and an install row to the ledger, under one lock. "
    "The entry holds the folder hash the gate evaluated, the scan summary, provenance level 0 and "
    "the tier. An entry with the same key is replaced. A deny writes nothing and exits 1, even "
    "with --approve. An ask that nobody answered writes nothing and exits 3 with reason "
    "security_refusal, and the decision on standard output. With --approve an ask is put to you: "
    "the screen shows the tier, origin, key, risk class, scan recommendation, the reason for the "
    "ask, up to 5 findings (rule, severity, file and line), the file and URL counts and the first "
    "12 characters of the hash, and you type the challenge back. It needs standard input and "
    "standard output on a terminal, as the terminal rule in lock --help says; a refusal exits 2 "
    "and writes nothing. Only then are the entry, an install row (decision ask) and an approve row "
    "(the note, the channel tty_challenge, and the ruleset version and report hash) written under "
    "one lock. If skills.lock cannot be written after the rows, the rows stay, a fail row follows "
    "and the approval stands: it counts for the same hash at the same tier. --approve on an allow "
    "is ignored. The project scope makes the folder .yakiire in the current folder only after the "
    "gate allowed and, for an ask, after you approved. The scan is static: it reads files, runs "
    "nothing and calls no model. The lock file mode is 0666 minus the umask, as the notes in lock "
    "--help say. Exit status: 0 locked; 1 deny; 3 ask; 2 for a bad option, a PATH that cannot be "
    "locked, an unsafe home, no terminal, a wrong answer, or a lock or ledger that cannot be "
    "written."
)

# --- scan baseline add (unit U10) ---------------------------------------------------------------

BASELINE_APP_NAME: Final = "baseline"
BASELINE_GROUP_HELP: Final = (
    "Approve a scan baseline: a file of findings you chose to live with. The file approves "
    "nothing by itself. scan --baseline honours it only when the ledger of the yakiire home "
    "holds a verified baseline event that names the hash of the file, the tier and the ruleset, "
    "and only the tiers domain and external honour a baseline at all."
)
OPT_FROM_REPORT: Final = (
    "Required. A scan report of one skill, as printed by scan skill --json or written with "
    "--output. A report of a plugin is not supported. At most 4 MiB."
)
OPT_BASELINE_TIER: Final = (
    "Required. The tier the baseline is approved for, domain or external. The tiers core and "
    "always-on never honour a baseline, so they are refused."
)
OPT_BASELINE_REASON: Final = (
    "Required. Why these findings are accepted, 3 to 200 characters. It is kept in the baseline "
    "file and in the ledger."
)
OPT_BASELINE_FILE: Final = (
    "Where to write the baseline file. The default is .yakiire/scan-baseline.json in the "
    "repository root, found by walking up from the current folder to the first .git, or in the "
    "current folder when there is none. An existing file is replaced."
)
BASELINE_ADD_SUMMARY: Final = (
    "Turn a scan report into a baseline file and approve it, at your terminal."
)
BASELINE_ADD_HELP: Final = (
    "Read the scan report given with --from-report and write a baseline file of its findings that "
    "are not suppressed and not critical (a critical finding is never baselined), each with its "
    "fingerprint, rule, file, the reason and your name. The written file is checked with the same "
    "parser scan --baseline uses before anything is asked. The screen shows the tier, the ruleset, "
    "the number of entries, how many there are of each severity, the 5 most severe entries with "
    "their severity, the path to be written and the first 12 characters of the hash of the file; "
    "the other entries are covered by your approval without being shown, and the report is "
    "trusted as given (it is not tied to a scan), so read the findings of the report you pass "
    "first; you type the challenge back, as the terminal rule in baseline --help says. Then the "
    "file is written and one baseline event is recorded in the "
    "ledger, with the channel tty_challenge in front of the reason. A baseline file is never "
    "written when the approval is refused. If the ledger cannot record the event after the file "
    "was written, the file stays and approves nothing: scan --baseline reports it as "
    "baseline_unapproved, and the command exits 2 with ledger_write_failed. Run it again to record "
    "the approval. Exit status: 0 written and approved; 2 for a bad option, a report that cannot "
    "be used, no terminal, a wrong answer, an unsafe home, or a file or ledger that cannot be "
    "written."
)
BASELINE_EXIT_PARAGRAPH: Final = (
    "Exit status: 0 for a baseline file that was written and approved; 2 for every refusal and "
    "every error. Standard output holds the result; standard error holds error:, reason: and, "
    "for unsafe_home, detail:. The reasons of exit 2 are approval_requires_terminal, "
    "approval_challenge_failed, unsafe_home, lock_write_failed (the baseline file could not be "
    "written), ledger_write_failed, ledger_tampered, store_error, bad_text and bad_usage, and "
    "baseline_invalid for a baseline that the parser of scan --baseline would refuse."
)

# --- lock verify (unit U11) ---------------------------------------------------------------------

OPT_VERIFY_ROOT: Final = (
    "The folder that holds the source trees of the entries: each entry is read at its own source "
    "path below it, and a relative folder is taken from the current folder. When the installer "
    "gives a resolver of its own, that one is used. With neither, the command exits 2 with reason "
    "resolver_unavailable."
)
OPT_OFFLINE: Final = "Accepted and ignored: this build never uses the network to verify."
OPT_QUICK: Final = (
    "Leave out the scan_stale findings. An entry whose only finding was scan_stale is shown as ok."
)
OPT_RESCAN: Final = "Not available yet: the command exits 2 with reason rescan_unavailable."
OPT_FROZEN: Final = (
    "Exit 1 when any entry is not ok. Without it the exit status is 0 whatever was found."
)

VERIFY_SUMMARY: Final = "Check that what is on disk still matches what skills.lock approved."
VERIFY_HELP: Final = (
    "Compare every entry of skills.lock with its source tree, with the revocation store and with "
    "the policy, and print one line per finding: ok, drift (source_changed or installed_modified), "
    "missing, refused, revoked, provenance_below_policy, scan_stale, tier_changed, commit_mismatch "
    "or unlocked. Nothing is repaired and skills.lock is never written. A run with no drift and no "
    "revocation in the store writes nothing, creates nothing and needs no store. For each drift "
    "finding a drift row is written to the ledger and then security.integrity.drift is published, "
    "with the observed hash when it could be computed; for each revocation found in the store "
    "security.revocation.hit is published and no row is written; a revocation by the policy is "
    "shown and publishes nothing. The ledger is written only after the home passed the home check "
    "described in lock --help. The exit status is 0 whatever was found; with --frozen it is 1 when "
    "any entry is not ok. Exit status: 0; 1 with --frozen and a finding; 2 for a bad option, no "
    "source of trees (resolver_unavailable), --rescan (rescan_unavailable), an unsafe home, or a "
    "policy, lock, store or ledger that cannot be read or written."
)

# --- lock diff (unit U12) -----------------------------------------------------------------------

OPT_AGAINST: Final = (
    "What to compare the entry with: a folder, held to the rules of lock add (a real folder "
    "inside the current folder, no link, no .. segment), or a hash of 64 hexadecimal characters, "
    "with or without sha256:. A value of 64 hexadecimal characters is always a hash; any other "
    "value is a folder. Required."
)
OPT_DIFF_ROOT: Final = (
    "The folder that holds the source trees of the entries: the entry is read at its own source "
    "path below it, and a relative folder is taken from the current folder. Used only when "
    "--against is a folder and the installer gives no resolver of its own. With neither, the "
    "command exits 2 with reason resolver_unavailable."
)
DIFF_SUMMARY: Final = "List the files that differ between a locked entry and a folder or a hash."
DIFF_HELP: Final = (
    "Compare the tree of one entry of skills.lock with a folder, or with a hash whose file list "
    "was recorded by scan --record. Only file names and hashes are printed, never file contents, "
    "and nothing is written: no store, no folder, no lock file and no ledger row. Added is a file "
    "that only the --against side holds, removed a file that only the entry holds, changed a "
    "file on both sides with another digest or another executable bit. At most 200 names are "
    "shown, then a line with the counts. With a folder, both trees are read from disk now and a "
    "note says when the entry's tree is no longer the one that was locked. With a hash, both file "
    "lists come from the scan store; a missing store, or a hash that was never recorded, exits 2 "
    "with reason diff_hex_unavailable. Exit status: 0 when the trees are the same; 1 when they "
    "differ; 2 for an unknown key, a bad option, an unreadable tree, no source of trees "
    "(resolver_unavailable), diff_hex_unavailable, an unsafe home, or a lock or store that cannot "
    "be read."
)

# --- lock revoke (unit U13) ---------------------------------------------------------------------

OPT_REVOKE_HASH: Final = (
    "Selector. Revoke a skill by its folder hash, 64 lowercase hex characters, with or without "
    "sha256:. Give exactly one of --hash, --name, --publisher, --signer or --import."
)
OPT_REVOKE_NAME: Final = (
    "Selector. Revoke every skill or plugin of this name. It needs --kind, because a name is "
    "kept per kind of asset."
)
OPT_REVOKE_KIND: Final = "The kind of asset the --name is: skill or plugin. Used only with --name."
OPT_REVOKE_PUBLISHER: Final = "Selector. Revoke everything from this publisher (the origin)."
OPT_REVOKE_SIGNER: Final = "Selector. Revoke everything signed by this identity."
OPT_REVOKE_IMPORT: Final = (
    "Selector. Import this revocation feed (yakiire.security.revocations/1, at most 1 MiB). A "
    "relative path is taken from the current folder."
)
OPT_REVOKE_REASON: Final = "Required. Why it is revoked, 3 to 200 characters, plain text."
OPT_REVOKE_REF: Final = "A link or ticket to note with the revocation. Up to 200 characters."
OPT_EMIT_MANAGED: Final = (
    "Only with --import. Print the managed-settings JSON that turns off the plugins of the feed "
    "(enabledPlugins) on standard output, for a fleet to apply. Nothing is written to a file."
)

REVOKE_SUMMARY: Final = "Revoke a hash, name, publisher or signer, or import a revocation feed."
REVOKE_HELP: Final = (
    "Revoke what one selector names: --hash, --name with --kind, --publisher, --signer, or a "
    "whole feed with --import FILE. --reason is required. It needs no terminal, because it only "
    "tightens. The revocation is written to the store first and one revoke row to the ledger "
    "second; if the ledger row fails, the command exits 2 with ledger_write_failed (or "
    "ledger_tampered) and the revocation stays: it is never rolled back. No security event is "
    "published. A revoked hash, name, publisher or signer is denied before any approval is read; "
    "it does not remove an entry from skills.lock. Afterwards the command lists the entries of "
    "the user skills.lock that are revoked; this command takes no scope option, so the project "
    "lock is not read. A feed whose serial is lower than the stored one, or that reuses the "
    "stored serial with other contents, is rejected: a fail row is written and the command exits "
    "2 with reason "
    "feed_rejected and the cause as detail; the same feed again changes nothing and exits 0. "
    "--emit-managed-settings is accepted only with --import: it prints the enabledPlugins JSON "
    "and nothing else on standard output, and writes no file. Exit status: 0 revoked; 2 for no "
    "selector or two, a bad option or text, an unsafe home, a feed that cannot be read or is not "
    "valid, a rejected feed, or a store or ledger that cannot be written."
)
