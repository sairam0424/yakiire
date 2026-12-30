"""The number ledger of README.md: every number and number word, in the order of the document.

Each entry is the window of two words on each side of the number (the number between brackets) and
what it is tied to in the code (`tie`, a value that `test_docs_ledger_truth` reads from the package)
or why it says nothing about the code (`prose`). `test_docs_ledger` compares this list with the
numbers of the document, both ways, and each tie with the value of the code.
"""

from typing import Final

import tests.contracts.test_docs_ledger_truth as t
from tests.contracts.test_docs_ledger_reasons import (
    R_COUNT,
    R_DET,
    R_EXAMPLE,
    R_EXTERNAL,
    R_FORMAT,
    R_LITERAL,
    R_MEASURED,
    R_NAME,
    R_ONE_LINE,
    R_ORDINARY,
    R_PLACES,
    R_RANGE,
    R_VALUE,
)
from tests.contracts.test_docs_ledger_support import NumberEntry, prose, tie
from tests.contracts.test_docs_support import KIB
from yakiire.core.doctor_core import SQLITE_HEADER
from yakiire.core.settings_file import MAX_CONFIG_BYTES
from yakiire.install.exitmap import exit_status

README_NUMBERS: Final[tuple[NumberEntry, ...]] = (
    # line 5
    prose("content in [one] before you", R_DET),
    prose("There are [two] exceptions, both", R_COUNT),
    prose("two exceptions, [both] asked for", R_ORDINARY),
    # line 7
    tie("**Pre-release (version [0.0.0]).** Claude Code", t.VERSION),
    tie("only. Python [3.12] or newer.", t.PY_MIN),
    tie("Linux (Python [3.12] and 3.13)", t.LINUX_PYS[0]),
    tie("3.12 and [3.13]) and macOS", t.LINUX_PYS[1]),
    tie("macOS (Python [3.13]); Windows has", t.MAC_PYS[0]),
    # line 19
    tie("gives you [three] commands: `yakiire`,", t.N_SCRIPTS),
    prose("or bring [one] up to", "a pronoun in the help of `agent`, not a count"),
    tie("exit status [2] and changes", exit_status("E_MARKETPLACE_INVALID")),
    prose("also makes [two] lock files,", R_COUNT),
    tie("(exit status [5]) when the", exit_status("E_FROZEN_MISMATCH")),
    # line 35
    prose("looks in [three] places: your", R_COUNT),
    # line 52
    tie("`--limit` (default [25]) in text", t.UNUSED_LIMIT),
    tie("N x [24] hours counted", t.HOURS_PER_DAY),
    prose("you used [three] weeks ago", R_EXAMPLE),
    # line 54
    prose("installed for [one] project only", R_DET),
    prose("names the [first] 12, and", R_ORDINARY),
    tie("the first [12], and `--json`", t.NAMES_LISTED),
    prose("`available` is [0] and nothing", R_VALUE),
    prose("the wrong [one], so check", R_DET),
    # line 67
    prose("you give [both] (a `--config-dir`", R_ORDINARY),
    tie("(it exits [2] until you", t.EXIT_USAGE),
    # line 69
    tie("with exit [2]). Rows are", t.EXIT_USAGE),
    prose("skill typed [six] times with", R_EXAMPLE),
    prose("times with [one] the model", R_DET),
    prose("model chose [six] times; `--by", R_EXAMPLE),
    prose("window, with [zero] counts and", R_VALUE),
    prose("`--skills-dir`). A [zero] row means", R_VALUE),
    prose("counts the [zero] rows. In", R_VALUE),
    tie("cap of [20] rows; in", t.TOP_LIMIT),
    tie("default is [20]); `--limit` always", t.TOP_LIMIT),
    # line 89
    prose("session files, [1] for a", R_VALUE),
    prose("use and [0] for an", R_VALUE),
    # line 92
    prose("simply be [one] you like", R_DET),
    prose("count of [two] or three", R_EXAMPLE),
    prose("two or [three] says little.", R_EXAMPLE),
    prose("count as [two] uses (one", R_COUNT),
    prose("two uses ([one] `user`, one", R_COUNT),
    prose("(one `user`, [one] `agent`); the", R_COUNT),
    prose("occurrence seen [twice] counts once.", R_ORDINARY),
    prose("twice counts [once]. To list", R_ORDINARY),
    # line 102
    prose("use `--json` ([two] extra keys,", R_COUNT),
    prose("`--skills-dir`, the [two] lists together", R_COUNT),
    prose("count of [two] or three", R_EXAMPLE),
    prose("two or [three] says little.", R_EXAMPLE),
    # line 104
    prose("a real [one].)", R_DET),
    # line 114
    prose("(This [one] is a", R_DET),
    prose("the next [two] sections. The", R_COUNT),
    # line 116
    prose("own, `yakiire-tree-sha256-v2`: [one] SHA-256 over", R_DET),
    prose("`yakiire-tree-sha256-v2`: one SHA-[256] over a", R_NAME),
    prose("and the SHA-[256] of its", R_NAME),
    prose("move from [one] file to", R_DET),
    prose("lengths; the [two] give different", R_COUNT),
    prose("the new [one]. A `skills.lock`", R_DET),
    prose("names the [first] three; `--json`", R_ORDINARY),
    tie("the first [three]; `--json` reports", t.HASH_NOTE_NAMES),
    tie("HASH` exits [1] on a", t.EXIT_NEGATIVE),
    tie("more than [10,000] files, 20", t.HASH_MAX_FILES),
    tie("10,000 files, [20] MiB for", t.HASH_MAX_FILE_MIB),
    prose("MiB for [one] file or", R_DET),
    tie("file or [100] MiB in", t.HASH_MAX_TOTAL_MIB),
    # line 138
    tie("folders against [46] format rules", t.N_LINT_RULES),
    prose("rules with [one] tag; `--format", R_DET),
    prose("says why [one] exists with", R_DET),
    prose("fails and [one] that passes,", R_DET),
    prose("at its [three] stages (the", R_COUNT),
    # line 142
    tie("against the [46] format rules", t.N_LINT_RULES),
    # line 145
    prose("at its [three] stages; no", R_COUNT),
    # line 147
    prose("counted. The [two] examples above", R_COUNT),
    prose("above are [one] skill: at", R_DET),
    prose("tier its [three] warnings do", R_VALUE),
    # line 149
    tie("(at most [1] MiB, its", t.SKILL_MD_MIB),
    tie("at most [64] KiB), the", t.FRONTMATTER_KIB),
    prose("link in [three] places only", R_PLACES),
    prose("connection. The [one] exception is", R_DET),
    # line 151
    tie("private (mode [0600]), replaced atomically,", t.MODE_FILE),
    tie("with mode [0700], only then,", t.MODE_DIR),
    prose("redaction helper [first] and is", R_ORDINARY),
    tie("cut to [80] characters. `--home`", t.EXCERPT_CHARS),
    # line 153
    prose("stricter for [one] target is", R_DET),
    prose("the strictest [one] chosen. `--select`", R_DET),
    prose("(the nearest [one], searching upward", R_DET),
    prose("from the [first] `PATH`, at", R_ORDINARY),
    tie("at most [64] KiB; `--config", t.CONFIG_KIB),
    prose("FILE` names [one] instead) can", R_DET),
    prose("in the [first] folder you", R_ORDINARY),
    prose("know which [one] is read.", R_DET),
    # line 155
    prose("skill, on [one] line: `<!--", R_ONE_LINE),
    tie("reason of [3] to 200", t.IGNORE_REASON_MIN),
    tie("3 to [200] characters). Where", t.IGNORE_REASON_MAX),
    prose("broken over [two] lines suppresses", R_EXAMPLE),
    # line 161
    prose("report is [one] line for", R_FORMAT),
    prose("rule has [one], and a", R_DET),
    prose("a silenced [one] with `[suppressed]`.", R_DET),
    tie("`--max-findings` findings ([200]; the last", t.LINT_MAX_FINDINGS),
    prose("json`) prints [one] JSON document", R_FORMAT),
    prose("stamp, so [two] runs differ", R_EXAMPLE),
    # line 165
    tie("| [0] | the", t.EXIT_OK),
    # line 166
    tie("| [1] | a", t.EXIT_NEGATIVE),
    # line 167
    tie("| [2] | a", t.EXIT_USAGE),
    prose("`yakiire-lint.toml` (or [one] over 64", R_DET),
    tie("one over [64] KiB), an", t.CONFIG_KIB),
    # line 168
    tie("| [3] | the", t.EXIT_PARTIAL),
    tie("more than [500] skill folders,", t.LINT_FOLDERS_LISTED),
    tie("longer than [60] seconds, more", t.LINT_SECONDS),
    tie("more than [10,000] findings for", t.LINT_FINDINGS_PER_SKILL),
    prose("findings for [one] skill, or", R_DET),
    # line 170
    tie("status is [1], not 3.", t.EXIT_NEGATIVE),
    tie("1, not [3]. `--fail-on` changes", t.EXIT_PARTIAL),
    # line 172
    tie("(up to [1] MiB) or", t.SKILL_MD_MIB),
    tie("status is [2] and no", t.EXIT_USAGE),
    prose("not even [one] that was", R_DET),
    # line 174
    tie("body.** The [four] workflow rules", t.N_WORKFLOW_RULES),
    tie("at most [65,536] characters. For", t.WORKFLOW_BODY_CHARS),
    prose("a longer [one] each of", R_DET),
    tie("with status [3], and the", t.EXIT_PARTIAL),
    # line 176
    tie("status is [2], nothing is", t.EXIT_USAGE),
    prose("is written. [One] empty path", R_DET),
    prose("an empty [one]: it is", R_DET),
    tie("exist (status [2] as well).", t.EXIT_USAGE),
    # line 196
    tie("It applies [38] static rules", t.N_SCAN_RULES),
    tie("of ruleset [1.0.0] (`yakiire scan", t.RULESET),
    prose("shows what [one] detects, its", R_DET),
    tie("severity (critical [50], high 25,", t.POINTS_CRITICAL),
    tie("50, high [25], medium 10,", t.POINTS_HIGH),
    tie("25, medium [10], low 5)", t.POINTS_MEDIUM),
    tie("10, low [5]) times its", t.POINTS_LOW),
    tie("and times [1.3] when it", t.EXEC_FACTOR),
    prose("findings of [one] rule count", R_DET),
    tie("by a [half], by a", t.WEIGHT_SECOND),
    tie("by a [quarter], and then", t.WEIGHT_THIRD),
    prose("the largest [first], so a", R_ORDINARY),
    prose("score is [0] to 100:", R_RANGE),
    tie("0 to [100]: 0 to", t.SCORE_MAX),
    prose("to 100: [0] to 20", R_RANGE),
    tie("0 to [20] is `SAFE`,", t.BAND_SAFE_MAX),
    tie("is `SAFE`, [21] to 50", t.BAND_CAUTION_FROM),
    tie("21 to [50] is `CAUTION`,", t.BAND_CAUTION_MAX),
    tie("is `CAUTION`, [51] and above", t.BAND_DNI_FROM),
    tie("(at least [51] with a", t.FLOOR_CRITICAL),
    tie("at least [21] with a", t.FLOOR_HIGH),
    prose("a high [one]). The risk", R_DET),
    # line 203
    tie("with the [eight] text rules:", t.N_TEXT_RULES),
    prose("FILE when [one] is given.", R_DET),
    # line 204
    prose("where each [one] looks. |", R_DET),
    # line 205
    prose("| Explain [one] scan rule:", R_DET),
    # line 207
    prose("score of [0] to 20,", R_RANGE),
    tie("0 to [20], and a", t.BAND_SAFE_MAX),
    tie("that the [38] rules found", t.N_SCAN_RULES),
    tie("score at [21] or more", t.FLOOR_HIGH),
    tie("finding at [51] or more,", t.FLOOR_CRITICAL),
    prose("so those [two] are never", R_COUNT),
    tie("Exit status [0] means even", t.EXIT_OK),
    tie("result exits [0] by default.", t.EXIT_OK),
    # line 209
    prose("the folder, [one] at a", R_DET),
    prose("is the [one] that was", R_DET),
    prose("from the [first] 512 bytes", R_ORDINARY),
    tie("the first [512] bytes what", t.SNIFF_BYTES),
    prose("what each [one] is. Text", R_DET),
    prose("(`SCAN-AST-003`). The [one] link the", R_DET),
    tie("not followed. [Six] kinds of", t.N_UNSCANNED_KINDS),
    tie("file over [8] MiB (`file_too_large`);", t.SCAN_FILE_MIB),
    prose("is not UTF-[8] (`not_utf8`) or", R_NAME),
    prose("longer the [one] that was", R_DET),
    tie("file over [256] KiB (`ast_too_large`:", t.SCAN_AST_KIB),
    tie("of its [60] seconds reports", t.SCAN_SECONDS),
    prose("same rule [once], on the", R_ORDINARY),
    prose("(`time_budget`); that [one] is the", R_DET),
    prose("is hashed [first], as `scan", R_ORDINARY),
    tie("(more than [10,000] files, 20", t.HASH_MAX_FILES),
    tie("10,000 files, [20] MiB for", t.HASH_MAX_FILE_MIB),
    prose("MiB for [one] file, 100", R_DET),
    tie("one file, [100] MiB in", t.HASH_MAX_TOTAL_MIB),
    tie("more than [200,000] entries of", t.TREE_MAX_ENTRIES),
    prose("listed; the [first] line of", R_ORDINARY),
    tie("exit status [3]), so it", t.EXIT_PARTIAL),
    # line 211
    prose("ruleset), then [one] line for", R_FORMAT),
    tie("at most [80] characters that", t.EXCERPT_CHARS),
    prose("json`) prints [one] compact JSON", R_FORMAT),
    prose("folder scanned [twice] from the", R_ORDINARY),
    # line 215
    tie("| [0] | no", t.EXIT_OK),
    # line 216
    tie("| [1] | some", t.EXIT_NEGATIVE),
    tie("still exits [0] unless you", t.EXIT_OK),
    # line 217
    tie("| [2] | a", t.EXIT_USAGE),
    prose("`PATH` is [one]: write `.`", R_DET),
    # line 218
    tie("| [3] | nothing", t.EXIT_PARTIAL),
    tie("scanned (the [six] kinds above:", t.N_UNSCANNED_KINDS),
    tie("or the [60] seconds a", t.SCAN_SECONDS),
    # line 220
    tie("precedence is [2], then 1,", t.EXIT_USAGE),
    tie("2, then [1], then 3,", t.EXIT_NEGATIVE),
    tie("1, then [3], then 0.", t.EXIT_PARTIAL),
    tie("3, then [0]. `scan text`", t.EXIT_OK),
    tie("its own: [0] for a", t.EXIT_OK),
    tie("complete text, [1] for any", t.EXIT_NEGATIVE),
    tie("any finding, [3] for an", t.EXIT_PARTIAL),
    tie("no finding, [2] for a", t.EXIT_USAGE),
    # line 222
    tie("**Exit status [3] is not", t.EXIT_PARTIAL),
    prose("the files [one] after the", R_ORDINARY),
    prose("other, `SKILL.md` [first] and the", R_ORDINARY),
    tie("cap of [10,000] findings or", t.SCAN_FINDINGS),
    tie("or the [60] seconds stops", t.SCAN_SECONDS),
    prose("noisy, or [one] of nothing", R_DET),
    tie("treat status [3] as a", t.EXIT_PARTIAL),
    prose("plugin with [two] or more", R_MEASURED),
    # line 224
    prose("dot, the [first] 500 by", R_ORDINARY),
    tie("the first [500] by name.", t.SKILLS_PER_PLUGIN),
    prose("therefore give [two] different lists.", R_COUNT),
    # line 226
    tie("runs the [eight] text rules", t.N_TEXT_RULES),
    prose("whitespace padding, base[64] blobs, external", R_NAME),
    tie("at most [4] x `--max-chars`", t.TEXT_BYTES_PER_CHAR),
    tie("`--max-chars` + [4] bytes (`--max-chars`", t.TEXT_SLACK_BYTES),
    tie("(`--max-chars` is [1,048,576] by default);", t.TEXT_DEFAULT_MAX_CHARS),
    prose("limit, or [one] that is", R_DET),
    prose("is not UTF-[8], is not", R_NAME),
    # line 228
    prose("sit on [one] line (see", R_ONE_LINE),
    prose("exactly that [one]-line grammar through", R_ONE_LINE),
    prose("broken over [two] lines is", R_EXAMPLE),
    # line 230
    prose("current folder [first] on its", R_ORDINARY),
    # lines 236 to 242: the section "Check yakiire itself"
    tie("status is [0] when no", t.EXIT_OK),
    tie("check fails, [1] when a", t.EXIT_NEGATIVE),
    tie("fails and [2] for a", t.EXIT_USAGE),
    tie("`config.yaml`, the [16] bytes at", len(SQLITE_HEADER)),
    prose("text: YAML [1.2], at most", R_NAME),
    tie("at most [256] KiB, UTF-8", MAX_CONFIG_BYTES // KIB),
    prose("256 KiB, UTF-[8] without a", R_NAME),
    prose("a YAML [1.2] boolean: `true`", R_NAME),
    prose("which YAML [1.2] reads the", R_NAME),
    # the section "Lock the skills you reviewed"
    prose("Check that [one] policy file", R_DET),
    prose("| Approve [one] lock entry", R_DET),
    prose("| Remove [one] entry from", R_DET),
    # line 234
    prose("says version [2.1.252] or later;", R_EXTERNAL),
    prose("it in [2.1.261]). The documentation", R_EXTERNAL),
    prose("on a [third]-party provider such", R_ORDINARY),
    prose("so the [two] can disagree;", R_COUNT),
    prose("you, read [both]. yakiire reads", R_ORDINARY),
    # line 240
    prose("parsed whole ([one] over 8", R_DET),
    tie("(one over [8] MiB is", t.SETTINGS_MIB),
    # line 241
    prose("note; the [second] file is", R_ORDINARY),
    # line 242
    prose("path, or [one] relative to", R_DET),
    # line 244
    prose("What each [one] reads, and", R_DET),
    tie("cut to [80] characters and", t.EXCERPT_CHARS),
    # line 246
    tie("up to [64] characters, with", t.NAME_PART_MAX),
    prose("see [SECURITY.md](SECURITY.md). [One] note does", R_DET),
    prose("names the [first] three, relative", R_ORDINARY),
    tie("the first [three], relative to", t.NAMED_PATHS),
    # line 248
    prose("`--json` is [one] clean JSON", R_FORMAT),
    prose("count of [zero] rows (count", R_VALUE),
    tie("On exit [2] `top` and", t.EXIT_USAGE),
    prose("`--all` listed [zero] rows; a", R_VALUE),
    tie("and exit [0]. A closed", t.EXIT_OK),
    tie("reports status [141]), and the", t.SIGPIPE_STATUS),
    tie("Exit codes: [0] success; 2", t.EXIT_OK),
    tie("0 success; [2] for a", t.EXIT_USAGE),
    tie("never initialised); [1] for a", t.EXIT_NEGATIVE),
    tie("end with [0], 1, 2", t.EXIT_OK),
    tie("with 0, [1], 2 or", t.EXIT_NEGATIVE),
    tie("0, 1, [2] or 3,", t.EXIT_USAGE),
    tie("2 or [3], and the", t.EXIT_PARTIAL),
    # line 252
    prose("files after [30] days by", R_EXTERNAL),
    # line 254
    prose("names the [first] three), and", R_ORDINARY),
    tie("the first [three]), and says", t.NAMED_PATHS),
    tie("longer than [8] MiB is", t.TRANSCRIPT_LINE_MIB),
    # line 256
    prose("in the [first] 400 characters", R_ORDINARY),
    tie("the first [400] characters of", t.TYPED_HEAD_CHARS),
    tie("the next [three] rows (the", t.LOOKAHEAD_ROWS),
    # line 257
    prose("you use [once] a quarter", R_EXAMPLE),
    prose("once a [quarter] looks unused", R_EXAMPLE),
    tie("on a [28]-day window.", t.DAYS_DEFAULT),
    # line 259
    prose("to switch [one] off.", R_DET),
    # line 260
    prose("took about [5] times its", R_MEASURED),
    tie("and with [256] or more", t.PARALLEL_MIN_FILES),
    tie("up to [8] worker processes.", t.MAX_WORKERS),
    # line 261
    prose("a typed [one] that expands", R_DET),
    # line 262
    prose("was found; [both] can list", R_ORDINARY),
    tie("not YAML ([eight] forms of", t.N_HIDDEN_FORMS),
    prose("and that base[64] is decoded", R_NAME),
    tie("depth of [2].", t.BLOB_DEPTH),
    # line 263
    prose("limit makes [one] partial.** A", R_DET),
    tie("file over [8] MiB, a", t.SCAN_FILE_MIB),
    tie("file over [256] KiB, a", t.SCAN_AST_KIB),
    tie("longer than [60] seconds, a", t.SCAN_SECONDS),
    tie("more than [500] skill folders", t.LINT_FOLDERS_LISTED),
    prose("folders in [one] `skills` folder", R_DET),
    tie("more than [10,000] findings each", t.SCAN_FINDINGS),
    tie("exit status [3] (or in", t.EXIT_PARTIAL),
    tie("(or in [1], when something", t.EXIT_NEGATIVE),
    tie("`yakiire-lint.toml` over [64] KiB is", t.CONFIG_KIB),
    tie("(exit status [2]), a line", t.EXIT_USAGE),
    tie("line over [10,000] characters is", t.LINT_LINE_CHARS),
    tie("(exit status [0]), and a", t.EXIT_OK),
    tie("more than [10,000] entries, or", t.LINT_TREE_ENTRIES),
    prose("entries, or [one] whose rules", R_DET),
    tie("have read [500] files or", t.LINT_READ_FILES),
    tie("files or [16] MiB, has", t.LINT_READ_MIB),
    prose("input from [one] that runs", R_DET),
    prose("and prints [one] bound of", R_ORDINARY),
    # line 284
    tie("and exits [0] within 5", t.EXIT_OK),
    tie("0 within [5] seconds: it", t.HOOK_SECONDS),
    # line 285
    prose("at most [one] short line", R_FORMAT),
    tie("(at most [4096] bytes) to", t.ENVELOPE_BYTES),
    tie("(private, mode [0600]; the day", t.MODE_FILE),
    tie("growing at [1] MiB), except", t.ERROR_LOG_MIB),
    tie("nothing, exits [0] even on", t.EXIT_OK),
    prose("took about [20] ms on", R_MEASURED),
    # line 286
    tie("allowlist of [28] fields (event", t.N_ENVELOPE_FIELDS),
    prose("Code supplies [one], as long", R_DET),
    prose("at most [64] characters of", R_LITERAL),
    # line 287
    prose("`telemetry/dropped.count` only [once] a day's", R_ORDINARY),
    prose("its cap ([one] byte per", R_DET),
    prose("symlink to [one], of at", R_DET),
    tie("at most [1] MiB; anything", t.STATE_FILE_MIB),
    # line 288
    prose("symlink, when [one] of the", R_DET),
    prose("with a [single] name. No", R_ORDINARY),
    prose("writes nothing. ([One] exception: if", R_DET),
    # line 289
    prose("day files [first], skip day", R_ORDINARY),
    tie("or over [128] MiB, and", t.SPOOL_FILE_MIB),
    tie("a limit ([200,000] events, 2,000,000", t.SPOOL_ROWS),
    tie("(200,000 events, [2,000,000] lines or", t.SPOOL_LINES),
    tie("lines or [256] MiB) with", t.SPOOL_TOTAL_MIB),
    # line 290
    tie("capped at [64] MiB. yakiire", t.SPOOL_DAY_MIB),
    # line 303
    prose("latency and [one] transcript-scan timing", R_DET),
    # line 307
    tie("Apache-[2.0], see `LICENSE`.", t.LICENSE_VERSION),
    prose("see `LICENSE`. [Third]-party attributions are", R_ORDINARY),
)
