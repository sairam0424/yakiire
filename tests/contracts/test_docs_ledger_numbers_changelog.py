"""The number ledger of CHANGELOG.md: every number and number word, in the order of the document.

Each entry is the window of two words on each side of the number (the number between brackets) and
what it is tied to in the code (`tie`, a value that `test_docs_ledger_truth` reads from the package)
or why it says nothing about the code (`prose`). `test_docs_ledger` compares this list with the
numbers of the document, both ways, and each tie with the value of the code.
"""

from typing import Final

import tests.contracts.test_docs_ledger_truth as t
from tests.contracts.test_docs_gap_scan_budget import BUDGET_MIB
from tests.contracts.test_docs_hook_command import SCORES_BY_ID
from tests.contracts.test_docs_ledger_reasons import (
    R_COUNT,
    R_DET,
    R_EXAMPLE,
    R_EXTERNAL,
    R_FORMAT,
    R_NAME,
    R_ONE_IN,
    R_ONE_LINE,
    R_ORDINARY,
    R_RANGE,
    R_VALUE,
)
from tests.contracts.test_docs_ledger_support import NumberEntry, prose, tie
from tests.contracts.test_docs_support import KIB
from tests.security.test_patterns_golden import AMENDED
from tests.supplychain.lock_support import GOLDEN_BYTES
from yakiire.core.doctor_core import SQLITE_HEADER
from yakiire.core.settings_file import MAX_CONFIG_BYTES

R_PINNED_COST: Final = (
    "one more read for each physical line of a continued command: pinned by "
    "test_a_unit_of_several_lines_is_read_whole_and_line_by_line_and_nothing_else_twice"
)

# the figure of the design document that the ruleset no longer has (the code has 38 rules)
R_DESIGN_FIGURE: Final = "a figure of the design document that this version does not follow"
# the parts of the catalogue that are edited in place (decision OD4), of the execution rule
AMENDED_EXEC_PARTS: Final = sum(1 for name, _ in AMENDED if name == "EXEC_001")
# the plugins of one hook that the bullet on the command of a hook scores, before and after
HOOK_PIPE: Final = SCORES_BY_ID["download-with-a-unicode-pipe"]
HOOK_PLAIN: Final = SCORES_BY_ID["plain-download"]
HOOK_DELETE: Final = SCORES_BY_ID["delete-of-the-home-folder"]
HOOK_SHELL: Final = SCORES_BY_ID["reverse-shell"]
HOOK_NETCAT: Final = SCORES_BY_ID["netcat-with-a-quoted-shell"]
HOOK_COOKIES: Final = SCORES_BY_ID["cookie-store"]

CHANGELOG_NUMBERS: Final[tuple[NumberEntry, ...]] = (
    # line 3
    prose("[Keep a Changelog](https://keepachangelog.com/en/[1.1.0]/), with an", R_EXTERNAL),
    # line 9
    tie("window (default [28] days), read", t.DAYS_DEFAULT),
    # line 10
    tie("instead (exit [2] until `init`).", t.EXIT_USAGE),
    # line 11
    prose("names the [first] three (stderr;", R_ORDINARY),
    tie("the first [three] (stderr; `symlinks_skipped`", t.HASH_NOTE_NAMES),
    # line 12
    tie("repository) against [46] format rules", t.N_LINT_RULES),
    tie("Exit status [0] when the", t.EXIT_OK),
    tie("is complete, [1] when a", t.EXIT_NEGATIVE),
    tie("gate fails, [2] for a", t.EXIT_USAGE),
    tie("usage error, [3] when the", t.EXIT_PARTIAL),
    tie("is partial ([1] beats 3).", t.EXIT_NEGATIVE),
    tie("(1 beats [3]). A suppression", t.EXIT_PARTIAL),
    prose("sit on [one] line. `yakiire", R_ONE_LINE),
    prose("rules, explain [one], and show", R_DET),
    prose("at its [three] stages.", R_COUNT),
    # line 13
    tie("and binaries. [38] rules (ruleset", t.N_SCAN_RULES),
    tie("rules (ruleset [1.0.0]), a score", t.RULESET),
    prose("score of [0] to 100,", R_RANGE),
    tie("0 to [100], the bands", t.SCORE_MAX),
    prose("and `--json` ([one] `yakiire.security.scan-report/1` object", R_FORMAT),
    tie("Exit status [0] when no", t.EXIT_OK),
    tie("was read, [1] when a", t.EXIT_NEGATIVE),
    tie("reaches it, [2] for a", t.EXIT_USAGE),
    tie("unexpected exception, [3] when the", t.EXIT_PARTIAL),
    tie("precedence is [2], 1, 3,", t.EXIT_USAGE),
    tie("is 2, [1], 3, 0.", t.EXIT_NEGATIVE),
    tie("2, 1, [3], 0. A", t.EXIT_PARTIAL),
    tie("1, 3, [0]. A file", t.EXIT_OK),
    tie("file over [8] MiB, a", t.SCAN_FILE_MIB),
    tie("file over [256] KiB, a", t.SCAN_AST_KIB),
    prose("is not UTF-[8] or holds", R_NAME),
    tie("more than [60] seconds make", t.SCAN_SECONDS),
    prose("itself: that [one] is followed.", R_DET),
    prose("`SCAN-AST-004` with [one] of the", R_DET),
    tie("of its [60] seconds reports", t.SCAN_SECONDS),
    prose("same rule [once], on the", R_ORDINARY),
    # line 14
    tie("exit status [2] and the", t.EXIT_USAGE),
    prose("and the [one] line `error:", R_FORMAT),
    # line 16
    prose("runs each [one] and compares),", R_DET),
    # line 18
    prose("and about [1] in 64", R_ONE_IN),
    tie("1 in [64] random base64", t.ONE_IN_BASE64),
    prose("64 random base[64] secrets of", R_NAME),
    tie("secrets of [45] or more", t.LONG_TOKEN_CHARS),
    prose("a shorter [one]), and it", R_DET),
    tie("shorter than [32] characters unless", t.REDACT_MIN_CHARS),
    # line 21
    prose("`special_skipped`); the [first] three files", R_ORDINARY),
    tie("the first [three] files or", t.NAMED_PATHS),
    prose("is the [one] note that", R_DET),
    prose("`unused`, and [both] say in", R_ORDINARY),
    prose("window, a [one]-day window is", R_EXAMPLE),
    prose('is written "[1] day", and', R_EXAMPLE),
    prose("and for [one] that does", R_DET),
    # line 22
    prose("window, with [zero] counts, a", R_VALUE),
    prose("notes and [eight] inventory `--json`", R_COUNT),
    prose("saying a [zero] row is", R_VALUE),
    prose("counts the [zero] rows. `top", R_VALUE),
    tie("with exit [2]), and `--json`", t.EXIT_USAGE),
    # line 23
    tie("error (exit [2]) with a", t.EXIT_USAGE),
    prose("says so [first]. A skill", R_ORDINARY),
    prose("name has [one], are not", R_DET),
    # line 24
    prose("was the [first] thing a", R_ORDINARY),
    prose("and these [two] only read.", R_COUNT),
    # line 25
    prose("for it [twice]). It counts,", R_ORDINARY),
    tie("with exit [2] before anything", t.EXIT_USAGE),
    # line 26
    tie("`pipefail` reports [141]). Every path", t.SIGPIPE_STATUS),
    # line 27
    prose("an absolute [one].", R_DET),
    # line 29
    tie("Linux (Python [3.12] and 3.13)", t.LINUX_PYS[0]),
    tie("3.12 and [3.13]) and macOS", t.LINUX_PYS[1]),
    tie("and macOS ([3.13]): lint, format,", t.MAC_PYS[0]),
    # line 30
    tie("exit status [2] and names", t.EXIT_USAGE),
    prose("not even [one] that was", R_DET),
    # line 31
    tie("body over [65,536] characters makes", t.WORKFLOW_BODY_CHARS),
    tie("makes the [four] workflow rules", t.N_WORKFLOW_RULES),
    tie("exit status [3], even when", t.EXIT_PARTIAL),
    # line 33
    prose("in the [first] folder checked", R_ORDINARY),
    # line 34
    tie("cap of [10,000] findings or", t.SCAN_FINDINGS),
    tie("or the [60] seconds stops", t.SCAN_SECONDS),
    tie("exit status [3] whatever its", t.EXIT_PARTIAL),
    tie("to treat [3] as a", t.EXIT_PARTIAL),
    # line 37
    tie("exit status [2] and nothing", t.EXIT_USAGE),
    # lines 38 and 39: `yakiire doctor` and `config.yaml`
    tie("exit status [0] when no", t.EXIT_OK),
    tie("check fails, [1] when a", t.EXIT_NEGATIVE),
    tie("fails and [2] for a", t.EXIT_USAGE),
    prose("bytes on [two] runs) and", R_ORDINARY),
    prose("name of [one] of them", R_DET),
    tie("`config.yaml` and [16] bytes of", len(SQLITE_HEADER)),
    prose("Strict YAML [1.2], at most", R_NAME),
    tie("at most [256] KiB, read", MAX_CONFIG_BYTES // KIB),
    prose("a YAML [1.2] boolean (`true`", R_NAME),
    # the five bullets after `config.yaml`: the statistics helpers, the two rules, the stores of
    # browsers, the fold of look-alike letters and the version of the ruleset
    prose("and prints [single] Wilson bounds", R_ORDINARY),
    prose("agreement of [two] raters, also", R_ORDINARY),
    prose("is exactly [zero] for equal", R_VALUE),
    prose("a high [one], in prose", R_DET),
    prose("in prose [both] are medium,", R_ORDINARY),
    prose("`SCAN-DOC-001` counts [one] in code", R_DET),
    prose("the plain [one] (SECURITY.md says", R_DET),
    tie("at version [1.0.0] although rules,", t.RULESET),
    tie("README print [1.0.0]; the design", t.RULESET),
    prose("document (decision D-S[12]-8) fixes the", R_NAME),
    prose("document (decision D-S12-[8]) fixes the", R_NAME),
    prose("count at [36] and asks", R_DESIGN_FIGURE),
    tie("version counts [38] and does", t.N_SCAN_RULES),
    prose("follow the [second] half of", R_ORDINARY),
    prose("the second [half] of that", R_ORDINARY),
    # the bullet that adds the two commands
    prose("command withdraws [one]. Removing a", R_DET),
    # the section "Changed": the bullet on the command of a plugin hook, with its scores
    prose("a real [one], so a", R_DET),
    prose("plugin with [one] hook, scored", R_DET),
    tie("from `SAFE` [8] to `DO_NOT_INSTALL`", HOOK_PIPE.before[1]),
    tie("to `DO_NOT_INSTALL` [66], and a", HOOK_PIPE.after[1]),
    tie("from `DO_NOT_INSTALL` [53] to `DO_NOT_INSTALL`", HOOK_PLAIN.before[1]),
    tie("to `DO_NOT_INSTALL` [66], because a", HOOK_PLAIN.after[1]),
    tie("from `SAFE` [16] to `CAUTION`", HOOK_DELETE.before[1]),
    tie("to `CAUTION` [34], a reverse", HOOK_DELETE.after[1]),
    tie("from `CAUTION` [22] to `DO_NOT_INSTALL`", HOOK_SHELL.before[1]),
    tie("to `DO_NOT_INSTALL` [67], netcat told", HOOK_SHELL.after[1]),
    tie("from `SAFE` [8] to `DO_NOT_INSTALL`", HOOK_NETCAT.before[1]),
    tie("to `DO_NOT_INSTALL` [60], and a", HOOK_NETCAT.after[1]),
    tie("from `SAFE` [15] to `CAUTION`", HOOK_COOKIES.before[1]),
    tie("to `CAUTION` [30]. A guard", HOOK_COOKIES.after[1]),
    # the section "Differences from the design document" (the spec-defect list of decision OD4):
    # its introduction, then the bullets on the join, the three edited expressions, the count and
    # the version, the shadow copy and the fingerprint
    prose("design document (S[12] of the", R_NAME),
    prose("chose each [one], and each", R_ORDINARY),
    prose("The specification (S[12], section 5.2,", R_NAME),
    prose("(S12, section [5.2], step 3)", R_NAME),
    prose("5.2, step [3]) has every", R_NAME),
    prose("that costs [one] more read", R_PINNED_COST),
    tie("- **[Three] regular expressions", len(AMENDED)),
    tie("except these [three], because that", len(AMENDED)),
    prose("text has [two] defects. The", R_COUNT),
    tie("exact case. [Two] expressions of", AMENDED_EXEC_PARTS),
    prose("from decision D-S[12]-8 of the", R_NAME),
    prose("from decision D-S12-[8] of the", R_NAME),
    prose("count at [36] and asks", R_DESIGN_FIGURE),
    tie("version counts [38] and keeps", t.N_SCAN_RULES),
    tie("and keeps [1.0.0], for the", t.RULESET),
    prose("The specification (S[12], section 5.2,", R_NAME),
    prose("(S12, section [5.2], step 4)", R_NAME),
    prose("5.2, step [4]) makes the", R_NAME),
    prose("after those [two] steps (the", R_COUNT),
    prose("The specification (S[12], section 5.3)", R_NAME),
    prose("(S12, section [5.3]) makes the", R_NAME),
    prose("read of [one] physical line", R_DET),
    prose("or a [second] line of", R_ORDINARY),
    # the bullet on the lock file of the example of the design document
    prose("The document (S[12], section 6.4)", R_NAME),
    prose("(S12, section [6.4]) says 842", R_NAME),
    tie("6.4) says [842] bytes. The", GOLDEN_BYTES),
    tie("version is [842] bytes, but", GOLDEN_BYTES),
    tie("pinned at [842] bytes and", GOLDEN_BYTES),
    # line 41
    prose("key, about [1] in 64", R_ONE_IN),
    tie("1 in [64] random base64", t.ONE_IN_BASE64),
    prose("64 random base[64] secrets of", R_NAME),
    tie("secrets of [45] or more", t.LONG_TOKEN_CHARS),
    prose("a shorter [one]) and a", R_DET),
    tie("shorter than [32] characters that", t.REDACT_MIN_CHARS),
    tie("score of [20] or less:", t.BAND_SAFE_MAX),
    prose("or less: [both] can list", R_ORDINARY),
    tie("not YAML ([eight] forms of", t.N_HIDDEN_FORMS),
    tie("file over [8] MiB, a", t.SCAN_FILE_MIB),
    tie("file over [256] KiB, a", t.SCAN_AST_KIB),
    tie("run over [60] seconds and", t.SCAN_SECONDS),
    tie("is over [10,000] entries or", t.LINT_TREE_ENTRIES),
    tie("have read [500] files or", t.LINT_READ_FILES),
    tie("files or [16] MiB (the", t.LINT_READ_MIB),
    # line 43
    prose('happens at [one]"):', R_DET),
    # line 45
    prose("that does [one] of these", R_DET),
    # line 47
    prose("its name ([one] of 15", R_DET),
    tie("(one of [15] extensions), an", t.N_CODE_EXTENSIONS),
    # line 48
    tie("costs about [24] seconds of", t.BLANK_SECONDS_PER_MIB),
    prose("MiB, so [one] of 3", R_DET),
    tie("one of [3] MiB or", BUDGET_MIB),
    tie("uses the [60] seconds and", t.SCAN_SECONDS),
    # the folder-hash bullet under Security
    prose("The new [one] records the", R_DET),
    prose("the old [one]: remove a", R_DET),
)
