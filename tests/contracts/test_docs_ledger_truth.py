"""The values of the code that the number ledgers tie the documents to.

Each name is a number, a text or a collection that the code gives, read where it is made: a constant
of the package (imported, never copied), a registry counted, a default read from the help that a
command prints, a mode read from a folder that a command created, or a figure measured on random
input with a fixed seed. The unit conversion is in the expression (`MAX_FILE_BYTES // MIB`), so a
ledger entry that says `20` for `20 MiB` is tied to bytes divided by a mebibyte. The documents are
checked against these names in `test_docs_ledger`; nothing here is read from a document.
"""

import math
import re
import signal
import string
import tempfile
import tomllib
from datetime import timedelta
from fractions import Fraction
from pathlib import Path
from typing import Final, get_args

from tests.contracts.test_docs_blind_spots import HIDDEN_FORMS, REFUSED_BY_THE_LINTER
from tests.contracts.test_docs_gap_scan_budget import (
    BLANK_SECONDS_PER_MIB as _BLANK_SECONDS_PER_MIB,
)
from tests.contracts.test_docs_gap_scan_budget import MEASURED_BYTES as _BLANK_MEASURED_BYTES
from tests.contracts.test_docs_secret_figures import (
    BASE64,
    HEX_LENGTH,
    SHORT_TOKEN,
    _share_not_found,
)
from tests.contracts.test_docs_support import KIB, MIB, RUNNER, TERMINAL_COLUMNS, help_text
from tests.contracts.test_docs_unscanned_kinds import NAMED_BY_THE_CODE
from tests.contracts.test_docs_unscanned_kinds import REASONS as PROVOKED_REASONS
from tests.support.paths import REPO_ROOT
from yakiire import __version__
from yakiire.cli import app
from yakiire.cli_common import OutputFormat
from yakiire.core.exitcodes import ExitCode
from yakiire.core.folderhash import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES
from yakiire.core.lint.claude_validate import (
    MAX_OUTPUT_BYTES,
    VALIDATE_TIMEOUT_S,
    VERSION_TIMEOUT_S,
)
from yakiire.core.lint.cli_lint import DEFAULT_MAX_FINDINGS, FailOnChoice
from yakiire.core.lint.config import MAX_CONFIG_BYTES
from yakiire.core.lint.registry import list_rules
from yakiire.core.lint.rules.workflow_steps import MAX_WORKFLOW_BODY_CHARS
from yakiire.core.mcpsurfaces import MAX_MANIFEST_BYTES
from yakiire.core.redact import ENTROPY_MIN_LEN
from yakiire.core.safeio import PRIVATE_FILE_MODE
from yakiire.core.skillfmt.constants import (
    DISCOVERY_ENTRY_CAP,
    LINT_TIME_BUDGET_S,
    MAX_FINDINGS_PER_SKILL,
    MAX_FLOW_DEPTH,
    MAX_FRONTMATTER_BYTES,
    MAX_REGEX_LINE_CHARS,
    MAX_SKILL_MD_BYTES,
    SEVERITIES,
    TARGETS,
    TIERS,
)
from yakiire.core.skillfmt.discovery import (
    _ESCAPES as ESCAPES_ROOT,
)
from yakiire.core.skillfmt.discovery import (
    _SKIPPED_EXACT,
    _SKIPPED_FOLDED,
    MAX_LINK_HOPS,
    WALK_ENTRY_CAP,
)
from yakiire.core.skillfmt.tree import READ_BUDGET_BYTES, READ_BUDGET_FILES, TREE_ENTRY_CAP
from yakiire.security.catalog import CATALOG
from yakiire.security.classify import CODE_EXTENSIONS, HEAD_BYTES
from yakiire.security.cli import DEFAULT_MAX_CHARS, TextSurface
from yakiire.security.exit_policy import FailOn
from yakiire.security.filescan import REASON_FINDINGS_CAP, REASON_TIME_BUDGET
from yakiire.security.models import (
    DEFAULT_MAX_AST_BYTES,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_TIME_BUDGET_S,
    EXCERPT_MAX,
    LINE_WINDOW,
    MAX_BLOB_DEPTH,
    MAX_DECODED_BYTES,
    MAX_FINDINGS,
    MAX_SKILLS_PER_DIR,
    RULESET_VERSION,
    SEVERITY_POINTS,
    WINDOW_OVERLAP,
    Recommendation,
    RiskClass,
    Severity,
)
from yakiire.security.plugin import REASON_SKILLS_TRUNCATED
from yakiire.security.rules.patterns import B64_BLOB
from yakiire.security.scanner import TEXT_RULE_IDS
from yakiire.security.score import (
    CAUTION_MAX,
    EXECUTABLE_FACTOR,
    MAX_SCORE,
    MIN_WITH_CRITICAL,
    MIN_WITH_HIGH,
    RULE_WEIGHTS,
    SAFE_MAX,
)
from yakiire.security.text import _PRINTABLE_PERCENT
from yakiire.security.textinput import BYTES_PER_CHAR, LIMIT_SLACK_BYTES
from yakiire.security.tree import MAX_ENTRIES, REASON_HASH_REFUSED, REASON_TREE_OVER_CAPS
from yakiire.telemetry import (
    derive,
    hook,
    inventory,
    privacy,
    spool,
    top_filter,
    transcripts,
    usage_read,
)
from yakiire.telemetry.cli import DEFAULT_TOP_LIMIT, HOOK_TIMEOUT_SECONDS, MAX_ERROR_FILE_BYTES
from yakiire.telemetry.derive import (
    MAX_FIELD_CHARS,
    MAX_SPOOL_FILE_BYTES,
    MAX_SPOOL_LINE_BYTES,
    MAX_SPOOL_LINES,
    MAX_SPOOL_ROWS,
    MAX_SPOOL_TOTAL_BYTES,
)
from yakiire.telemetry.inventory_report import MAX_LISTED_NAMES

PYPROJECT: Final = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
WORKFLOW: Final = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
BLOB_QUANTIFIER: Final = re.compile(r"\{(\d+),\}")
IGNORE_REASON: Final = re.compile(r"reason=\"\[\^\"\]\{(\d+),(\d+)\}\"")
MATRIX_ROW: Final = re.compile(r'os: (\w+)-latest, python: "([\d.]+)"')
HELP_DEFAULT: Final = re.compile(r"\[default: ([^\]]*)\]")
DIR_MODE_DIGITS: Final = 4
THIRDS: Final = 3

# --- the project -------------------------------------------------------------------------------

VERSION: Final = str(PYPROJECT["project"]["version"])
assert __version__ == VERSION, (VERSION, __version__)
PY_MIN: Final = str(PYPROJECT["project"]["requires-python"]).removeprefix(">=")
LICENSE_VERSION: Final = str(PYPROJECT["project"]["license"]).removeprefix("Apache-")
N_SCRIPTS: Final = len(PYPROJECT["project"]["scripts"])
LINUX_PYS: Final = tuple(py for name, py in MATRIX_ROW.findall(WORKFLOW) if name == "ubuntu")
MAC_PYS: Final = tuple(py for name, py in MATRIX_ROW.findall(WORKFLOW) if name == "macos")

# --- the exit statuses -------------------------------------------------------------------------

EXIT_OK: Final = ExitCode.OK
EXIT_NEGATIVE: Final = ExitCode.NEGATIVE
EXIT_USAGE: Final = ExitCode.USAGE
EXIT_PARTIAL: Final = ExitCode.PARTIAL
SIGPIPE_STATUS: Final = 128 + int(signal.SIGPIPE)

# --- lint --------------------------------------------------------------------------------------

N_LINT_RULES: Final = len(list_rules())
SKILL_MD_MIB: Final = MAX_SKILL_MD_BYTES // MIB
FRONTMATTER_KIB: Final = MAX_FRONTMATTER_BYTES // KIB
CONFIG_KIB: Final = MAX_CONFIG_BYTES // KIB
MANIFEST_MIB: Final = MAX_MANIFEST_BYTES // MIB
LINT_MAX_FINDINGS: Final = DEFAULT_MAX_FINDINGS
LINT_SECONDS: Final = LINT_TIME_BUDGET_S
LINT_FOLDERS_LISTED: Final = DISCOVERY_ENTRY_CAP
LINT_FINDINGS_PER_SKILL: Final = MAX_FINDINGS_PER_SKILL
LINT_LINE_CHARS: Final = MAX_REGEX_LINE_CHARS
LINT_WALK_ENTRIES: Final = WALK_ENTRY_CAP
LINT_TREE_ENTRIES: Final = TREE_ENTRY_CAP
LINT_READ_FILES: Final = READ_BUDGET_FILES
LINT_READ_MIB: Final = READ_BUDGET_BYTES // MIB
LINT_FLOW_DEPTH: Final = MAX_FLOW_DEPTH
LINT_LINK_HOPS: Final = MAX_LINK_HOPS
WORKFLOW_BODY_CHARS: Final = MAX_WORKFLOW_BODY_CHARS
N_WORKFLOW_RULES: Final = sum(1 for spec in list_rules() if spec.id.startswith("SK-WF-"))
CLAUDE_SECONDS: Final = int(VALIDATE_TIMEOUT_S)
CLAUDE_VERSION_SECONDS: Final = int(VERSION_TIMEOUT_S)
CLAUDE_OUTPUT_MIB: Final = MAX_OUTPUT_BYTES // MIB
_REASON_LENGTHS: Final = IGNORE_REASON.search(
    (REPO_ROOT / "src/yakiire/core/skillfmt/ignore_grammar.py").read_text(encoding="utf-8")
)
assert _REASON_LENGTHS is not None
IGNORE_REASON_MIN: Final = int(_REASON_LENGTHS.group(1))
IGNORE_REASON_MAX: Final = int(_REASON_LENGTHS.group(2))

# --- the folder hash ---------------------------------------------------------------------------

HASH_MAX_FILES: Final = MAX_FILES
HASH_MAX_FILE_MIB: Final = MAX_FILE_BYTES // MIB
HASH_MAX_TOTAL_MIB: Final = MAX_TOTAL_BYTES // MIB


def _names_in_the_hash_note() -> int:
    """How many links the note of `scan hash` names, by a real run on a folder with five."""
    with tempfile.TemporaryDirectory() as folder:
        target = Path(folder) / "f"
        target.mkdir()
        (target / "a.txt").write_text("a", encoding="utf-8")
        for number in range(5):
            (target / f"link{number}").symlink_to("a.txt")
        printed = RUNNER.invoke(
            app, ["scan", "hash", str(target)], env={"COLUMNS": TERMINAL_COLUMNS}
        )
    note = printed.stderr.rsplit("): ", 1)[1].replace(" ...", "")
    return len(note.split(", "))


HASH_NOTE_NAMES: Final = _names_in_the_hash_note()

# --- scan --------------------------------------------------------------------------------------

N_SCAN_RULES: Final = len(CATALOG)
N_TEXT_RULES: Final = len(TEXT_RULE_IDS)
RULESET: Final = RULESET_VERSION
SCAN_FILE_MIB: Final = DEFAULT_MAX_FILE_BYTES // MIB
SCAN_AST_KIB: Final = DEFAULT_MAX_AST_BYTES // KIB
SCAN_SECONDS: Final = int(DEFAULT_TIME_BUDGET_S)
TREE_MAX_ENTRIES: Final = MAX_ENTRIES
SCAN_FINDINGS: Final = MAX_FINDINGS
SKILLS_PER_PLUGIN: Final = MAX_SKILLS_PER_DIR
EXCERPT_CHARS: Final = EXCERPT_MAX
WINDOW_CHARS: Final = LINE_WINDOW
WINDOW_OVERLAP_CHARS: Final = WINDOW_OVERLAP
BLOB_DEPTH: Final = MAX_BLOB_DEPTH
DECODED_KIB: Final = MAX_DECODED_BYTES // KIB
PRINTABLE_PERCENT: Final = _PRINTABLE_PERCENT
TEXT_BYTES_PER_CHAR: Final = BYTES_PER_CHAR
TEXT_SLACK_BYTES: Final = LIMIT_SLACK_BYTES
TEXT_DEFAULT_MAX_CHARS: Final = DEFAULT_MAX_CHARS
SNIFF_BYTES: Final = HEAD_BYTES
CODE_EXTENSION_NAMES: Final = frozenset(CODE_EXTENSIONS)
N_CODE_EXTENSIONS: Final = len(CODE_EXTENSIONS)
BLANK_SECONDS_PER_MIB: Final = _BLANK_SECONDS_PER_MIB  # CPU seconds measured on 512 KiB, per MiB
BLANK_MEASURED_KIB: Final = _BLANK_MEASURED_BYTES // KIB
N_UNSCANNED_KINDS: Final = len(PROVOKED_REASONS)
N_HIDDEN_FORMS: Final = HIDDEN_FORMS
N_REFUSED_FORMS: Final = len(REFUSED_BY_THE_LINTER)
POINTS_CRITICAL: Final = SEVERITY_POINTS[Severity.CRITICAL]
POINTS_HIGH: Final = SEVERITY_POINTS[Severity.HIGH]
POINTS_MEDIUM: Final = SEVERITY_POINTS[Severity.MEDIUM]
POINTS_LOW: Final = SEVERITY_POINTS[Severity.LOW]
EXEC_FACTOR: Final = EXECUTABLE_FACTOR
WEIGHT_FIRST: Final = RULE_WEIGHTS[0]
WEIGHT_SECOND: Final = RULE_WEIGHTS[1]
WEIGHT_THIRD: Final = RULE_WEIGHTS[2]
SCORE_MAX: Final = MAX_SCORE
BAND_SAFE_MAX: Final = SAFE_MAX
BAND_CAUTION_FROM: Final = SAFE_MAX + 1
BAND_CAUTION_MAX: Final = CAUTION_MAX
BAND_DNI_FROM: Final = CAUTION_MAX + 1
FLOOR_CRITICAL: Final = MIN_WITH_CRITICAL
FLOOR_HIGH: Final = MIN_WITH_HIGH


def _blob_minimum() -> int:
    found = BLOB_QUANTIFIER.search(B64_BLOB)
    assert found is not None, B64_BLOB
    return int(found.group(1))


BLOB_MIN_CHARS: Final = _blob_minimum()

# --- secrets: figures measured on random tokens with a fixed seed -------------------------------

REDACT_MIN_CHARS: Final = ENTROPY_MIN_LEN
SHORT_MISS_THIRD: Final = Fraction(round(_share_not_found(BASE64, SHORT_TOKEN) * THIRDS), THIRDS)
LONG_TOKEN_CHARS: Final = 45
ONE_IN_BASE64: Final = 2 ** round(math.log2(1 / _share_not_found(BASE64, 64)))
HEX_KEY_CHARS: Final = HEX_LENGTH

# --- top, unused and the collector ---------------------------------------------------------------


def help_default(*path_and_option: str) -> int:
    """The default that the help of a command shows for an option: ("unused", "--limit")."""
    *path, option = path_and_option
    after = help_text(*path).split(f"{option} ", 1)[1]
    shown = HELP_DEFAULT.search(after)
    assert shown is not None, path_and_option
    return int(shown.group(1))


UNUSED_LIMIT: Final = help_default("unused", "--limit")
DAYS_DEFAULT: Final = help_default("top", "--days")
TOP_LIMIT: Final = DEFAULT_TOP_LIMIT
HOURS_PER_DAY: Final = timedelta(days=1) // timedelta(hours=1)
NAMES_LISTED: Final = MAX_LISTED_NAMES
NAMED_PATHS: Final = transcripts.MAX_NAMED_PATHS
LOOKAHEAD_ROWS: Final = transcripts.LOOKAHEAD_ROWS
TYPED_HEAD_CHARS: Final = transcripts._COMMAND_HEAD_CHARS
PARALLEL_MIN_FILES: Final = transcripts.PARALLEL_MIN_FILES
MAX_WORKERS: Final = transcripts.MAX_WORKERS
TRANSCRIPT_LINE_MIB: Final = transcripts.MAX_LINE_BYTES // MIB
SETTINGS_MIB: Final = inventory.MAX_CONFIG_BYTES // MIB
HOOK_SECONDS: Final = HOOK_TIMEOUT_SECONDS
ENVELOPE_BYTES: Final = privacy.MAX_ENVELOPE_BYTES
N_ENVELOPE_FIELDS: Final = len(privacy.ENVELOPE_FIELDS)
NAME_PART_MAX: Final = privacy.NAME_PART_MAX
TOKEN_MAX: Final = privacy.TOKEN_MAX
ERROR_LOG_MIB: Final = hook.ERROR_LOG_CAP // MIB
ERROR_FILE_MIB: Final = MAX_ERROR_FILE_BYTES // MIB
STATE_FILE_MIB: Final = hook.MAX_STATE_BYTES // MIB
IDENTITY_KIB: Final = hook.MAX_IDENTITY_BYTES // KIB
SPOOL_DAY_MIB: Final = spool.SPOOL_ACTIVE_CAP // MIB
SPOOL_FILE_MIB: Final = MAX_SPOOL_FILE_BYTES // MIB
SPOOL_TOTAL_MIB: Final = MAX_SPOOL_TOTAL_BYTES // MIB
SPOOL_LINE_KIB: Final = MAX_SPOOL_LINE_BYTES // KIB
SPOOL_LINES: Final = MAX_SPOOL_LINES
SPOOL_ROWS: Final = MAX_SPOOL_ROWS
SPOOL_FIELD_CHARS: Final = MAX_FIELD_CHARS

# --- modes: written as the digits the documents use, read from what a command created ----------

MODE_FILE: Final = f"{PRIVATE_FILE_MODE:0{DIR_MODE_DIGITS}o}"


def _mode_of_a_state_folder() -> str:
    with tempfile.TemporaryDirectory() as folder:
        home = Path(folder) / "state"
        printed = RUNNER.invoke(app, ["telemetry", "init", "--home", str(home)])
        assert printed.exit_code == 0, printed.stderr
        return f"{home.stat().st_mode & 0o777:0{DIR_MODE_DIGITS}o}"


MODE_DIR: Final = _mode_of_a_state_folder()


# --- the vocabularies that the documents quote ---------------------------------------------------

TIER_NAMES: Final = frozenset(TIERS)
TARGET_NAMES: Final = frozenset(TARGETS)
LINT_SEVERITIES: Final = frozenset(SEVERITIES)
LINT_FAIL_ON: Final = frozenset(choice.value for choice in FailOnChoice)
SCAN_FAIL_ON: Final = frozenset(choice.value for choice in FailOn)
FORMAT_NAMES: Final = frozenset(choice.value for choice in OutputFormat)
SURFACE_NAMES: Final = frozenset(choice.value for choice in TextSurface)
BAND_NAMES: Final = frozenset(band.value for band in Recommendation)
RISK_CLASSES: Final = frozenset(get_args(RiskClass.__value__))
SCAN_SEVERITIES: Final = frozenset(severity.value for severity in Severity)
SORT_FIELDS: Final = frozenset(derive.SORT_FIELDS)
USAGE_SOURCES: Final = frozenset(usage_read.USAGE_SOURCES)
ONLY_VALUES: Final = frozenset(top_filter.ONLY_VALUES)
RULE_TAGS: Final = frozenset(tag for spec in list_rules() for tag in spec.tags)
REASON_TOKENS: Final = frozenset(
    {
        *NAMED_BY_THE_CODE,
        REASON_FINDINGS_CAP,
        REASON_TIME_BUDGET,
        REASON_SKILLS_TRUNCATED,
        REASON_HASH_REFUSED,
        REASON_TREE_OVER_CAPS,
        ESCAPES_ROOT,
    }
)
SKIPPED_EXACT: Final = frozenset(_SKIPPED_EXACT)
SKIPPED_FOLDED: Final = frozenset(_SKIPPED_FOLDED)
PYTEST_MARKERS: Final = frozenset(
    marker.partition(":")[0] for marker in PYPROJECT["tool"]["pytest"]["ini_options"]["markers"]
)
_INVALID: Final = privacy.safe_name("a name with spaces")
assert re.fullmatch(r"invalid:[0-9a-f]+", _INVALID), _INVALID
INVALID_NAME_FORMS: Final = frozenset(
    {"invalid:<hash>", f"invalid:<{len(_INVALID.removeprefix('invalid:'))} hex of its SHA-256>"}
)
KNOWN_GAP_TESTS: Final = (
    frozenset({"test_known_gap_*"})
    if any(
        "def test_known_gap_" in each.read_text(encoding="utf-8")
        for each in (REPO_ROOT / "tests").rglob("test_*.py")
    )
    else frozenset()
)
NAME_PUNCTUATION: Final = frozenset(
    char for char in string.punctuation if privacy.is_valid_name(f"a{char}b")
)
TOKEN_PUNCTUATION: Final = frozenset(
    char for char in string.punctuation if privacy.clean_token(f"a{char}b") is not None
)
