"""The scanner (S12 5.2): `scan_skill`, `scan_plugin`, `scan_text` and `scan_file_text`.

`scan_skill` reads a skill folder and returns the scan-report/1 result of it. It never runs,
imports or compiles what it reads, uses no network and writes nothing. In order:

1. The folder is listed (`tree.list_tree`, which stops at ceilings of its own instead of refusing)
   and hashed (`tree.hash_tree`: the folder hash and the sha256 of each file, or the reason there
   is none, which the scan reports and goes on from the listing). A tree that the listing stopped
   at a ceiling is not hashed at all (`tree.refused_by_listing`): the folder hash has no ceiling
   for folders, and the scan cannot be complete anyway.
2. Each file is judged by its first bytes (`classify`): text to scan, an allowed image or PDF that
   is not inspected, a known-bad binary or archive (a finding, never read further), or a file that
   cannot be scanned (too large, not UTF-8, a NUL). Then the structure is looked at (`layout`:
   MCP files, binaries, links, caps), so it is in the result however little time there is.
3. Each text file is read once, the `SKILL.md` first and the rest in the order of their names, held
   against the folder hash (a file whose bytes are not the ones that were hashed is not scanned:
   `changed_during_scan`), decoded and given to the rules (`filescan.scan_view`).
4. The derived rules read all the findings together (the hidden-character escalation, decode and
   exec, credential chains, the documentation gap), the findings are merged and scored, the
   features and the risk class are worked out, and the result is put together.

The deadline is shared by all of it and is asked before each file, rule, window and whole-text
pass; when it runs out the scan stops, says `time_budget` once (one SCAN-AST-004 on the file it
was at) and returns an incomplete result. A scan is complete only when it has nothing to say about
itself: every reason it lists (`reasons`) is a way it could not look at everything, and an
incomplete scan is `fail` however low its score (D-S12-10).

`scan_skill` raises `ScanInputError` (the path is not a folder it can list) and
`ScanInternalError` (a rule or the scan itself failed) and nothing else, whatever the folder
holds. Names and notes that carry text of the folder are shown without lone surrogates and cut
(`names`), so a result can always be printed and hashed.

`scan_plugin` scans the whole tree of a plugin as a plugin and then each skill folder of it as a
skill (`plugin` says which folders are skills), all under one deadline, and puts the results
together: the band is the worst of them and the plugin is complete only when all of them are. A
skill folder that is not what it was when the tree was listed (moved, or replaced by a link) is not
scanned and not followed: `changed_during_scan`. `PluginScanner` is S02's name for it.

`scan_text` runs the eight text rules on a string (S12 5.12) and `scan_file_text` runs the rules
of one file on text that is in memory. Standard library only; nothing is compiled at import.
"""

import hashlib
import os
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

from yakiire.core.displaypath import display_path
from yakiire.core.mcpsurfaces import MAX_MANIFEST_BYTES
from yakiire.core.safeio import UnsafeFile, read_untrusted_prefix
from yakiire.security.baseline import suppressed_set
from yakiire.security.classify import HEAD_BYTES, FileClass, classify
from yakiire.security.errors import ScanInputError, ScanInternalError
from yakiire.security.features import (
    FeatureInputs,
    FileFacts,
    build_features,
    collect_file_facts,
)
from yakiire.security.filescan import (
    REASON_AST_TOO_LARGE,
    REASON_FINDINGS_CAP,
    REASON_SECRET_UNAVAILABLE,
    REASON_TIME_BUDGET,
    SECRET_RULE_ID,
    FileScan,
    gap_finding,
    scan_view,
)
from yakiire.security.frontmatter import Frontmatter, read_frontmatter
from yakiire.security.models import (
    DEFAULT_TIME_BUDGET_S,
    MAX_FINDINGS,
    RULESET_VERSION,
    Completeness,
    Finding,
    PluginScanResult,
    RawFinding,
    RiskAssessment,
    ScanOptions,
    ScanResult,
    ScanSummary,
    Severity,
    Surface,
    Target,
    TextScanResult,
    redact_secret_check,
)
from yakiire.security.names import display_name, utf8_safe
from yakiire.security.plugin import (
    REASON_SKILLS_TRUNCATED,
    SkillFolders,
    combine,
    manifest_members,
    name_in,
    renamed,
    skill_folders,
)
from yakiire.security.rules.derived import (
    SkillDoc,
    chain_001,
    doc_001,
    escalate_inj_002,
    exec_003_critical,
)
from yakiire.security.rules.layout import ROOT_FILE, layout_findings
from yakiire.security.rules.secret import SecretRuleUnavailable
from yakiire.security.rules.view import FileView, ScanContext, line_digest
from yakiire.security.score import scan_status, score_findings
from yakiire.security.text import DeadlineExpired, DecodeFailure, decode_text
from yakiire.security.tree import (
    REASON_CHANGED_DURING_SCAN,
    REASON_UNREADABLE_MEMBER,
    Listing,
    Member,
    MemberUnreadable,
    TreeHash,
    hash_tree,
    list_tree,
    read_member,
    refused_by_listing,
)

DEFAULT_OPTIONS: Final = ScanOptions()
MAX_TEXT_CHARS: Final = 1_048_576
TEXT_LABEL: Final = "<text>"
REASON_OVER_MAX_CHARS: Final = "over_max_chars"
TEXT_RULE_IDS: Final = frozenset(
    {
        "SCAN-INJ-001",
        "SCAN-INJ-002",
        "SCAN-INJ-004",
        "SCAN-INJ-005",
        "SCAN-INJ-006",
        "SCAN-EXT-001",
        "SCAN-CRED-002",
        SECRET_RULE_ID,
    }
)
INTERNAL_RULE: Final = "scanner"

_SKILL_FILE: Final = "skill.md"
_PERCENT: Final = 100.0
_COVERAGE_DECIMALS: Final = 2
_SEVERITY_RANK: Final = {severity: rank for rank, severity in enumerate(Severity)}


# --- the three entry points -----------------------------------------------------------------------


def scan_skill(root: Path | str, opts: ScanOptions = DEFAULT_OPTIONS) -> ScanResult:
    """Scan the skill folder `root`.

    Raises ScanInputError when `root` is not a folder that can be listed and ScanInternalError
    when a rule or the scan itself fails; it raises nothing else, whatever the folder holds.
    """
    return scan_target(root, ScanContext.start(opts, "skill"))


def scan_plugin(root: Path | str, opts: ScanOptions = DEFAULT_OPTIONS) -> PluginScanResult:
    """Scan the plugin folder `root`: its whole tree as a plugin, then each of its skill folders as
    a skill, all under the one deadline of `opts`.

    The band of the result is the worst of all of them and it is complete only when all of them
    are. Raises ScanInputError when `root` is not a folder that can be listed and
    ScanInternalError when a rule or the scan itself fails; it raises nothing else, whatever the
    folder holds.
    """
    ctx = ScanContext.start(opts, "plugin")
    try:
        return _scan_plugin(root, ctx)
    except (ScanInputError, ScanInternalError):
        raise
    except Exception as error:  # a bug of the scan is an internal error, never a clean result
        raise _internal_error(root, error) from error


@dataclass(frozen=True, slots=True)
class PluginScanner:
    """S02's `PluginScanner`: `scan(d)` is `scan_plugin(d, opts)`. It holds the options and
    nothing else, so one scanner can scan any number of plugins."""

    opts: ScanOptions = DEFAULT_OPTIONS

    def scan(self, d: Path | str) -> ScanSummary:
        return scan_plugin(d, self.opts)


def scan_target(root: Path | str, ctx: ScanContext) -> ScanResult:
    """The scan of the tree `root` under `ctx` (its options, its deadline and the kind of
    target): what `scan_skill` is, for a caller that shares one deadline between several scans."""
    try:
        return _scan(root, ctx)
    except (ScanInputError, ScanInternalError):
        raise
    except Exception as error:  # a bug of the scan is an internal error, never a clean result
        raise _internal_error(root, error) from error


def _internal_error(root: Path | str, error: Exception) -> ScanInternalError:
    shown = display_name(_path_label(root))
    return ScanInternalError(INTERNAL_RULE, shown, type(error).__name__)


def scan_text(
    text: str,
    *,
    surface: Surface = "instruction",
    max_chars: int = MAX_TEXT_CHARS,
    label: str = TEXT_LABEL,
    secret_check: Callable[[str], bool] | None = redact_secret_check,
    time_budget_s: float = DEFAULT_TIME_BUDGET_S,
    clock: Callable[[], float] = time.monotonic,
) -> TextScanResult:
    """The findings of the eight text rules (`TEXT_RULE_IDS`) on `text`, which is taken as the
    one file `label` of the given `surface` (`code` is an executable component). A label shows
    as the `file` of each finding, without lone surrogates and cut to 128 characters.

    A text over `max_chars` is not scanned at all (never a prefix): the result is incomplete with
    the reason `over_max_chars`. A secret rule that cannot run (`secret_check` None or failing)
    and a spent budget are reasons too. `time_budget_s` and `clock` are those of `ScanOptions`.
    Raises ValueError for a negative `max_chars` or a budget that is not positive.
    """
    if max_chars < 0:
        raise ValueError(f"max_chars must not be negative, got {max_chars}")
    if len(text) > max_chars:
        return TextScanResult((), False, (REASON_OVER_MAX_CHARS,))
    opts = ScanOptions(time_budget_s=time_budget_s, secret_check=secret_check, clock=clock)
    view = FileView.of(display_name(label), text, surface=surface, executable=surface == "code")
    outcome = scan_view(view, ScanContext.start(opts, "skill"), rules=TEXT_RULE_IDS)
    found, capped = cap_findings(escalate_inj_002(outcome.findings))
    reasons = {*outcome.reasons, *([REASON_FINDINGS_CAP] if capped else [])}
    findings = score_findings(found).findings
    return TextScanResult(findings, not reasons, tuple(sorted(reasons)))


def scan_file_text(
    rel: str,
    text: str,
    *,
    surface: Surface = "instruction",
    executable: bool = False,
    opts: ScanOptions = DEFAULT_OPTIONS,
) -> tuple[RawFinding, ...]:
    """The findings of every per-file rule on `text`, the text of the file `rel`: pure, nothing is
    listed, hashed or read. They are as the rules make them, not merged or scored.

    What a scan reports in its result and a list of findings cannot, this raises: DeadlineExpired
    when the budget of `opts` runs out and SecretRuleUnavailable when the secret rule cannot run.
    A `.py` file over `opts.max_ast_bytes` is a SCAN-AST-004 finding. A rule that stops at its
    cap of 10,000 findings may have dropped more: a caller that must know counts what it got.
    """
    ctx = ScanContext.start(opts, "skill")
    view = FileView.of(rel, text, surface=surface, executable=executable)
    outcome = scan_view(view, ctx)
    if outcome.expired:
        raise DeadlineExpired
    if REASON_SECRET_UNAVAILABLE in outcome.reasons:
        raise SecretRuleUnavailable("no check was given, or it failed")
    if REASON_AST_TOO_LARGE not in outcome.reasons:
        return outcome.findings
    digest = hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()
    return (
        *outcome.findings,
        gap_finding(rel, REASON_AST_TOO_LARGE, digest, executable=executable),
    )


# --- one scan of a tree ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True, eq=False)
class _Tree:
    """The tree being scanned: where it is, under what budget, its listing and its hash."""

    root: Path | str
    ctx: ScanContext
    listing: Listing
    hashed: TreeHash

    def digest_of(self, rel: str) -> str:
        """The sha256 the folder hash gave `rel`, else the one of its name (a gap needs one)."""
        return self.hashed.digests.get(rel) or line_digest(rel)


def _scan(root: Path | str, ctx: ScanContext) -> ScanResult:
    return _scan_listed(root, ctx, list_tree(root))


def _scan_listed(root: Path | str, ctx: ScanContext, listing: Listing) -> ScanResult:
    tree = _Tree(root, ctx, listing, refused_by_listing(listing) or hash_tree(root))
    classes, stopped_at = _classify(tree)
    collector = _Collector(tree, classes)
    collector.run(stopped_at)
    findings, reasons = collector.derive()
    scored = score_findings(findings, _suppressed_by(ctx.opts))
    shown = tuple(_shown(each) for each in scored.findings)
    completeness = _completeness(tree, collector, reasons)
    band = scored.band
    risk = RiskAssessment(
        scored.score,
        band.severity,
        band.recommendation,
        scan_status(band.recommendation, completeness.is_complete),
        scored.max_issue_severity,
    )
    features = build_features(FeatureInputs(classes, tuple(collector.facts), shown))
    target = _target(tree, collector.name)
    return ScanResult(target, features, risk, completeness, shown, ctx.opts.tier)


def _suppressed_by(opts: ScanOptions) -> frozenset[str]:
    """The fingerprints the baseline of `opts` suppresses: none when no tier is set, so a baseline
    given without a tier is ignored; otherwise what `suppressed_set` says for that tier."""
    if opts.tier is None:
        return frozenset()
    return suppressed_set(opts.baseline, tier=opts.tier, ruleset_version=RULESET_VERSION)


def _classify(tree: _Tree) -> tuple[dict[str, FileClass], str | None]:
    """The class of each member by its first bytes, and the file the budget ran out at (or None)."""
    classes: dict[str, FileClass] = {}
    for member in tree.listing.members:
        if tree.ctx.deadline.expired():
            return classes, member.rel
        classes[member.rel] = _classify_member(tree.ctx.opts, member)
    return classes, None


def _classify_member(opts: ScanOptions, member: Member) -> FileClass:
    try:
        head = read_untrusted_prefix(member.path, n=HEAD_BYTES)
    except UnsafeFile:
        # Not what the listing said (a link or a pipe put there, no permission): it keeps the
        # executable flag the name and mode give it, and is not scanned.
        verdict = classify(member.rel, b"", member.size, member.executable, opts.max_file_bytes)
        return replace(verdict, kind="unscannable", surface="asset", token=REASON_UNREADABLE_MEMBER)
    return classify(member.rel, head, member.size, member.executable, opts.max_file_bytes)


@dataclass(frozen=True, slots=True)
class _Loaded:
    text: str
    digest: str


@dataclass(frozen=True, slots=True)
class _Gap:
    """Why a text file could not be scanned (`note`), and the digest its finding carries."""

    note: str
    digest: str


class _Collector:
    """What the stages after the classification have found so far. Made, filled and read inside
    one scan; nothing else holds it."""

    def __init__(self, tree: _Tree, classes: Mapping[str, FileClass]) -> None:
        self.tree = tree
        self.classes = classes
        self.findings: list[RawFinding] = []
        self.decode_calls: list[RawFinding] = []
        self.facts: list[FileFacts] = []
        self.docs: list[SkillDoc] = []
        self.notes: list[str] = []
        self.reasons: set[str] = set()
        self.scanned = 0
        self.name: str | None = None
        self.stopped = False
        self.secret_down = False

    # --- the stages ----------------------------------------------------------------------------

    def run(self, stopped_at: str | None) -> None:
        self._judged()
        if stopped_at is not None:
            self.findings.extend(self._stop(stopped_at))
            return
        if not self._structure():
            return
        for member in _in_scan_order(self.tree.listing.members):
            verdict = self.classes[member.rel]
            if verdict.kind != "text":
                continue
            if self.tree.ctx.deadline.expired():
                self.findings.extend(self._stop(member.rel))
                return
            if not self._file(member, verdict):
                return

    def derive(self) -> tuple[tuple[RawFinding, ...], set[str]]:
        """The findings of the scan with the derived ones (steps 8 and 9) and the reasons why it
        is not complete, the cut of the cap included."""
        found = escalate_inj_002(self.findings)
        found = (*found, *exec_003_critical(found, self.decode_calls))
        found = (*found, *chain_001(found))
        try:
            found = (*found, *doc_001(found, tuple(self.docs), self.tree.ctx))
        except DeadlineExpired:
            found = (*found, *self._stop(ROOT_FILE))
        found, capped = cap_findings(found)
        if capped:
            self.reasons.add(REASON_FINDINGS_CAP)
        return found, self.reasons

    # --- judged files and the structure --------------------------------------------------------

    def _judged(self) -> None:
        """What the classification alone settles: assets are scanned, the rest says why not."""
        for verdict in self.classes.values():
            if verdict.kind in ("asset_ok", "asset_bad"):
                self.scanned += 1
            elif verdict.token is not None:
                self.reasons.add(verdict.token)

    def _structure(self) -> bool:
        """The findings about the tree as a whole; False when the budget ran out."""
        tree = self.tree
        try:
            self.findings.extend(
                layout_findings(
                    tree.listing, self.classes, tree.hashed.digests, tree.root, tree.ctx
                )
            )
        except DeadlineExpired:
            self.findings.extend(self._stop(ROOT_FILE))
            return False
        return True

    def _stop(self, rel: str) -> tuple[RawFinding, ...]:
        """Say that the budget ran out at `rel`: the reason, and its one finding (only the first
        time). The finding belongs to an executable component when the file is one, also when
        the budget ran out before the file was classified (its name and mode say so)."""
        self.reasons.add(REASON_TIME_BUDGET)
        if self.stopped:
            return ()
        self.stopped = True
        gap = gap_finding(
            rel, REASON_TIME_BUDGET, self.tree.digest_of(rel), executable=self._is_executable(rel)
        )
        return (gap,)

    def _is_executable(self, rel: str) -> bool:
        verdict = self.classes.get(rel)
        if verdict is not None:
            return verdict.executable
        member = next((each for each in self.tree.listing.members if each.rel == rel), None)
        if member is None:  # the folder as a whole, not a file of it
            return False
        limit = self.tree.ctx.opts.max_file_bytes
        return classify(rel, b"", member.size, member.executable, limit).executable

    # --- a text file -----------------------------------------------------------------------------

    def _file(self, member: Member, verdict: FileClass) -> bool:
        """Scan one text file; False when the scan must stop (the budget, or the cap)."""
        loaded = self._load(member)
        if isinstance(loaded, _Gap):
            self._gap(member, verdict, loaded)
            return True
        view = FileView.of(
            member.rel, loaded.text, surface=verdict.surface, executable=verdict.executable
        )
        frontmatter = read_frontmatter(view.text) if view.is_skill_md else None
        without = frozenset({SECRET_RULE_ID}) if self.secret_down else frozenset()
        outcome = scan_view(view, self.tree.ctx, frontmatter=frontmatter, without=without)
        self._absorb(member, verdict, loaded, outcome)
        if outcome.expired:
            self.findings.extend(self._stop(member.rel))
            return False
        if not self._describe(view, frontmatter, loaded):
            self.findings.extend(self._stop(member.rel))
            return False
        self.scanned += 1
        return len(self.findings) <= MAX_FINDINGS and REASON_FINDINGS_CAP not in self.reasons

    def _load(self, member: Member) -> _Loaded | _Gap:
        """The text of `member`, read once, or why it cannot be scanned."""
        tree = self.tree
        try:
            data = read_member(member, tree.ctx.opts.max_file_bytes)
        except MemberUnreadable as failure:
            return _Gap(failure.reason, tree.digest_of(member.rel))
        digest = hashlib.sha256(data).hexdigest()
        if not tree.hashed.confirms(member.rel, data):
            return _Gap(REASON_CHANGED_DURING_SCAN, tree.hashed.digests.get(member.rel) or digest)
        text = decode_text(data)
        if isinstance(text, DecodeFailure):
            return _Gap(text.reason, digest)
        return _Loaded(text, digest)

    def _gap(self, member: Member, verdict: FileClass, gap: _Gap) -> None:
        self.reasons.add(gap.note)
        self.findings.append(
            gap_finding(member.rel, gap.note, gap.digest, executable=verdict.executable)
        )

    def _absorb(
        self, member: Member, verdict: FileClass, loaded: _Loaded, outcome: FileScan
    ) -> None:
        self.findings.extend(outcome.findings)
        self.decode_calls.extend(outcome.decode_calls)
        self.notes.extend(outcome.notes)
        self.reasons.update(reason for reason in outcome.reasons if reason != REASON_TIME_BUDGET)
        if REASON_AST_TOO_LARGE in outcome.reasons:
            self.findings.append(
                gap_finding(
                    member.rel, REASON_AST_TOO_LARGE, loaded.digest, executable=verdict.executable
                )
            )
        if REASON_SECRET_UNAVAILABLE in outcome.reasons:
            self.secret_down = True

    def _describe(self, view: FileView, frontmatter: Frontmatter | None, loaded: _Loaded) -> bool:
        """Take the facts of the file, the document and the name; False when the budget ran out."""
        try:
            self.facts.append(collect_file_facts(view, self.tree.ctx, frontmatter))
        except DeadlineExpired:
            return False
        if frontmatter is None:
            return True
        self.docs.append(SkillDoc(view.rel, view.text, loaded.digest))
        if not frontmatter.ok:
            shown = display_name(view.rel)
            self.notes.append(f"{shown}: frontmatter not read ({frontmatter.status})")
        elif self.name is None and view.rel.casefold() == _SKILL_FILE:
            self.name = (frontmatter.name or "").strip() or None
        return True


# --- one scan of a plugin -------------------------------------------------------------------------


def _scan_plugin(root: Path | str, ctx: ScanContext) -> PluginScanResult:
    listing = list_tree(root)
    tree = _scan_listed(root, ctx, listing)
    name = _plugin_name(listing)
    named = tree if name is None else renamed(tree, name)
    folders = skill_folders(listing)
    skills, reasons = _scan_skills(root, ctx, folders)
    if folders.truncated:
        reasons.add(REASON_SKILLS_TRUNCATED)
    return combine(named, skills, reasons)


def _plugin_name(listing: Listing) -> str | None:
    """The name the first manifest that gives one gives, or None (a manifest that cannot be read
    gives none)."""
    for member in manifest_members(listing):
        try:
            raw = read_member(member, MAX_MANIFEST_BYTES)
        except MemberUnreadable:
            continue
        name = name_in(raw)
        if name is not None:
            return name
    return None


def _scan_skills(
    root: Path | str, ctx: ScanContext, folders: SkillFolders
) -> tuple[list[ScanResult], set[str]]:
    """The result of each skill folder, in order, and the reasons the plugin level has to add: the
    budget ran out before a folder (the folders after it are not started), or a folder was not
    what it was."""
    skill_ctx = ScanContext(ctx.opts, ctx.deadline, "skill")
    real = os.path.realpath(root)
    results: list[ScanResult] = []
    reasons: set[str] = set()
    for rel in folders.paths:
        if ctx.deadline.expired():
            reasons.add(REASON_TIME_BUDGET)
            break
        outcome = _scan_skill_folder(root, real, rel, skill_ctx)
        if outcome is None:
            reasons.add(REASON_CHANGED_DURING_SCAN)
        else:
            results.append(outcome)
    return results, reasons


def _scan_skill_folder(
    root: Path | str, real: str, rel: str, ctx: ScanContext
) -> ScanResult | None:
    """The scan of the folder `rel` of the plugin, or None when it is not the plain folder it was
    when the plugin was listed: a link anywhere on its way, or gone. It is the path with no link in
    it that is scanned, so nothing outside the plugin is ever read."""
    parts = rel.split("/")
    path = os.path.join(root, *parts)
    if os.path.realpath(path) != os.path.join(real, *parts):
        return None
    try:
        return scan_target(path, ctx)
    except ScanInputError:
        return None


# --- the result -----------------------------------------------------------------------------------


def _completeness(tree: _Tree, collector: _Collector, reasons: set[str]) -> Completeness:
    every = {*tree.listing.reasons, *tree.hashed.reasons, *reasons}
    total = len(tree.listing.members)
    scanned = collector.scanned
    coverage = _PERCENT if total == 0 else round(_PERCENT * scanned / total, _COVERAGE_DECIMALS)
    notes = tuple(sorted(set(collector.notes)))
    return Completeness(not every, total, scanned, coverage, tuple(sorted(every)), notes)


def _target(tree: _Tree, name: str | None) -> Target:
    real = os.path.realpath(tree.root)
    shown = name or os.path.basename(real) or real
    return Target(
        tree.ctx.kind,
        display_name(shown),
        utf8_safe(_path_label(tree.root)),
        tree.hashed.folder_hash,
        tree.hashed.hash_refusal,
        len(tree.listing.members),
        tree.listing.total_bytes,
    )


def _path_label(root: Path | str) -> str:
    """`root` as a report shows it: from the working folder, else with `~`, else in full."""
    try:
        cwd = Path.cwd()
    except OSError:  # the working folder is gone: only a path in full could be listed
        return Path(os.path.normpath(root)).as_posix()
    return display_path(root, cwd=cwd, home=_home())


def _home() -> Path | None:
    """The home folder, if there is one and it is a full path (`display_path` needs that)."""
    try:
        home = Path.home()
    except RuntimeError:
        return None
    return home if home.is_absolute() else None


def _in_scan_order(members: Sequence[Member]) -> list[Member]:
    """The `SKILL.md` of the root first, then the other files in the order of their names."""
    return sorted(members, key=lambda member: member.rel.casefold() != _SKILL_FILE)


def cap_findings(found: Sequence[RawFinding]) -> tuple[tuple[RawFinding, ...], bool]:
    """`found`, or its `MAX_FINDINGS` most severe findings (the same ones every time) and True."""
    if len(found) <= MAX_FINDINGS:
        return tuple(found), False
    ordered = sorted(found, key=_most_severe_first)
    return tuple(ordered[:MAX_FINDINGS]), True


def _most_severe_first(finding: RawFinding) -> tuple[int, str, int, int, str, str, str, str]:
    return (
        _SEVERITY_RANK[finding.severity],
        finding.file,
        finding.line,
        finding.col,
        finding.rule_id,
        finding.note,
        finding.excerpt,
        finding.line_digest,
    )


def _shown(finding: Finding) -> Finding:
    """`finding` as the report holds it: the file and the note without lone surrogates (the
    fingerprint was made from the name as it is)."""
    return replace(finding, file=utf8_safe(finding.file), note=utf8_safe(finding.note))
