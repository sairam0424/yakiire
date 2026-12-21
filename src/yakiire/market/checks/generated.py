"""Generated files (S02 section 5.1): MK-016 CODEOWNERS drift, MK-024 config changed, MK-025 index.

MK-016 (error). `.github/CODEOWNERS` of the head checkout must be, byte for byte, what
`render_codeowners` gives for the VALID areas of the run and the JUDGING configuration `ctx.cfg`.
That configuration is the base configuration when the run has a base, so a pull request that
weakens `github.platform_owners` is compared with the owners it started from and not with its own
(D-S02-8). A file that is missing, a link, too large, unreadable, not UTF-8 or different is one
error; the message says where the first difference is and never quotes the file. An area whose
`AREA.yaml` is invalid (MK-015) is not valid, so it is not in the expected text.

MK-024 (info, never skipped). One finding when the diff touches `yakiire.market.yaml`, anything
under `.github/` (the CODEOWNERS file included) or anything under `graduations/`: the files that
govern the marketplace changed, and the platform owners must read them. With no base there is no
diff and the check says nothing, and it adds no skipped entry either (the no-base rule).

MK-025 (error). The index and `marketplace.json` must build for every plugin at head, with the
metadata (name, owner, description, platform owners) of the HEAD configuration `ctx.head_cfg`,
because that is the configuration the generated files will carry. An `IndexBuildError` becomes one
error per plugin folder it names; every plugin of the index must also appear in the generated
marketplace with the version its `plugin.json` has (`marketplace_version_findings`).

PROPOSALS where the spec is silent:
- the index is built only to prove that it can be, so its two free values are constants: the
  source commit is `ctx.head_sha` when that is 40 lowercase hex characters and forty zeros
  otherwise, and the time is the epoch; neither reaches a finding;
- the plugin folders an `IndexBuildError` names are found by building each record alone, never by
  reading the text of the error; when no single record fails (two plugins with one name, a retired
  name listed twice) the run gives one repository-level error with the text of the refusal, which
  holds plugin names and nothing else;
- a domain plugin whose area has no valid `AREA.yaml` cannot be indexed, so MK-025 reports it next
  to MK-015.

This module is pure: it reads only `.github/CODEOWNERS`, through `safe_io`.
"""

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from itertools import zip_longest
from typing import Final

from yakiire.market.area import AreaSpec
from yakiire.market.checks.issues import plugin_label
from yakiire.market.ci_model import CheckContext
from yakiire.market.codeowners import CODEOWNERS_PATH, render_codeowners
from yakiire.market.index import IndexBuildError, build_index, render_marketplace_json
from yakiire.market.manifest_file import MANIFEST_DIR, MANIFEST_FILE
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.report import CheckFinding, Severity, finding
from yakiire.market.safe_io import (
    REASON_MISSING,
    REASON_NOT_REGULAR,
    REASON_TOO_LARGE,
    UnsafeFile,
    read_regular_file,
)

__all__ = [
    "CodeownersDriftCheck",
    "ConfigChangedCheck",
    "IndexBuildCheck",
    "generate_marketplace",
    "marketplace_version_findings",
    "valid_areas",
]

CODEOWNERS_CHECK_ID: Final = "MK-016"
CONFIG_CHANGED_CHECK_ID: Final = "MK-024"
INDEX_CHECK_ID: Final = "MK-025"

GITHUB_DIR: Final = ".github"
CONFIG_FILE: Final = "yakiire.market.yaml"
GITHUB_PREFIX: Final = ".github/"
GRADUATIONS_PREFIX: Final = "graduations/"
GOVERNANCE_ORDER: Final[tuple[str, ...]] = (CONFIG_FILE, GITHUB_PREFIX, GRADUATIONS_PREFIX)

_PROBE_TIME: Final = "1970-01-01T00:00:00Z"
_PROBE_COMMIT: Final = "0" * 40
_MK_HEAD_SHA: Final = re.compile(r"[0-9a-f]{40}")

_CODEOWNERS_NAME: Final = ".github/CODEOWNERS"
_FILE_PROBLEMS: Final[Mapping[str, str]] = {
    REASON_MISSING: f"{_CODEOWNERS_NAME} is missing",
    REASON_NOT_REGULAR: f"{_CODEOWNERS_NAME} is not a regular file",
    REASON_TOO_LARGE: f"{_CODEOWNERS_NAME} is larger than the limit max_file_bytes allows",
}
_UNREADABLE: Final = f"{_CODEOWNERS_NAME} cannot be read"
_NOT_UTF8: Final = f"{_CODEOWNERS_NAME} is not valid UTF-8 text"
_LINKED_FOLDER: Final = "the .github folder is a link, so CODEOWNERS cannot be trusted"
_CODEOWNERS_FIX: Final = (
    "Run `yakiire market codeowners` and commit the generated .github/CODEOWNERS."
)
_INDEX_FIX: Final = (
    "Give the plugin a name, a version, a tag <name>--v<version>, a content hash and an area "
    "with a valid AREA.yaml, and clear its discovery problems."
)


def valid_areas(ctx: CheckContext) -> tuple[AreaSpec, ...]:
    """The parsed `AREA.yaml` of every area that has a valid one, sorted by area name."""
    return tuple(entry.spec for _name, entry in sorted(ctx.areas.items()) if entry.spec is not None)


# --- MK-016 -----------------------------------------------------------------------------------


def _read_committed(ctx: CheckContext) -> tuple[str | None, str | None]:
    """The text of the committed CODEOWNERS, or the finished message of why it cannot be had."""
    if (ctx.root / GITHUB_DIR).is_symlink():
        return None, _LINKED_FOLDER
    path = ctx.root.joinpath(*CODEOWNERS_PATH.split("/"))
    try:
        raw = read_regular_file(path, max_bytes=ctx.cfg.limits.max_file_bytes)
    except UnsafeFile as refusal:
        return None, _FILE_PROBLEMS.get(refusal.reason, _UNREADABLE)
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, _NOT_UTF8


def _first_difference(expected: str, actual: str) -> int:
    """The number of the first line (from 1) where two different texts differ."""
    pairs = zip_longest(expected.split("\n"), actual.split("\n"))
    return next(number for number, (want, got) in enumerate(pairs, start=1) if want != got)


def _codeowners_error(message: str) -> tuple[CheckFinding, ...]:
    return (
        finding(
            CODEOWNERS_CHECK_ID,
            Severity.ERROR,
            message,
            path=CODEOWNERS_PATH,
            fix=_CODEOWNERS_FIX,
        ),
    )


class CodeownersDriftCheck:
    """MK-016: CODEOWNERS is the text generated from the areas and the base platform owners."""

    id = CODEOWNERS_CHECK_ID
    name = "codeowners-drift"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        committed, problem = _read_committed(ctx)
        if committed is None:
            return _codeowners_error(problem or _UNREADABLE)
        expected = render_codeowners(valid_areas(ctx), ctx.cfg)
        if committed == expected:
            return ()
        line = _first_difference(expected, committed)
        return _codeowners_error(
            f"{_CODEOWNERS_NAME} differs from the text generated from the AREA.yaml files and "
            f"the platform owners of the base configuration; first difference at line {line}"
        )


# --- MK-024 -----------------------------------------------------------------------------------


def _governance_label(path: str) -> str | None:
    if path == CONFIG_FILE:
        return CONFIG_FILE
    for prefix in (GITHUB_PREFIX, GRADUATIONS_PREFIX):
        if path.startswith(prefix):
            return prefix
    return None


def _governance_listing(counts: Mapping[str, int]) -> str:
    parts = [
        label if label == CONFIG_FILE else f"{label} ({counts[label]} changed)"
        for label in GOVERNANCE_ORDER
        if counts.get(label)
    ]
    return ", ".join(parts)


class ConfigChangedCheck:
    """MK-024: one info finding when the files that govern the marketplace are in the diff."""

    id = CONFIG_CHANGED_CHECK_ID
    name = "config-changed"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        if ctx.base is None:
            return ()
        labels = (_governance_label(entry.path) for entry in ctx.diff_paths)
        counts = Counter(label for label in labels if label is not None)
        if not counts:
            return ()
        return (
            finding(
                CONFIG_CHANGED_CHECK_ID,
                Severity.INFO,
                f"governance files changed: {_governance_listing(counts)}; this run was judged "
                "by the base configuration and the platform owners review these paths",
            ),
        )


# --- MK-025 -----------------------------------------------------------------------------------


def _source_commit(ctx: CheckContext) -> str:
    return ctx.head_sha if _MK_HEAD_SHA.fullmatch(ctx.head_sha) is not None else _PROBE_COMMIT


def generate_marketplace(ctx: CheckContext) -> Mapping[str, object]:
    """The `marketplace.json` document of the plugins at head, with the head configuration.

    Raises `IndexBuildError` when the index cannot be built.
    """
    index = build_index(
        ctx.plugins,
        ctx.head_cfg,
        source_commit=_source_commit(ctx),
        generated_at=_PROBE_TIME,
        areas=valid_areas(ctx),
    )
    return render_marketplace_json(index, ctx.head_cfg, ctx.retired.entries)


def _manifest_path(record: PluginRecord) -> str:
    return f"{record.path}/{MANIFEST_DIR}/{MANIFEST_FILE}"


def marketplace_version_findings(
    records: Sequence[PluginRecord], document: Mapping[str, object]
) -> tuple[CheckFinding, ...]:
    """An error for each named plugin that is missing from `document` or has another version."""
    listed = document.get("plugins")
    versions: dict[object, object] = {}
    for entry in listed if isinstance(listed, list) else ():
        if isinstance(entry, Mapping):
            versions[entry.get("name")] = entry.get("version")
    found: list[CheckFinding] = []
    for record in records:
        if record.name is None:
            continue
        if record.name not in versions:
            text = "the plugin is missing from the generated marketplace.json"
        elif versions[record.name] != record.version:
            text = (
                f"the generated marketplace.json lists version {versions[record.name]} but "
                f"plugin.json says {record.version}"
            )
        else:
            continue
        found.append(
            finding(
                INDEX_CHECK_ID,
                Severity.ERROR,
                text,
                plugin=plugin_label(record),
                path=_manifest_path(record),
                fix=_INDEX_FIX,
            )
        )
    return tuple(found)


def _cannot_index(ctx: CheckContext, record: PluginRecord, areas: Sequence[AreaSpec]) -> bool:
    try:
        build_index(
            (record,),
            ctx.head_cfg,
            source_commit=_source_commit(ctx),
            generated_at=_PROBE_TIME,
            areas=areas,
        )
    except IndexBuildError:
        return True
    return False


def _why_not_indexed(record: PluginRecord, area_names: frozenset[str]) -> str:
    if record.issues:
        return "discovery reported problems with it, which other checks list"
    if record.name is None:
        return "plugin.json has no name"
    if record.version is None:
        return "plugin.json has no version"
    if record.content_hash is None:
        return "its folder has no content hash"
    if record.tag != f"{record.name}--v{record.version}":
        return "its tag is not <name>--v<version>"
    if record.tier is Tier.DOMAIN and (record.area is None or record.area not in area_names):
        return "its area has no valid AREA.yaml"
    return "its content hash, a skill hash or its owners are missing or malformed"


def _build_failures(ctx: CheckContext, refusal: IndexBuildError) -> tuple[CheckFinding, ...]:
    areas = valid_areas(ctx)
    area_names = frozenset(area.name for area in areas)
    failing = tuple(record for record in ctx.plugins if _cannot_index(ctx, record, areas))
    if not failing:
        return (
            finding(
                INDEX_CHECK_ID,
                Severity.ERROR,
                f"the index or marketplace.json cannot be generated: {refusal}",
                fix=_INDEX_FIX,
            ),
        )
    return tuple(
        finding(
            INDEX_CHECK_ID,
            Severity.ERROR,
            f"the plugin cannot be indexed: {_why_not_indexed(record, area_names)}",
            plugin=plugin_label(record),
            path=record.path,
            fix=_INDEX_FIX,
        )
        for record in failing
    )


class IndexBuildCheck:
    """MK-025: the index and marketplace.json build for every plugin, with matching versions."""

    id = INDEX_CHECK_ID
    name = "index-build"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        try:
            document = generate_marketplace(ctx)
        except IndexBuildError as refusal:
            return _build_failures(ctx, refusal)
        return marketplace_version_findings(ctx.plugins, document)
