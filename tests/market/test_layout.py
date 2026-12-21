"""classify_path and scan_layout (U17, S02 section 5.1, contract C7).

Mutation check: each of these turns the named tests red. A plugin limit of 65
(`test_the_plugin_name_limit_is_64`), a domain pattern that takes the area folder without its
trailing slash (`test_a_name_at_the_depth_of_a_plugin_is_a_file_and_not_a_plugin_file`), a flat
pattern that takes uppercase (`test_the_named_bad_paths_and_their_reasons`), a scan that follows
links with `os.stat` (`test_a_link_is_reported_and_never_followed`), a classifier that raises on a
NUL byte (`test_classify_path_is_total_on_any_text`), and a reason of `stray-file` for an unknown
tier (`test_the_named_bad_paths_and_their_reasons`).
"""

import os
import re
import stat
from pathlib import Path
from typing import Final, NoReturn

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market.support import fixtures
from yakiire.market import layout
from yakiire.market.errors import LayoutError
from yakiire.market.layout import INVALID_REASONS, classify_path, scan_layout
from yakiire.market.models import DiscoveryIssue, PathClass, PathKind, Tier

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

MIN_FIXTURE: Final = Path(__file__).parent / "fixtures" / "market-min"

# Contract C7, written as a literal so that a reason lost from the module is seen.
REASONS_OF_C7: Final = (
    "control-char",
    "path-too-long",
    "backslash",
    "empty-segment",
    "dot-segment",
    "stray-file",
    "unknown-tier",
    "file-at-plugin-depth",
    "bad-area-name",
    "bad-plugin-name",
)

# The three patterns of S02 5.1, spelled again here with the length limits of 1-64 and 1-40.
MK_SPEC_KEBAB: Final = r"[a-z0-9]+(?:-[a-z0-9]+)*"
MK_SPEC_FLAT: Final = re.compile(rf"plugins/(always-on|core)/(?P<p>{MK_SPEC_KEBAB})/.+")
MK_SPEC_DOMAIN: Final = re.compile(
    rf"plugins/domain/(?P<a>{MK_SPEC_KEBAB})/(?P<p>{MK_SPEC_KEBAB})/.+"
)
MK_SPEC_AREA: Final = re.compile(rf"plugins/domain/(?P<a>{MK_SPEC_KEBAB})/AREA\.yaml")

LONG_PLUGIN: Final = "a" * 65
LONG_AREA: Final = "a" * 41

# --- the table of bad paths -----------------------------------------------------------------------

BAD_PATHS: Final[tuple[tuple[str, str], ...]] = (
    ("plugins/core/README.md", "file-at-plugin-depth"),
    ("plugins/always-on/README.md", "file-at-plugin-depth"),
    ("plugins/core/p", "file-at-plugin-depth"),
    ("plugins/Core/x/y", "unknown-tier"),
    ("plugins/misc/x/y", "unknown-tier"),
    ("plugins/misc/x", "unknown-tier"),
    ("plugins/README.md/x", "unknown-tier"),
    ("plugins/core/Foo/x", "bad-plugin-name"),
    ("plugins/core/FOO/x", "bad-plugin-name"),
    ("plugins/always-on/Foo/x", "bad-plugin-name"),
    ("plugins/core/-foo/x", "bad-plugin-name"),
    ("plugins/core/foo-/x", "bad-plugin-name"),
    ("plugins/core/foo--bar/x", "bad-plugin-name"),
    ("plugins/core/foo_bar/x", "bad-plugin-name"),
    (f"plugins/core/{LONG_PLUGIN}/x", "bad-plugin-name"),
    (f"plugins/always-on/{LONG_PLUGIN}/x", "bad-plugin-name"),
    ("plugins/domain/data/Bad/x", "bad-plugin-name"),
    (f"plugins/domain/data/{LONG_PLUGIN}/x", "bad-plugin-name"),
    ("plugins/domain/data/AREA.yaml/x", "bad-plugin-name"),
    ("plugins/domain/Data/AREA.yaml", "bad-area-name"),
    ("plugins/domain/Data/p/x", "bad-area-name"),
    (f"plugins/domain/{LONG_AREA}/AREA.yaml", "bad-area-name"),
    (f"plugins/domain/{LONG_AREA}/p/x", "bad-area-name"),
    ("plugins/domain/data/x", "file-at-plugin-depth"),
    ("plugins/domain/data/data-analyst", "file-at-plugin-depth"),
    ("plugins/domain/data/AREA.yml", "file-at-plugin-depth"),
    ("plugins/domain/data/area.yaml", "file-at-plugin-depth"),
    ("plugins/README.md", "stray-file"),
    ("plugins/core", "stray-file"),
    ("plugins/domain/README.md", "stray-file"),
    ("plugins/domain/data", "stray-file"),
    ("plugins/core/p/a\x00b", "control-char"),
    ("plugins/core/p/a\tb", "control-char"),
    ("plugins/core/p/a\nb", "control-char"),
    ("plugins/core/p/a\x7fb", "control-char"),
    ("plugins/core/p/a\x85b", "control-char"),
    ("plugins/core/p/" + "a" * 4100, "path-too-long"),
    ("plugins/core/p/a\\b", "backslash"),
    ("plugins/", "empty-segment"),
    ("plugins/core/p/", "empty-segment"),
    ("plugins/core//x", "empty-segment"),
    ("plugins//core/p/x", "empty-segment"),
    ("plugins/core/p/x/", "empty-segment"),
    ("plugins/core/../x", "dot-segment"),
    ("plugins/./core/p/x", "dot-segment"),
    ("plugins/core/p/./x", "dot-segment"),
    ("plugins/domain/data/../p/x", "dot-segment"),
)

# When a path fails two tests, the first of the documented order names the reason.
PRECEDENCE: Final[tuple[tuple[str, str], ...]] = (
    ("plugins/Core/a\x00b\\c//../x", "control-char"),
    ("plugins/Core/" + "a" * 4100 + "\\//..", "path-too-long"),
    ("plugins/Core/a\\b//../x", "backslash"),
    ("plugins/Core//../x", "empty-segment"),
    ("plugins/Core/../x", "dot-segment"),
    ("plugins/Core/x", "unknown-tier"),
)


@pytest.mark.parametrize(("path", "reason"), BAD_PATHS, ids=[path[:60] for path, _ in BAD_PATHS])
def test_the_named_bad_paths_and_their_reasons(path: str, reason: str) -> None:
    assert classify_path(path) == PathClass(PathKind.INVALID, None, None, None, None, reason)


@pytest.mark.parametrize(("path", "reason"), PRECEDENCE, ids=[reason for _, reason in PRECEDENCE])
def test_the_first_failing_test_names_the_reason(path: str, reason: str) -> None:
    assert classify_path(path).reason == reason


def test_every_reason_of_the_contract_is_in_the_module_and_in_the_table() -> None:
    assert INVALID_REASONS == REASONS_OF_C7
    assert len(set(INVALID_REASONS)) == len(INVALID_REASONS)
    assert {reason for _, reason in BAD_PATHS} == set(REASONS_OF_C7)


def test_the_module_limits_are_the_spec_limits() -> None:
    assert layout.PLUGIN_NAME_MAX == 64
    assert layout.AREA_NAME_MAX == 40
    assert layout.MK_KEBAB.fullmatch("a-b-1") is not None
    assert layout.MK_KEBAB.fullmatch("A") is None


# --- the tier and area extraction table -----------------------------------------------------------

EXTRACTION: Final[tuple[tuple[str, PathClass], ...]] = (
    (
        "plugins/always-on/pr-tools/skills/review-pr/SKILL.md",
        PathClass(
            PathKind.PLUGIN_FILE,
            Tier.ALWAYS_ON,
            None,
            "pr-tools",
            "skills/review-pr/SKILL.md",
            None,
        ),
    ),
    (
        "plugins/core/a/b",
        PathClass(PathKind.PLUGIN_FILE, Tier.CORE, None, "a", "b", None),
    ),
    (
        "plugins/core/code-tools/.claude-plugin/plugin.json",
        PathClass(
            PathKind.PLUGIN_FILE, Tier.CORE, None, "code-tools", ".claude-plugin/plugin.json", None
        ),
    ),
    (
        "plugins/domain/data/data-analyst/skills/run-query/scripts/run.sh",
        PathClass(
            PathKind.PLUGIN_FILE,
            Tier.DOMAIN,
            "data",
            "data-analyst",
            "skills/run-query/scripts/run.sh",
            None,
        ),
    ),
    (
        "plugins/domain/data/AREA.yaml-x/a",
        PathClass(PathKind.INVALID, None, None, None, None, "bad-plugin-name"),
    ),
    (
        "plugins/domain/data/AREA.yaml",
        PathClass(PathKind.AREA_FILE, Tier.DOMAIN, "data", None, None, None),
    ),
    (
        "plugins/domain/a/AREA.yaml",
        PathClass(PathKind.AREA_FILE, Tier.DOMAIN, "a", None, None, None),
    ),
    (
        "plugins/domain/data/p/AREA.yaml",
        PathClass(PathKind.PLUGIN_FILE, Tier.DOMAIN, "data", "p", "AREA.yaml", None),
    ),
    (
        "plugins/core/p/AREA.yaml",
        PathClass(PathKind.PLUGIN_FILE, Tier.CORE, None, "p", "AREA.yaml", None),
    ),
)

OUTSIDE_PATHS: Final = (
    "",
    "README.md",
    "plugins",
    "plugin/core/p/x",
    "pluginsx/core/p/x",
    "Plugins/core/p/x",
    "src/plugins/core/p/x",
    ".github/CODEOWNERS",
    "yakiire.market.yaml",
    "retired.yaml",
    "signals/data-analyst-pass.json",
    "/plugins/core/p/x",
    "plugins\\core\\p\\x",
)


@pytest.mark.parametrize(("path", "expected"), EXTRACTION, ids=[path for path, _ in EXTRACTION])
def test_tier_and_area_extraction(path: str, expected: PathClass) -> None:
    assert classify_path(path) == expected


@pytest.mark.parametrize("path", OUTSIDE_PATHS)
def test_a_path_outside_plugins_is_outside_with_no_reason(path: str) -> None:
    assert classify_path(path) == PathClass(PathKind.OUTSIDE, None, None, None, None, None)


# --- the kebab limits -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "template",
    ("plugins/core/{}/x", "plugins/always-on/{}/x", "plugins/domain/data/{}/x"),
)
def test_the_plugin_name_limit_is_64(template: str) -> None:
    for length, valid in ((1, True), (63, True), (64, True), (65, False), (100, False)):
        found = classify_path(template.format("a" * length))
        assert (found.kind is PathKind.PLUGIN_FILE) is valid
        assert found.plugin == ("a" * length if valid else None)
        assert found.reason == (None if valid else "bad-plugin-name")


@pytest.mark.parametrize("tail", ("AREA.yaml", "p/x"))
def test_the_area_name_limit_is_40(tail: str) -> None:
    for length, valid in ((1, True), (39, True), (40, True), (41, False), (64, False)):
        found = classify_path(f"plugins/domain/{'a' * length}/{tail}")
        assert (found.kind is not PathKind.INVALID) is valid
        assert found.area == ("a" * length if valid else None)
        assert found.reason == (None if valid else "bad-area-name")


def test_a_path_of_exactly_4096_characters_is_valid_and_one_more_is_not() -> None:
    head = "plugins/core/p/"
    at_limit = head + "a" * (4096 - len(head))
    assert len(at_limit) == 4096
    assert classify_path(at_limit).kind is PathKind.PLUGIN_FILE
    assert classify_path(at_limit + "a").reason == "path-too-long"


def test_a_name_at_the_depth_of_a_plugin_is_a_file_and_not_a_plugin_file() -> None:
    for path in ("plugins/core/p", "plugins/always-on/p", "plugins/domain/data/p"):
        found = classify_path(path)
        assert found.kind is PathKind.INVALID
        assert found.reason == "file-at-plugin-depth"


# --- the properties -------------------------------------------------------------------------------

WILD_SEGMENTS: Final = st.one_of(
    st.sampled_from(
        (
            "core",
            "always-on",
            "domain",
            "data",
            "AREA.yaml",
            "pr-tools",
            "Foo",
            "misc",
            "",
            ".",
            "..",
            "a\\b",
            "a\x00b",
            "skills",
            "SKILL.md",
        )
    ),
    st.text(alphabet="ab-0_A.", min_size=0, max_size=70),
)
CLEAN_SEGMENTS: Final = st.one_of(
    st.sampled_from(("core", "always-on", "domain", "data", "AREA.yaml", "pr-tools", "x", "Foo")),
    st.text(alphabet="ab-0", min_size=1, max_size=70),
)
BOUNDED: Final = settings(max_examples=60, deadline=None, derandomize=True, database=None)


@given(segments=st.lists(WILD_SEGMENTS, min_size=0, max_size=6))
@BOUNDED
def test_every_plugins_path_has_exactly_one_class(segments: list[str]) -> None:
    found = classify_path("plugins/" + "/".join(segments))
    assert found.kind in (PathKind.PLUGIN_FILE, PathKind.AREA_FILE, PathKind.INVALID)
    assert (found.reason is not None) is (found.kind is PathKind.INVALID)
    if found.reason is not None:
        assert found.reason in INVALID_REASONS
        assert (found.tier, found.area, found.plugin, found.rest) == (None, None, None, None)
    if found.kind is PathKind.PLUGIN_FILE:
        assert found.tier is not None
        assert found.plugin is not None
        assert found.rest is not None
        assert (found.area is not None) is (found.tier is Tier.DOMAIN)
    if found.kind is PathKind.AREA_FILE:
        assert found.tier is Tier.DOMAIN
        assert found.area is not None
        assert found.plugin is None
        assert found.rest is None


@given(text=st.text(max_size=300))
@BOUNDED
def test_classify_path_is_total_on_any_text(text: str) -> None:
    for candidate in (text, "plugins/" + text, "plugins/core/p/" + text, "plugins/domain/" + text):
        found = classify_path(candidate)
        assert isinstance(found, PathClass)
        assert found.kind in PathKind
    assert classify_path("plugins/core/p/\x00").reason == "control-char"
    assert classify_path("\x00").kind is PathKind.OUTSIDE


@given(segments=st.lists(CLEAN_SEGMENTS, min_size=1, max_size=6))
@BOUNDED
def test_the_class_agrees_with_the_three_patterns_of_the_spec(segments: list[str]) -> None:
    path = "plugins/" + "/".join(segments)
    found = classify_path(path)
    flat = MK_SPEC_FLAT.fullmatch(path)
    domain = MK_SPEC_DOMAIN.fullmatch(path)
    area = MK_SPEC_AREA.fullmatch(path)
    wants_flat = flat is not None and len(flat.group("p")) <= 64
    wants_domain = (
        domain is not None and len(domain.group("a")) <= 40 and len(domain.group("p")) <= 64
    )
    wants_area = area is not None and len(area.group("a")) <= 40
    assert (found.kind is PathKind.PLUGIN_FILE) is (wants_flat or wants_domain)
    assert (found.kind is PathKind.AREA_FILE) is wants_area
    assert (found.kind is PathKind.INVALID) is not (wants_flat or wants_domain or wants_area)
    if found.kind is PathKind.PLUGIN_FILE:
        assert found.tier is not None
        assert found.plugin is not None
        assert found.rest is not None
        folders = [found.tier.value, *([found.area] if found.area is not None else [])]
        assert path == "/".join(["plugins", *folders, found.plugin, found.rest])
    if found.kind is PathKind.AREA_FILE:
        assert found.area is not None
        assert path == f"plugins/domain/{found.area}/AREA.yaml"


# --- scan_layout ----------------------------------------------------------------------------------


def make_file(root: Path, rel: str, text: str = "x\n") -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def issue(kind: str, path: str, detail: str = "") -> DiscoveryIssue:
    return DiscoveryIssue(kind, path, detail)


def test_the_fixture_market_min_has_no_layout_issue() -> None:
    assert MIN_FIXTURE.is_dir()
    assert scan_layout(MIN_FIXTURE) == ()


def test_a_root_without_plugins_has_no_issue(tmp_path: Path) -> None:
    assert scan_layout(tmp_path) == ()
    assert scan_layout(tmp_path / "does-not-exist") == ()


def test_a_plugins_entry_that_is_a_file_is_not_walked(tmp_path: Path) -> None:
    make_file(tmp_path, "plugins")
    assert scan_layout(tmp_path) == ()


def test_a_clean_tree_has_no_issue(tmp_path: Path) -> None:
    make_file(tmp_path, "plugins/core/p/README.md")
    make_file(tmp_path, "plugins/always-on/q/skills/s/SKILL.md")
    make_file(tmp_path, "plugins/domain/data/AREA.yaml")
    make_file(tmp_path, "plugins/domain/data/d/README.md")
    (tmp_path / "plugins" / "core" / "empty-dir").mkdir()
    assert scan_layout(tmp_path) == ()


def test_a_stray_file_is_found(tmp_path: Path) -> None:
    make_file(tmp_path, "plugins/core/p/README.md")
    make_file(tmp_path, "plugins/README.md")
    make_file(tmp_path, "plugins/core/NOTES.md")
    assert scan_layout(tmp_path) == (
        issue("layout-invalid", "plugins/README.md", "stray-file"),
        issue("layout-invalid", "plugins/core/NOTES.md", "file-at-plugin-depth"),
    )


def test_an_area_without_area_yaml_is_found(tmp_path: Path) -> None:
    make_file(tmp_path, "plugins/domain/data/d/README.md")
    make_file(tmp_path, "plugins/domain/infra/AREA.yaml")
    make_file(tmp_path, "plugins/domain/infra/i/README.md")
    assert scan_layout(tmp_path) == (issue("area-missing", "plugins/domain/data"),)


def test_a_folder_named_area_yaml_is_not_the_area_file(tmp_path: Path) -> None:
    (tmp_path / "plugins" / "domain" / "data" / "AREA.yaml").mkdir(parents=True)
    assert scan_layout(tmp_path) == (issue("area-missing", "plugins/domain/data"),)


def test_a_stray_entry_of_the_domain_folder_is_not_an_area(tmp_path: Path) -> None:
    make_file(tmp_path, "plugins/domain/NOTES.md")
    assert scan_layout(tmp_path) == (
        issue("layout-invalid", "plugins/domain/NOTES.md", "stray-file"),
    )


def test_a_link_is_reported_and_never_followed(tmp_path: Path) -> None:
    make_file(tmp_path, "plugins/core/p/README.md")
    target = tmp_path / "outside-target"
    make_file(target, "plugins-like/STRAY.md")
    (tmp_path / "plugins" / "core" / "p" / "dir-link").symlink_to(target, target_is_directory=True)
    (tmp_path / "plugins" / "core" / "p" / "file-link").symlink_to(target / "plugins-like/STRAY.md")
    (tmp_path / "plugins" / "core" / "p" / "dangling").symlink_to(tmp_path / "no-such-target")
    assert scan_layout(tmp_path) == (
        issue("symlink", "plugins/core/p/dangling"),
        issue("symlink", "plugins/core/p/dir-link"),
        issue("symlink", "plugins/core/p/file-link"),
    )


def test_a_link_at_a_depth_where_a_file_is_invalid_is_both(tmp_path: Path) -> None:
    make_file(tmp_path, "plugins/core/p/README.md")
    (tmp_path / "plugins" / "link-at-top").symlink_to(tmp_path / "plugins" / "core")
    (tmp_path / "plugins" / "core" / "plugin-link").symlink_to(tmp_path / "plugins" / "core" / "p")
    assert scan_layout(tmp_path) == (
        issue("layout-invalid", "plugins/core/plugin-link", "file-at-plugin-depth"),
        issue("symlink", "plugins/core/plugin-link"),
        issue("layout-invalid", "plugins/link-at-top", "stray-file"),
        issue("symlink", "plugins/link-at-top"),
    )


def test_a_link_for_plugins_itself_is_reported_and_not_followed(tmp_path: Path) -> None:
    make_file(tmp_path, "real/core/p/README.md")
    make_file(tmp_path, "real/STRAY.md")
    (tmp_path / "plugins").symlink_to(tmp_path / "real", target_is_directory=True)
    assert scan_layout(tmp_path) == (issue("symlink", "plugins"),)


def test_a_link_for_an_area_file_counts_as_present_but_is_reported(tmp_path: Path) -> None:
    make_file(tmp_path, "plugins/domain/data/d/README.md")
    make_file(tmp_path, "elsewhere/AREA.yaml")
    (tmp_path / "plugins" / "domain" / "data" / "AREA.yaml").symlink_to(
        tmp_path / "elsewhere" / "AREA.yaml"
    )
    assert scan_layout(tmp_path) == (issue("symlink", "plugins/domain/data/AREA.yaml"),)


def test_a_special_file_is_reported(tmp_path: Path) -> None:
    make_file(tmp_path, "plugins/core/p/README.md")
    os.mkfifo(tmp_path / "plugins" / "core" / "p" / "pipe")
    assert scan_layout(tmp_path) == (issue("special-file", "plugins/core/p/pipe"),)


def test_names_with_a_backslash_or_a_control_character_are_invalid(tmp_path: Path) -> None:
    make_file(tmp_path, "plugins/core/p/a\\b")
    make_file(tmp_path, "plugins/core/p/tab\there")
    assert scan_layout(tmp_path) == (
        issue("layout-invalid", "plugins/core/p/a\\b", "backslash"),
        issue("layout-invalid", "plugins/core/p/tab\there", "control-char"),
    )


def test_a_bad_folder_name_is_reported_through_each_file_inside(tmp_path: Path) -> None:
    make_file(tmp_path, "plugins/misc/p/README.md")
    make_file(tmp_path, "plugins/core/Foo/README.md")
    make_file(tmp_path, "plugins/domain/Data/AREA.yaml")
    assert scan_layout(tmp_path) == (
        issue("layout-invalid", "plugins/core/Foo/README.md", "bad-plugin-name"),
        issue("layout-invalid", "plugins/domain/Data/AREA.yaml", "bad-area-name"),
        issue("layout-invalid", "plugins/misc/p/README.md", "unknown-tier"),
    )


def test_the_issues_come_back_sorted_whatever_order_they_were_made_in(tmp_path: Path) -> None:
    for name in ("z.md", "m.md", "a.md"):
        make_file(tmp_path, f"plugins/{name}")
    make_file(tmp_path, "plugins/domain/zeta/p/README.md")
    make_file(tmp_path, "plugins/domain/alpha/p/README.md")
    found = scan_layout(tmp_path)
    keys = [(item.path, item.kind, item.detail) for item in found]
    assert keys == sorted(keys)
    assert [item.path for item in found] == [
        "plugins/a.md",
        "plugins/domain/alpha",
        "plugins/domain/zeta",
        "plugins/m.md",
        "plugins/z.md",
    ]
    assert scan_layout(tmp_path) == found


def test_no_file_is_opened_so_an_unreadable_file_is_no_issue(tmp_path: Path) -> None:
    make_file(tmp_path, "plugins/core/p/secret.txt")
    path = tmp_path / "plugins" / "core" / "p" / "secret.txt"
    path.chmod(0)
    try:
        assert stat.S_IMODE(path.stat().st_mode) == 0
        assert scan_layout(tmp_path) == ()
    finally:
        path.chmod(0o644)


def test_a_folder_that_cannot_be_listed_raises_a_layout_error_without_the_system_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_file(tmp_path, "plugins/core/p/README.md")

    def refuse(path: object) -> NoReturn:
        raise PermissionError(13, "SYSTEM-TEXT-8c1f", str(path))

    with monkeypatch.context() as patched:
        patched.setattr(os, "scandir", refuse)
        with pytest.raises(LayoutError) as caught:
            scan_layout(tmp_path)
    assert "plugins" in str(caught.value)
    assert "SYSTEM-TEXT-8c1f" not in str(caught.value)
    assert str(tmp_path) not in str(caught.value)
    assert caught.value.exit_code == 2
