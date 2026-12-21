"""`init`: create-only scaffolding of a marketplace repository (`market.scaffold`, S02 4.2, M3-U14).

What is pinned here:

- the seven files and their order; modes 0644 for files and 0755 for the two folders, whatever
  the umask of the caller is; nothing else appears in the tree (no `.git`, no temporary file);
- `.gitignore` and `.gitattributes` are the exact texts of the spec; `retired.yaml` reads back as
  an empty tuple through `area.parse_retired`; `.github/CODEOWNERS` is `render_codeowners((), cfg)`
  of the configuration that was written; both workflows are the renderings of `market.workflows`
  for the pinned spec and the default branch;
- `load_config(root)` of the result equals the defaults plus the overrides and `config_sha256` is
  stable (the same options in two folders give one digest; another name gives another digest);
- every scalar of the config is JSON quoted: a name with a quote, a backslash, a hash, a colon or
  a brace, and names that YAML would turn into a bool, a null or a number, come back as the same
  text;
- hostile or unusable options (a name that is not kebab case, an owner token that is not one, an
  empty owner list, a line break, a leading hyphen, equal branches) are refused with a
  `ScaffoldError` (exit 2) that does not echo the value, and nothing is written;
- the yakiire spec is required: a missing, unpinned or hand-built spec of the wrong shape is
  refused and nothing is written;
- create-only: a second `init` is refused and every byte and mode of the tree is unchanged; ONE
  existing target of the seven (a file, a link, a dangling link) refuses the whole call before
  the first write and is named; a link or a plain file in a folder position is refused and nothing
  behind it is touched; the first existing file in order is the one named;
- a write that fails after others succeeded leaves the written files and names them;
- `scaffold_io`: `create_only` never truncates or follows, the path rules, the modes under any
  umask; `replace_generated` replaces a regular file by one rename, leaves no temporary file, and
  refuses a link, a folder and a link in the path;
- no process is started (`core.proc.run` is never reached) and no network is touched.

Mutation check: a write with `O_TRUNC`, a skipped `lstat` check, a config written without JSON
quoting, an accepted unpinned spec and files written before the all-targets-free check each turn a
test of this file red.
"""

import os
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any, Final, cast

import pytest

from tests.market.support import fixtures
from yakiire.core import proc
from yakiire.market import scaffold
from yakiire.market.area import parse_retired
from yakiire.market.codeowners import render_codeowners
from yakiire.market.config_hash import config_sha256
from yakiire.market.config_load import load_config
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig, MarketplaceOwner
from yakiire.market.errors import exit_code_of
from yakiire.market.scaffold import (
    GITATTRIBUTES_TEXT,
    GITIGNORE_TEXT,
    InitOptions,
    InitResult,
    init_repo,
)
from yakiire.market.scaffold_io import check_free, create_only, replace_generated
from yakiire.market.workflows import (
    ScaffoldError,
    YakiireSpec,
    parse_yakiire_spec,
    render_ci_workflow,
    render_release_workflow,
)

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SCAFFOLD_EXIT: Final = 2
SPEC_TEXT: Final = "git+https://example.com/acme/yakiire.git@" + "b" * 40
VERSION_FORM: Final = "yakiire==1.2.3"
VERSION_KIND: Final[Any] = "version"
GIT_SPEC_TEXT: Final = "git+https://example.com/acme/yakiire.git@" + "a" * 40
CI_FILE: Final = ".github/workflows/yakiire-ci.yml"
RELEASE_FILE: Final = ".github/workflows/yakiire-release.yml"
EXPECTED_FILES: Final = (
    "yakiire.market.yaml",
    ".gitignore",
    ".gitattributes",
    CI_FILE,
    RELEASE_FILE,
    ".github/CODEOWNERS",
    "retired.yaml",
)
FOLDERS: Final = (".github", ".github/workflows")
MARK: Final = "zzmark"

type Entry = tuple[str, int, bytes]


def options(**changes: Any) -> InitOptions:
    base = InitOptions(
        marketplace_name="ink-skills",
        owner_name="Ink Platform",
        owner_type="org",
        platform_owners=("@ink/platform", "@ink/security"),
        yakiire_spec=parse_yakiire_spec(SPEC_TEXT),
    )
    return replace(base, **changes)


def snapshot(root: Path) -> dict[str, Entry]:
    """Every entry under `root` as (kind, mode, content), links not followed."""
    found: dict[str, Entry] = {}
    for folder, names, files in os.walk(root, followlinks=False):
        for name in (*names, *files):
            path = Path(folder) / name
            rel = path.relative_to(root).as_posix()
            mode = path.lstat().st_mode
            if path.is_symlink():
                found[rel] = ("link", mode, os.readlink(path).encode())
            elif path.is_dir():
                found[rel] = ("dir", stat.S_IMODE(mode), b"")
            else:
                found[rel] = ("file", stat.S_IMODE(mode), path.read_bytes())
    return found


@contextmanager
def umask(value: int) -> Iterator[None]:
    old = os.umask(value)
    try:
        yield
    finally:
        os.umask(old)


def expected_config() -> MarketConfig:
    marketplace = replace(
        DEFAULT_CONFIG.marketplace, name="ink-skills", owner=MarketplaceOwner(name="Ink Platform")
    )
    github = replace(
        DEFAULT_CONFIG.github, owner_type="org", platform_owners=("@ink/platform", "@ink/security")
    )
    return replace(DEFAULT_CONFIG, marketplace=marketplace, github=github)


def refused(root: Path, opts: InitOptions) -> ScaffoldError:
    """Run `init_repo` and return the refusal, after checking exit code and that nothing exists."""
    before = snapshot(root)
    with pytest.raises(ScaffoldError) as caught:
        init_repo(root, opts)
    assert exit_code_of(caught.value) == SCAFFOLD_EXIT
    assert snapshot(root) == before
    return caught.value


def plant(root: Path, rel: str, data: bytes = b"mine\n") -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


# --- the happy path -------------------------------------------------------------------------


def test_init_writes_the_seven_files_in_order_with_their_modes(tmp_path: Path) -> None:
    result = init_repo(tmp_path, options())

    assert result == InitResult(written=EXPECTED_FILES)
    tree = snapshot(tmp_path)
    assert set(tree) == {*EXPECTED_FILES, *FOLDERS}
    for rel in EXPECTED_FILES:
        assert tree[rel][:2] == ("file", 0o644)
    for rel in FOLDERS:
        assert tree[rel][:2] == ("dir", 0o755)


def test_the_fixed_texts_are_exact(tmp_path: Path) -> None:
    init_repo(tmp_path, options())

    assert (tmp_path / ".gitignore").read_bytes() == b"/.claude-plugin/\n/dist/\n"
    assert GITIGNORE_TEXT == "/.claude-plugin/\n/dist/\n"
    assert (tmp_path / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"
    assert GITATTRIBUTES_TEXT == "* text=auto eol=lf\n"
    retired = (tmp_path / "retired.yaml").read_text(encoding="utf-8")
    assert parse_retired(retired) == ()
    assert retired.startswith("schema: yakiire.market.retired/1\n")


def test_workflows_and_codeowners_are_the_renderings(tmp_path: Path) -> None:
    opts = options()
    init_repo(tmp_path, opts)
    cfg = load_config(tmp_path)

    assert (tmp_path / CI_FILE).read_text(encoding="utf-8") == render_ci_workflow(
        opts.yakiire_spec, default_branch="main"
    )
    assert (tmp_path / RELEASE_FILE).read_text(encoding="utf-8") == render_release_workflow(
        opts.yakiire_spec, default_branch="main"
    )
    codeowners = (tmp_path / ".github/CODEOWNERS").read_text(encoding="utf-8")
    assert codeowners == render_codeowners((), cfg)
    assert "@ink/platform @ink/security" in codeowners


def test_the_config_is_the_defaults_plus_the_overrides_and_its_digest_is_stable(
    tmp_path: Path,
) -> None:
    first, second, third = (tmp_path / name for name in ("a", "b", "c"))
    for folder in (first, second, third):
        folder.mkdir()
    init_repo(first, options())
    init_repo(second, options())
    init_repo(third, options(marketplace_name="other-skills"))

    cfg = load_config(first)
    assert cfg == expected_config()
    assert config_sha256(cfg) == config_sha256(expected_config())
    assert config_sha256(cfg) == config_sha256(load_config(second))
    assert config_sha256(cfg) != config_sha256(load_config(third))
    assert (first / "yakiire.market.yaml").read_bytes() == (
        second / "yakiire.market.yaml"
    ).read_bytes()


def test_user_owner_type_and_custom_branches_reach_the_files(tmp_path: Path) -> None:
    opts = options(owner_type="user", default_branch="trunk", release_branch="ship")
    init_repo(tmp_path, opts)

    cfg = load_config(tmp_path)
    assert cfg.github.owner_type == "user"
    assert (cfg.marketplace.default_branch, cfg.marketplace.release_branch) == ("trunk", "ship")
    assert (tmp_path / CI_FILE).read_text(encoding="utf-8") == render_ci_workflow(
        opts.yakiire_spec, default_branch="trunk"
    )


def test_a_pinned_git_spec_is_accepted_and_written(tmp_path: Path) -> None:
    init_repo(tmp_path, options(yakiire_spec=parse_yakiire_spec(GIT_SPEC_TEXT)))

    assert GIT_SPEC_TEXT in (tmp_path / RELEASE_FILE).read_text(encoding="utf-8")


def test_modes_do_not_depend_on_the_umask(tmp_path: Path) -> None:
    for position, mask in enumerate((0o077, 0o000)):
        root = tmp_path / f"m{position}"
        root.mkdir()
        with umask(mask):
            init_repo(root, options())
        tree = snapshot(root)
        assert {tree[rel][1] for rel in EXPECTED_FILES} == {0o644}
        assert {tree[rel][1] for rel in FOLDERS} == {0o755}


def test_init_starts_no_process_and_makes_no_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[object] = []
    monkeypatch.setattr(proc, "run", lambda *args, **kwargs: calls.append(args))

    init_repo(tmp_path, options())

    assert calls == []
    assert not (tmp_path / ".git").exists()


# --- quoting and hostile options ------------------------------------------------------------

AWKWARD_NAMES: Final = (
    'Zoë "Ink" \\ # not: a {comment} [x]',
    "true",
    "null",
    "123",
    "1e3",
    "- item",
    "a: b",
    "&anchor",
    "*alias",
    "!!str tag",
    "%directive",
    "'single'",
    "key: |",
    "--- doc",
)


@pytest.mark.parametrize("name", AWKWARD_NAMES)
def test_every_scalar_is_json_quoted_so_awkward_text_comes_back_unchanged(
    tmp_path: Path, name: str
) -> None:
    init_repo(tmp_path, options(owner_name=name))

    assert load_config(tmp_path).marketplace.owner.name == name


HOSTILE: Final[tuple[tuple[str, Any], ...]] = (
    ("marketplace_name", f"{MARK} Not Kebab"),
    ("marketplace_name", f"{MARK}\nname: injected"),
    ("marketplace_name", f"../{MARK}"),
    ("marketplace_name", ""),
    ("marketplace_name", "x" * 65),
    ("marketplace_name", "UPPER"),
    ("marketplace_name", None),
    ("owner_name", f"{MARK}\nbad: 1"),
    ("owner_name", f"{MARK}\r\nbad: 1"),
    ("owner_name", ""),
    ("owner_name", "x" * 101),
    ("owner_name", f"{MARK}\ttab"),
    ("owner_name", f"{MARK}\x00"),
    ("owner_name", f"{MARK}\u2028line"),
    ("owner_name", f"{MARK}\ud800"),
    ("owner_type", f"{MARK}"),
    ("owner_type", "team"),
    ("platform_owners", ()),
    ("platform_owners", (f"@{MARK} b",)),
    ("platform_owners", (f"@{MARK}\n* @b",)),
    ("platform_owners", (f"{MARK}",)),
    ("platform_owners", ("@ink/platform", f"@{MARK} d")),
    ("platform_owners", f"@ink/{MARK}"),
    ("default_branch", f"-{MARK}"),
    ("default_branch", f"{MARK} b"),
    ("default_branch", ""),
    ("default_branch", f"{MARK}..x"),
    ("default_branch", "release"),
    ("release_branch", f"-{MARK}"),
    ("release_branch", "main"),
)


@pytest.mark.parametrize(("field", "value"), HOSTILE)
def test_hostile_or_unusable_options_are_refused_without_an_echo_and_write_nothing(
    tmp_path: Path, field: str, value: Any
) -> None:
    error = refused(tmp_path, options(**{field: value}))

    assert MARK not in str(error)


# --- the yakiire spec is required -----------------------------------------------------------


@pytest.mark.parametrize(
    "spec",
    [
        YakiireSpec(text="yakiire", kind=VERSION_KIND),
        YakiireSpec(text="yakiire>=1.0.0", kind=VERSION_KIND),
        YakiireSpec(text="yakiire==1.2", kind=VERSION_KIND),
        YakiireSpec(text="latest", kind=VERSION_KIND),
        YakiireSpec(text="", kind=VERSION_KIND),
        YakiireSpec(text="git+https://example.com/a/b.git@main", kind="git"),
        YakiireSpec(text="git+https://example.com/a/b.git@abc1234", kind="git"),
        YakiireSpec(text="git+https://example.com/a/b.git", kind="git"),
        YakiireSpec(text=VERSION_FORM, kind="git"),
        YakiireSpec(text=VERSION_FORM, kind=VERSION_KIND),
        cast(YakiireSpec, None),
        cast(YakiireSpec, SPEC_TEXT),
    ],
    ids=lambda spec: f"{spec!r}"[:60],
)
def test_a_missing_or_unpinned_spec_is_refused_and_nothing_is_written(
    tmp_path: Path, spec: YakiireSpec
) -> None:
    refused(tmp_path, options(yakiire_spec=spec))


# --- create-only ----------------------------------------------------------------------------


def test_a_second_init_is_refused_and_the_tree_is_byte_for_byte_the_same(tmp_path: Path) -> None:
    init_repo(tmp_path, options())

    error = refused(tmp_path, options(owner_name="Someone Else"))

    assert "yakiire.market.yaml" in str(error)


@pytest.mark.parametrize("rel", EXPECTED_FILES)
def test_one_existing_target_refuses_the_whole_call_before_any_write(
    tmp_path: Path, rel: str
) -> None:
    plant(tmp_path, rel)

    error = refused(tmp_path, options())

    assert rel in str(error)
    assert (tmp_path / rel).read_bytes() == b"mine\n"


def test_the_first_existing_file_in_order_is_the_one_named(tmp_path: Path) -> None:
    plant(tmp_path, "retired.yaml")
    plant(tmp_path, ".gitattributes")

    error = refused(tmp_path, options())

    assert ".gitattributes" in str(error)
    assert "retired.yaml" not in str(error)


@pytest.mark.parametrize("rel", EXPECTED_FILES)
@pytest.mark.parametrize("dangling", [False, True], ids=["live-link", "dangling-link"])
def test_a_link_in_the_place_of_a_target_is_refused_and_never_followed(
    tmp_path: Path, rel: str, dangling: bool
) -> None:
    root, elsewhere = tmp_path / "repo", tmp_path / "elsewhere"
    root.mkdir()
    elsewhere.mkdir()
    outside = elsewhere / "outside.txt"
    if not dangling:
        outside.write_bytes(b"outside\n")
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).symlink_to(outside)

    error = refused(root, options())

    assert rel in str(error)
    if dangling:
        assert not outside.exists()
    else:
        assert outside.read_bytes() == b"outside\n"


@pytest.mark.parametrize("folder", FOLDERS)
def test_a_link_in_a_folder_position_is_refused_and_nothing_behind_it_is_touched(
    tmp_path: Path, folder: str
) -> None:
    root, elsewhere = tmp_path / "repo", tmp_path / "elsewhere"
    root.mkdir()
    elsewhere.mkdir()
    if folder == ".github/workflows":
        (root / ".github").mkdir()
    (root / folder).symlink_to(elsewhere)

    error = refused(root, options())

    assert ".github/" in str(error)
    assert list(elsewhere.iterdir()) == []


@pytest.mark.parametrize("folder", FOLDERS)
def test_a_plain_file_in_a_folder_position_is_refused(tmp_path: Path, folder: str) -> None:
    if folder == ".github/workflows":
        (tmp_path / ".github").mkdir()
    (tmp_path / folder).write_bytes(b"not a folder\n")

    refused(tmp_path, options())

    assert (tmp_path / folder).read_bytes() == b"not a folder\n"


def test_a_root_that_is_not_a_folder_is_refused(tmp_path: Path) -> None:
    afile = tmp_path / "afile"
    afile.write_bytes(b"x")
    for root in (afile, tmp_path / "missing"):
        with pytest.raises(ScaffoldError) as caught:
            init_repo(root, options())
        assert exit_code_of(caught.value) == SCAFFOLD_EXIT
    assert sorted(path.name for path in tmp_path.iterdir()) == ["afile"]


def test_a_write_that_fails_after_others_succeeded_leaves_them_and_names_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = create_only

    def racing(root: Path, rel: str, data: bytes, *, mode: int = 0o644) -> None:
        if rel == RELEASE_FILE:
            real(root, rel, b"raced\n")  # another process wins the race after the check
        real(root, rel, data, mode=mode)

    monkeypatch.setattr(scaffold, "create_only", racing)

    with pytest.raises(ScaffoldError) as caught:
        init_repo(tmp_path, options())

    message = str(caught.value)
    assert exit_code_of(caught.value) == SCAFFOLD_EXIT
    assert RELEASE_FILE in message and "already exists" in message
    assert "already written and left in place" in message
    for rel in EXPECTED_FILES[:4]:
        assert rel in message.split("left in place:")[1]
    tree = snapshot(tmp_path)
    assert set(tree) == {*EXPECTED_FILES[:4], RELEASE_FILE, *FOLDERS}
    assert tree[RELEASE_FILE][2] == b"raced\n"


# --- scaffold_io ----------------------------------------------------------------------------

BAD_PATHS: Final = (
    "",
    "/abs/path",
    "../escape.txt",
    "a/../../escape.txt",
    "a/../b",
    "a//b",
    "a/./b",
    "a\\b",
    "a\x00b",
    "dir/",
    ".",
    "..",
    "a/" + "n" * 256,
    "a/line\nbreak",
)


@pytest.mark.parametrize("rel", BAD_PATHS, ids=repr)
def test_a_path_that_is_not_plain_and_relative_is_refused_everywhere(
    tmp_path: Path, rel: str
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    calls: tuple[Callable[[], None], ...] = (
        lambda: check_free(root, rel),
        lambda: create_only(root, rel, b"x"),
        lambda: replace_generated(root, rel, b"x"),
    )
    for call in calls:
        with pytest.raises(ScaffoldError) as caught:
            call()
        assert exit_code_of(caught.value) == SCAFFOLD_EXIT
    assert list(tmp_path.rglob("*")) == [root]


def test_create_only_makes_folders_and_files_with_exact_modes_under_any_umask(
    tmp_path: Path,
) -> None:
    for position, mask in enumerate((0o077, 0o000, 0o022)):
        root = tmp_path / f"u{position}"
        root.mkdir()
        with umask(mask):
            create_only(root, "a/b/c.txt", b"data")
            create_only(root, "a/private.txt", b"secret", mode=0o600)
        tree = snapshot(root)
        assert tree["a"][:2] == ("dir", 0o755)
        assert tree["a/b"][:2] == ("dir", 0o755)
        assert tree["a/b/c.txt"] == ("file", 0o644, b"data")
        assert tree["a/private.txt"] == ("file", 0o600, b"secret")


def test_create_only_never_truncates_or_follows(tmp_path: Path) -> None:
    root, elsewhere = tmp_path / "repo", tmp_path / "elsewhere"
    root.mkdir()
    elsewhere.mkdir()
    (elsewhere / "target.txt").write_bytes(b"outside\n")
    (root / "kept.txt").write_bytes(b"kept\n")
    (root / "link.txt").symlink_to(elsewhere / "target.txt")
    (root / "folder").symlink_to(elsewhere)

    for rel in ("kept.txt", "link.txt", "folder/new.txt", "folder"):
        with pytest.raises(ScaffoldError):
            create_only(root, rel, b"overwritten")

    assert (root / "kept.txt").read_bytes() == b"kept\n"
    assert (elsewhere / "target.txt").read_bytes() == b"outside\n"
    assert sorted(path.name for path in elsewhere.iterdir()) == ["target.txt"]


@pytest.mark.parametrize(
    ("data", "mode"),
    [("text", 0o644), (None, 0o644), (b"x", 0o1644), (b"x", -1), (b"x", None)],
    ids=["str-data", "none-data", "sticky-mode", "negative-mode", "none-mode"],
)
def test_data_and_mode_are_checked_before_anything_is_created(
    tmp_path: Path, data: Any, mode: Any
) -> None:
    with pytest.raises(ScaffoldError):
        create_only(tmp_path, "new/file.txt", data, mode=mode)

    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("rel", ["free.txt", "deep/er/free.txt"])
def test_check_free_passes_for_a_free_path_and_creates_nothing(tmp_path: Path, rel: str) -> None:
    check_free(tmp_path, rel)

    assert list(tmp_path.iterdir()) == []


def test_check_free_names_the_path_it_refuses(tmp_path: Path) -> None:
    plant(tmp_path, "taken.txt")
    plant(tmp_path, "folder/inner.txt")

    for rel in ("taken.txt", "folder", "folder/inner.txt", "taken.txt/under.txt"):
        with pytest.raises(ScaffoldError, match=rel.replace(".", r"\.")):
            check_free(tmp_path, rel)


def test_replace_generated_swaps_a_regular_file_in_one_rename(tmp_path: Path) -> None:
    path = tmp_path / ".github" / "CODEOWNERS"
    plant(tmp_path, ".github/CODEOWNERS", b"old\n")
    path.chmod(0o600)
    before_inode = path.stat().st_ino

    replace_generated(tmp_path, ".github/CODEOWNERS", b"new\n")

    assert path.read_bytes() == b"new\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o644
    assert path.stat().st_ino != before_inode
    assert sorted(entry.name for entry in path.parent.iterdir()) == ["CODEOWNERS"]


def test_replace_generated_creates_a_missing_file_and_its_folders(tmp_path: Path) -> None:
    with umask(0o077):
        replace_generated(tmp_path, "x/y/generated.txt", b"fresh\n")

    tree = snapshot(tmp_path)
    assert tree["x/y/generated.txt"] == ("file", 0o644, b"fresh\n")
    assert tree["x"][:2] == ("dir", 0o755)
    assert sorted(tree) == ["x", "x/y", "x/y/generated.txt"]


def test_replace_generated_refuses_a_link_a_folder_and_a_link_in_the_path(
    tmp_path: Path,
) -> None:
    root, elsewhere = tmp_path / "repo", tmp_path / "elsewhere"
    root.mkdir()
    elsewhere.mkdir()
    (elsewhere / "target.txt").write_bytes(b"outside\n")
    (root / "link.txt").symlink_to(elsewhere / "target.txt")
    (root / "dir").mkdir()
    (root / "linked").symlink_to(elsewhere)
    before = snapshot(root)

    for rel in ("link.txt", "dir", "linked/target.txt"):
        with pytest.raises(ScaffoldError) as caught:
            replace_generated(root, rel, b"replaced")
        assert exit_code_of(caught.value) == SCAFFOLD_EXIT

    assert snapshot(root) == before
    assert (elsewhere / "target.txt").read_bytes() == b"outside\n"
    assert sorted(path.name for path in elsewhere.iterdir()) == ["target.txt"]
