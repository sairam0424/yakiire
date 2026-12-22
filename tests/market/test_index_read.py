"""`parse_index`, `bare_hash`, the release message helpers, `read_release_index` and M3 support.

What is pinned here:

- the golden `index.json` parses and is written back byte for byte, its values are the ones
  `json.loads` finds in the same file, and an index built by `build_index` or by `m3world` parses
  back to itself but for `owners`, which the file does not carry (the plugins are compared with
  `dataclasses.replace(plugin, owners=())`);
- every shape refusal of S02 4.2 (bare or malformed hash, unknown or missing key at every level,
  wrong schema, short commit, bad time, bool or float or negative integer, wrong list or flag
  type, tier order and tier name) and every raw refusal (duplicate key, `NaN`, bad UTF-8, not an
  object, not canonical) is an `IndexReadError` with exit code 2 whose text holds no content of
  the file;
- `bare_hash` strips at most one `sha256:`; `release_message` and `parse_release_message` are
  strict inverses of each other (exact regex, one line, one optional newline);
- `read_release_index` on a throwaway repository: the index of a commit, a missing file (the
  runner's `GitError`), a bad file (our `IndexReadError`) and the byte cap;
- the support of the later units: `m3env.clean_ambient` / `scrub`, `m3world.FakeIds` and
  `m3world.make_index`, including that the fixture pair equals the golden entries.

Mutation check, each turns the named tests red: a hash without its prefix accepted (the
bare-hash cases), the canonical comparison deleted (the spacing cases), `json.loads` instead of
`load_strict_object` (the duplicate-key and NaN cases), unknown top-level keys accepted (the
unknown-key cases), no 40-hex check (the commit cases), a 63-hex digest accepted by
`parse_release_message` (the message refusals).
"""

import hashlib
import json
import os
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market.support import fixtures, gitrepo, m3env, m3world
from tests.market.support.records import make_record, make_skill
from yakiire.market.area import AreaSpec
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.errors import GitError, exit_code_of
from yakiire.market.gitrunner import SubprocessGit
from yakiire.market.index import (
    TIER_NAMES,
    EvidenceRef,
    MarketIndex,
    build_index,
    index_sha256,
    index_to_bytes,
)
from yakiire.market.index_read import (
    INDEX_PATH,
    MARKETPLACE_PATH,
    MAX_INDEX_BYTES,
    IndexReadError,
    bare_hash,
    parse_index,
    parse_release_message,
    read_release_index,
    release_message,
)
from yakiire.market.models import Tier

no_network = fixtures.no_network
clean_git_env = m3env.clean_git_env
pytestmark = pytest.mark.usefixtures("no_network", "clean_git_env")

GOLDEN_BYTES: Final = (Path(__file__).parent / "goldens" / "index.json").read_bytes()
HEX: Final = "0123456789abcdef" * 4
COMMIT: Final = "0123456789abcdef0123456789abcdef01234567"
SECRET: Final = "hunter2-SECRET"
WHEN: Final = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
CROCKFORD: Final = frozenset("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
Edit = Callable[[dict[str, Any]], None]


def dump(document: Mapping[str, Any], **options: Any) -> bytes:
    settings: dict[str, Any] = {"indent": 2, "ensure_ascii": False, **options}
    return (json.dumps(document, **settings) + "\n").encode()


def edited(edit: Edit) -> bytes:
    """The golden document with one change, written the canonical way."""
    document: dict[str, Any] = json.loads(GOLDEN_BYTES)
    edit(document)
    return dump(document)


def put(*path: str | int, value: object) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        target: Any = document
        for step in path[:-1]:
            target = target[step]
        target[path[-1]] = value

    return edit


def drop(*path: str | int) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        target: Any = document
        for step in path[:-1]:
            target = target[step]
        del target[path[-1]]

    return edit


def without_owners(index: MarketIndex) -> MarketIndex:
    return replace(index, plugins=tuple(replace(plugin, owners=()) for plugin in index.plugins))


def built_index() -> MarketIndex:
    marketplace = replace(DEFAULT_CONFIG.marketplace, name="acme-skills")
    github = replace(DEFAULT_CONFIG.github, platform_owners=("@acme/platform",))
    cfg = replace(DEFAULT_CONFIG, marketplace=marketplace, github=github)
    domain_skill = make_skill(
        name="query",
        qualified="data-analyst:query",
        path="plugins/domain/data/data-analyst/skills/query",
    )
    domain = make_record(
        name="data-analyst",
        dir_name="data-analyst",
        version="0.3.0",
        tier=Tier.DOMAIN,
        area="data",
        path="plugins/domain/data/data-analyst",
        tag="data-analyst--v0.3.0",
        skills=(domain_skill,),
    )
    return build_index(
        (make_record(), domain),
        cfg,
        source_commit=COMMIT,
        generated_at="2026-12-20T00:00:00Z",
        evidence=(EvidenceRef("demo", "graduations/demo/1.0.0.json", "7" * 64),),
        areas=(
            AreaSpec(name="data", title="Data", reviewers=("@acme/data-team",), description=None),
        ),
    )


# --- the golden and the round trip ------------------------------------------------------------


def test_the_golden_index_parses_and_is_written_back_byte_for_byte() -> None:
    assert index_to_bytes(parse_index(GOLDEN_BYTES)) == GOLDEN_BYTES


def test_the_golden_values_are_the_ones_json_loads_finds_in_the_file() -> None:
    document = json.loads(GOLDEN_BYTES)
    index = parse_index(GOLDEN_BYTES)
    assert (index.schema, index.marketplace) == (document["schema"], document["marketplace"])
    assert (index.generated_at, index.source_commit) == (
        document["generated_at"],
        document["source_commit"],
    )
    assert tuple(index.tiers) == TIER_NAMES
    assert {tier: vars_of(stats) for tier, stats in index.tiers.items()} == document["tiers"]
    assert [plugin.name for plugin in index.plugins] == [p["name"] for p in document["plugins"]]
    assert [plugin.content_hash for plugin in index.plugins] == [
        p["content_hash"] for p in document["plugins"]
    ]
    assert [skill.content_hash for p in index.plugins for skill in p.skills] == [
        s["content_hash"] for p in document["plugins"] for s in p["skills"]
    ]
    assert [(r.plugin, r.path, r.evidence_sha256) for r in index.evidence] == [
        (e["plugin"], e["path"], e["evidence_sha256"]) for e in document["evidence"]
    ]
    assert all(plugin.owners == () for plugin in index.plugins)


def vars_of(stats: Any) -> dict[str, int]:
    return {
        "plugins": stats.plugins,
        "skills": stats.skills,
        "listing_chars": stats.listing_chars,
    }


def test_a_built_index_parses_back_to_itself_but_for_owners() -> None:
    index = built_index()
    raw = index_to_bytes(index)
    parsed = parse_index(raw)
    assert any(plugin.owners for plugin in index.plugins)
    assert parsed == without_owners(index)
    assert index_to_bytes(parsed) == raw
    assert index_sha256(parsed) == hashlib.sha256(raw).hexdigest()


def test_an_index_of_the_test_world_parses_back_to_itself_but_for_owners() -> None:
    evidence = (EvidenceRef("pr-tools", "graduations/pr-tools/1.0.0.json", "sha256:" + "a" * 64),)
    index = m3world.make_index(evidence=evidence)
    raw = index_to_bytes(index)
    assert parse_index(raw) == without_owners(index)


def test_the_fixture_pair_of_the_test_world_equals_the_golden_entries() -> None:
    parsed = {plugin.name: plugin for plugin in parse_index(GOLDEN_BYTES).plugins}
    for fixture in (m3world.pr_tools(), m3world.data_analyst()):
        assert replace(fixture, owners=()) == parsed[fixture.name]


# --- refusals of shape ------------------------------------------------------------------------

SHAPE_CASES: Final[list[tuple[str, Edit, str]]] = [
    ("bare plugin hash", put("plugins", 0, "content_hash", value="a" * 64), "content_hash"),
    (
        "bare skill hash",
        put("plugins", 0, "skills", 0, "content_hash", value="b" * 64),
        "content_hash",
    ),
    (
        "bare evidence hash",
        put("evidence", 0, "evidence_sha256", value="c" * 64),
        "evidence_sha256",
    ),
    (
        "upper-case hash",
        put("plugins", 0, "content_hash", value="sha256:" + "A" * 64),
        "content_hash",
    ),
    (
        "double prefix",
        put("plugins", 0, "content_hash", value="sha256:sha256:" + "a" * 64),
        "content_hash",
    ),
    ("short hash", put("plugins", 0, "content_hash", value="sha256:" + "a" * 63), "content_hash"),
    ("unknown top key", put("extra", value=1), "document must be an object"),
    ("unknown plugin key", put("plugins", 0, "extra", value=1), "plugin must be an object"),
    (
        "unknown skill key",
        put("plugins", 0, "skills", 0, "extra", value=1),
        "skill must be an object",
    ),
    ("unknown stats key", put("tiers", "core", "extra", value=1), "tier must be an object"),
    ("unknown evidence key", put("evidence", 0, "extra", value=1), "evidence entry must be"),
    ("missing top key", drop("evidence"), "document must be an object"),
    ("missing plugin key", drop("plugins", 0, "license"), "plugin must be an object"),
    ("missing skill key", drop("plugins", 0, "skills", 0, "lines"), "skill must be an object"),
    ("wrong schema", put("schema", value="yakiire.market.index/2"), "schema"),
    ("39 hex commit", put("source_commit", value="a" * 39), "source_commit"),
    ("41 hex commit", put("source_commit", value="a" * 41), "source_commit"),
    ("upper-case commit", put("source_commit", value="A" * 40), "source_commit"),
    ("time with a space", put("generated_at", value="2026-12-20 00:00:00"), "generated_at"),
    ("time without Z", put("generated_at", value="2026-12-20T00:00:00"), "generated_at"),
    ("impossible date", put("generated_at", value="2026-13-40T00:00:00Z"), "generated_at"),
    ("bool as integer", put("plugins", 0, "listing_chars", value=True), "listing_chars"),
    ("float as integer", put("plugins", 0, "listing_chars", value=5.0), "listing_chars"),
    ("negative integer", put("plugins", 0, "listing_chars", value=-1), "listing_chars"),
    ("string as integer", put("tiers", "core", "plugins", value="1"), "plugins"),
    ("string as list", put("plugins", 0, "maintainers", value="@alice"), "maintainers"),
    ("number in a text list", put("plugins", 0, "maintainers", value=["@a", 3]), "maintainers"),
    ("integer as flag", put("plugins", 0, "has_scripts", value=0), "has_scripts"),
    ("null name", put("plugins", 0, "name", value=None), "name"),
    ("number as text", put("plugins", 0, "version", value=1), "version"),
    ("unknown tier name", put("plugins", 0, "tier", value="gold"), "tier"),
    ("plugins not a list", put("plugins", value={}), "plugins"),
    ("plugin not an object", put("plugins", 0, value=[]), "plugin must be an object"),
    ("tiers not an object", put("tiers", value=[]), "tiers must hold"),
]


@pytest.mark.parametrize(
    ("edit", "match"),
    [(edit, match) for _, edit, match in SHAPE_CASES],
    ids=[name for name, _, _ in SHAPE_CASES],
)
def test_a_wrong_shape_is_an_index_read_error_with_exit_code_2(edit: Edit, match: str) -> None:
    with pytest.raises(IndexReadError, match=match) as caught:
        parse_index(edited(edit))
    assert exit_code_of(caught.value) == 2


def test_tiers_out_of_order_missing_or_extra_are_refused() -> None:
    tiers = json.loads(GOLDEN_BYTES)["tiers"]
    reordered = {name: tiers[name] for name in ("core", "always-on", "domain")}
    shorter = {name: tiers[name] for name in ("always-on", "core")}
    longer = {**tiers, "security": tiers["core"]}
    for wrong in (reordered, shorter, longer):
        with pytest.raises(IndexReadError, match="in that order"):
            parse_index(edited(put("tiers", value=wrong)))


# --- refusals of the raw text -----------------------------------------------------------------


def test_a_duplicate_key_is_refused() -> None:
    line = b'  "schema": "yakiire.market.index/1",\n'
    raw = GOLDEN_BYTES.replace(line, line + line, 1)
    assert raw != GOLDEN_BYTES
    with pytest.raises(IndexReadError, match="duplicate key"):
        parse_index(raw)


@pytest.mark.parametrize("number", [b"NaN", b"Infinity", b"-Infinity", b"1e999"])
def test_a_number_that_is_not_finite_is_refused(number: bytes) -> None:
    raw = GOLDEN_BYTES.replace(b'"lines": 5', b'"lines": ' + number, 1)
    assert raw != GOLDEN_BYTES
    with pytest.raises(IndexReadError, match="not finite"):
        parse_index(raw)


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        (b"\xff\xfe{}", "UTF-8"),
        (b"", "not valid JSON"),
        (b"{", "not valid JSON"),
        (b"[]\n", "not a JSON object"),
        (b'"text"\n', "not a JSON object"),
        (b"null\n", "not a JSON object"),
        (b"[" * 100_000, "nested too deeply"),
    ],
)
def test_text_that_is_not_one_json_object_is_refused(raw: bytes, match: str) -> None:
    with pytest.raises(IndexReadError, match=match):
        parse_index(raw)


NOT_CANONICAL: Final[dict[str, bytes]] = {
    "indent 4": dump(json.loads(GOLDEN_BYTES), indent=4),
    "compact": dump(json.loads(GOLDEN_BYTES), indent=None, separators=(",", ":")),
    "no final newline": GOLDEN_BYTES.rstrip(b"\n"),
    "two final newlines": GOLDEN_BYTES + b"\n",
    "CRLF": GOLDEN_BYTES.replace(b"\n", b"\r\n"),
    "keys sorted": dump(json.loads(GOLDEN_BYTES), sort_keys=True),
    "ASCII escapes": dump(json.loads(GOLDEN_BYTES), ensure_ascii=True).replace(
        b"Pull request helpers", b"Pull request h\\u0065lpers"
    ),
}


@pytest.mark.parametrize("raw", NOT_CANONICAL.values(), ids=NOT_CANONICAL.keys())
def test_bytes_the_writer_would_not_produce_are_refused_as_not_canonical(raw: bytes) -> None:
    assert raw != GOLDEN_BYTES
    with pytest.raises(IndexReadError, match="not canonical"):
        parse_index(raw)


def test_a_lone_surrogate_cannot_be_written_back_and_is_refused() -> None:
    raw = edited(put("marketplace", value="x")).replace(b'"x"', b'"\\ud800"', 1)
    with pytest.raises(IndexReadError):
        parse_index(raw)


def test_no_message_holds_content_of_the_file() -> None:
    documents = [
        edited(put("plugins", 0, SECRET, value=SECRET)),
        edited(put("plugins", 0, "content_hash", value="sha256:" + SECRET)),
        edited(put("generated_at", value=SECRET)),
        edited(put("schema", value=SECRET)),
        edited(put("plugins", 0, "tier", value=SECRET)),
        edited(put("tiers", value={SECRET: 1})),
        (f'{{"{SECRET}": 1, "{SECRET}": 2}}\n').encode(),
        (f'{{"{SECRET}": NaN}}\n').encode(),
        SECRET.encode(),
    ]
    for raw in documents:
        with pytest.raises(IndexReadError) as caught:
            parse_index(raw)
        assert SECRET not in str(caught.value)
        assert exit_code_of(caught.value) == 2


# --- bare_hash and the release message --------------------------------------------------------


def test_bare_hash_accepts_the_bare_and_the_prefixed_form() -> None:
    assert bare_hash(HEX) == HEX
    assert bare_hash("sha256:" + HEX) == HEX


@pytest.mark.parametrize(
    "text",
    [
        "",
        "sha256:",
        "sha256:sha256:" + HEX,
        HEX.upper(),
        "sha256:" + HEX.upper(),
        "SHA256:" + HEX,
        "sha512:" + HEX,
        HEX[:63],
        HEX + "0",
        "g" * 64,
        " " + HEX,
        HEX + "\n",
    ],
)
def test_bare_hash_refuses_anything_else(text: str) -> None:
    with pytest.raises(IndexReadError):
        bare_hash(text)


def test_the_release_message_has_the_exact_text() -> None:
    assert release_message(COMMIT, HEX) == f"release {COMMIT} index {HEX}"
    assert release_message(COMMIT, HEX) == (
        "release 0123456789abcdef0123456789abcdef01234567 index "
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )


@pytest.mark.parametrize("suffix", ["", "\n"])
def test_parse_release_message_is_the_inverse_of_release_message(suffix: str) -> None:
    assert parse_release_message(release_message(COMMIT, HEX) + suffix) == (COMMIT, HEX)


def test_the_message_of_a_real_index_names_its_commit_and_its_bare_digest() -> None:
    index = parse_index(GOLDEN_BYTES)
    message = release_message(index.source_commit, index_sha256(index))
    assert parse_release_message(message) == (index.source_commit, index_sha256(index))


GOOD: Final = f"release {COMMIT} index {HEX}"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "\n",
        GOOD + "\n\n",
        GOOD + "\r\n",
        GOOD + " extra",
        GOOD + "\nbody",
        " " + GOOD,
        GOOD.replace("release", "Release"),
        GOOD.replace(" index ", "  index "),
        GOOD.replace(" index ", " index sha256:"),
        f"release {COMMIT[:39]} index {HEX}",
        f"release {COMMIT}0 index {HEX}",
        f"release {COMMIT.upper()} index {HEX}",
        f"release {COMMIT} index {HEX[:63]}",
        f"release {COMMIT} index {HEX}0",
        f"release {COMMIT} index {HEX.upper()}",
    ],
)
def test_parse_release_message_refuses_anything_that_is_not_exactly_the_form(text: str) -> None:
    with pytest.raises(IndexReadError):
        parse_release_message(text)


@pytest.mark.parametrize(
    ("commit", "digest"),
    [
        (COMMIT[:39], HEX),
        (COMMIT + "0", HEX),
        (COMMIT.upper(), HEX),
        (COMMIT, HEX[:63]),
        (COMMIT, "sha256:" + HEX),
        (COMMIT, HEX.upper()),
        ("", HEX),
        (COMMIT, ""),
    ],
)
def test_release_message_refuses_a_commit_or_digest_in_the_wrong_form(
    commit: str, digest: str
) -> None:
    with pytest.raises(IndexReadError):
        release_message(commit, digest)


# --- read_release_index on a throwaway repository ---------------------------------------------


def repo_with(tmp_path: Path, files: Mapping[str, bytes]) -> tuple[SubprocessGit, str]:
    repo = gitrepo.make_repo(tmp_path)
    commit = gitrepo.commit_files(repo, files, "release commit", WHEN)
    return SubprocessGit(repo.git_dir, env=repo.env), commit


def test_the_paths_and_the_cap_are_the_ones_of_the_spec() -> None:
    assert INDEX_PATH == ".yakiire/index.json"
    assert MARKETPLACE_PATH == ".claude-plugin/marketplace.json"
    assert MAX_INDEX_BYTES == 4 * 1024 * 1024


@pytest.mark.git
def test_read_release_index_returns_the_index_stored_in_the_commit(tmp_path: Path) -> None:
    git, commit = repo_with(tmp_path, {INDEX_PATH: GOLDEN_BYTES, "README.md": b"readme\n"})
    assert read_release_index(git, commit) == parse_index(GOLDEN_BYTES)


@pytest.mark.git
def test_a_missing_index_file_is_the_git_error_of_the_runner(tmp_path: Path) -> None:
    git, commit = repo_with(tmp_path, {"README.md": b"readme\n"})
    with pytest.raises(GitError):
        read_release_index(git, commit)


@pytest.mark.git
@pytest.mark.parametrize(
    "stored",
    [b'{"a": 1}\n', GOLDEN_BYTES.rstrip(b"\n"), b"not json"],
    ids=["shape", "canonical", "json"],
)
def test_a_bad_index_file_is_an_index_read_error(tmp_path: Path, stored: bytes) -> None:
    git, commit = repo_with(tmp_path, {INDEX_PATH: stored})
    with pytest.raises(IndexReadError):
        read_release_index(git, commit)


@pytest.mark.git
def test_an_index_file_over_the_cap_is_the_git_error_of_the_runner(tmp_path: Path) -> None:
    git, commit = repo_with(tmp_path, {INDEX_PATH: GOLDEN_BYTES})
    assert len(GOLDEN_BYTES) > 10
    with pytest.raises(GitError):
        read_release_index(git, commit, max_bytes=10)


# --- m3env ------------------------------------------------------------------------------------


def test_clean_ambient_removes_the_git_and_yakiire_names_and_keeps_the_rest() -> None:
    environ = {
        "GIT_DIR": "/x",
        "GIT_INDEX_FILE": "/y",
        "GIT_WORK_TREE": "/z",
        "YAKIIRE_X": "1",
        "YAKIIRE_": "2",
        "PATH": "/bin",
        "HOME": "/home",
        "GIT_CONFIG_GLOBAL": "/g",
        "MY_YAKIIRE_X": "3",
        "yakiire_lower": "4",
    }
    removed = m3env.clean_ambient(environ)
    assert removed == ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE", "YAKIIRE_", "YAKIIRE_X")
    assert environ == {
        "PATH": "/bin",
        "HOME": "/home",
        "GIT_CONFIG_GLOBAL": "/g",
        "MY_YAKIIRE_X": "3",
        "yakiire_lower": "4",
    }


def test_clean_ambient_of_a_clean_mapping_changes_nothing() -> None:
    environ = {"PATH": "/bin"}
    assert m3env.clean_ambient(environ) == ()
    assert environ == {"PATH": "/bin"}


def test_scrub_removes_planted_names_from_the_process_until_the_test_ends(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GIT_DIR", "/nowhere")
    monkeypatch.setenv("YAKIIRE_PLANTED", "1")
    assert m3env.scrub(monkeypatch) == ("GIT_DIR", "YAKIIRE_PLANTED")
    assert "GIT_DIR" not in os.environ
    assert "YAKIIRE_PLANTED" not in os.environ


def test_the_fixture_leaves_no_ambient_name_in_the_process(clean_git_env: tuple[str, ...]) -> None:
    assert not [
        name
        for name in os.environ
        if name in m3env.AMBIENT_GIT_NAMES or name.startswith(m3env.AMBIENT_PREFIX)
    ]
    assert isinstance(clean_git_env, tuple)


# --- m3world ----------------------------------------------------------------------------------


def test_fake_ids_are_26_crockford_characters_that_sort_in_call_order() -> None:
    new_id = m3world.FakeIds()
    ids = [new_id() for _ in range(150)]
    assert all(len(value) == m3world.ID_LENGTH == 26 for value in ids)
    assert all(set(value) <= CROCKFORD for value in ids)
    assert ids == sorted(ids)
    assert len(set(ids)) == 150
    assert new_id.calls == 150


def test_fake_ids_can_fail_on_one_call_and_go_on_afterwards() -> None:
    new_id = m3world.FakeIds(fail_on_call=3)
    first, second = new_id(), new_id()
    with pytest.raises(m3world.PlannedIdFailure):
        new_id()
    fourth = new_id()
    assert first < second < fourth
    assert new_id.calls == 4
    with pytest.raises(ValueError, match="counts from 1"):
        m3world.FakeIds(fail_on_call=0)


def test_make_index_computes_the_counters_and_sorts_plugins_and_evidence() -> None:
    evidence = (
        EvidenceRef("pr-tools", "graduations/pr-tools/1.0.0.json", "sha256:" + "b" * 64),
        EvidenceRef("data-analyst", "graduations/data-analyst/0.3.0.json", "sha256:" + "a" * 64),
    )
    index = m3world.make_index(
        plugins=(m3world.pr_tools(), m3world.data_analyst()), evidence=evidence
    )
    assert [plugin.name for plugin in index.plugins] == ["data-analyst", "pr-tools"]
    assert [ref.plugin for ref in index.evidence] == ["data-analyst", "pr-tools"]
    assert tuple(index.tiers) == TIER_NAMES
    assert vars_of(index.tiers["always-on"]) == {"plugins": 1, "skills": 1, "listing_chars": 80}
    assert vars_of(index.tiers["core"]) == {"plugins": 0, "skills": 0, "listing_chars": 0}
    assert vars_of(index.tiers["domain"]) == {"plugins": 1, "skills": 1, "listing_chars": 90}


def test_make_plugin_gives_each_name_and_version_its_own_hash_and_tag() -> None:
    first = m3world.make_plugin("alpha")
    second = m3world.make_plugin("alpha", version="2.0.0")
    third = m3world.make_plugin("beta")
    assert len({first.content_hash, second.content_hash, third.content_hash}) == 3
    assert (first.tag, second.tag) == ("alpha--v1.0.0", "alpha--v2.0.0")
    index = m3world.make_index(plugins=(first, third))
    assert parse_index(index_to_bytes(index)) == without_owners(index)
