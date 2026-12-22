"""`config show` never prints the credentials of a URL value (W9-G5).

A marketplace `url` or an mcp `gateway_url` may carry userinfo (`https://user:token@host/...`) or a
token in a query string. The merged view, `--explain` and `--layer` (table and JSON alike) show the
URL without the userinfo and with the value of a secret-looking parameter replaced by the marker of
`core.redact`.

Mutation check: `_config_view` building its blocks from the raw `dataclasses.asdict` turns the
merged-view tests red; `_layer_view` printing the raw `_plain(value)` turns the `--layer` tests red;
a `_clean_url` that keeps the userinfo turns every credential case red; one that skips the
parameter mask or `redact_text` turns the query-string and token-shape cases red; a quadratic scan
turns the long-value test red.
"""

import json
import time
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import Final, NoReturn

import pytest

from tests.install.support import fixtures
from tests.install.support.cli_env import invoke
from tests.install.support.cli_world import RecordingSpawn
from tests.install.support.env import TempWorld
from yakiire.core.redact import REDACTED
from yakiire.install.cli_config import build_config_app
from yakiire.install.cli_deps import ConfigBundle, default_deps
from yakiire.install.layer_schema import LayerDoc
from yakiire.install.layers import (
    EffectiveConfig,
    MarketplaceRef,
    McpConfig,
    ResolveContext,
    SyncConfig,
    load_layers,
    merge_layers,
)
from yakiire.install.roots import Roots
from yakiire.install.seam import ItemRequest

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

RAW_MARKETPLACE_URL: Final = "https://deploy-bot:hunter2-p4ssw0rd@example.com/acme.git"
RAW_GATEWAY_URL: Final = "https://gwuser:gwpass-Z9y8@gw.example.com/mcp?token=qs-7d31e0c4a8&mode=ro"
RAW_LOCAL_URL: Final = "https://local-bot:local-p4ss@mirror.example.com/acme.git?ref=main"
SAFE_MARKETPLACE_URL: Final = "https://example.com/acme.git"
SAFE_GATEWAY_URL: Final = f"https://gw.example.com/mcp?token={REDACTED}&mode=ro"
SAFE_LOCAL_URL: Final = "https://mirror.example.com/acme.git?ref=main"
LEAKS: Final = (
    "deploy-bot",
    "hunter2-p4ssw0rd",
    "gwuser",
    "gwpass-Z9y8",
    "qs-7d31e0c4a8",
    "local-bot",
    "local-p4ss",
)
COMPANY_REF: Final = "company:config/company.yaml"
COMPANY_TEXT: Final = (
    "version: 1\n"
    "marketplace:\n"
    "  name: acme\n"
    f'  url: "{RAW_MARKETPLACE_URL}"\n'
    "mcp:\n"
    f'  gateway_url: "{RAW_GATEWAY_URL}"\n'
    "  token_env: ACME_GATEWAY_TOKEN\n"
)
LOCAL_TEXT: Final = f'version: 1\nmarketplace:\n  url: "{RAW_LOCAL_URL}"\n'
SHAPED_TOKEN: Final = "gh" + "p_" + "A1b2C3d4E5f6" * 3
LONG_RUN: Final = 50_000
QUADRATIC_RUN: Final = 150_000  # the unbounded USERINFO_RE needs about 40 s for this
TIME_LIMIT_SECONDS: Final = 10

# (raw value, what is shown, the secrets that must not appear)
URL_CASES: Final[tuple[tuple[str, str, tuple[str, ...]], ...]] = (
    ("https://u1:p4ss1@host.example/x.git", "https://host.example/x.git", ("u1:", "p4ss1")),
    ("https://tok3n1abc@host.example/x.git", "https://host.example/x.git", ("tok3n1abc",)),
    ("https://u2:pa@ss2@host.example/x", "https://host.example/x", ("u2:pa", "ss2")),
    (
        "https://u3:p4ss3@host.example:8443/x?a=1#frag",
        "https://host.example:8443/x?a=1#frag",
        ("p4ss3",),
    ),
    (
        "https://host.example/x?access_token=abcd1234efgh&b=2",
        f"https://host.example/x?access_token={REDACTED}&b=2",
        ("abcd1234efgh",),
    ),
    (
        "https://host.example/x?b=2&api_key=abcd1234",
        f"https://host.example/x?b=2&api_key={REDACTED}",
        ("abcd1234",),
    ),
    (
        "https://host.example/x?key=abcd1234",
        f"https://host.example/x?key={REDACTED}",
        ("abcd1234",),
    ),
    (
        "https://host.example/x#access_token=abcd1234",
        f"https://host.example/x#access_token={REDACTED}",
        ("abcd1234",),
    ),
    (f"https://host.example/{SHAPED_TOKEN}", f"https://host.example/{REDACTED}", (SHAPED_TOKEN,)),
    ("https://host.example/x?ref=main&path=a@b", "https://host.example/x?ref=main&path=a@b", ()),
    (
        "https://host.example/people/a@example.org/x",
        "https://host.example/people/a@example.org/x",
        (),
    ),
    ("user:p4ss4@host.example/x.git", "host.example/x.git", ("user:", "p4ss4")),
    ("git@github.com:acme/x.git", "git@github.com:acme/x.git", ()),
    (
        "https://u5:p4ss5@h1.example/x,https://u6:p4ss6@h2.example/y",
        "https://h1.example/x,https://h2.example/y",
        ("p4ss5", "p4ss6"),
    ),
)


def _no_catalog(name: str | None) -> NoReturn:
    raise AssertionError("a config command loaded the catalog")


def _run(
    world: TempWorld,
    *argv: str,
    repo: Path | None = None,
    marketplace: Path | None = None,
    bundle: ConfigBundle | None = None,
) -> tuple[int, str, str]:
    """Run the config app over the temp world; `bundle` replaces the layers that are read."""
    roots = Roots(
        home=world.home,
        project=repo,
        state_home=world.yakiire_home,
        cwd=repo or world.cwd,
    )
    env: Mapping[str, str] = MappingProxyType({})

    def config_for(given: Roots, given_env: Mapping[str, str]) -> ConfigBundle:
        if bundle is not None:
            return bundle
        assert given.cwd is not None
        ctx = ResolveContext(
            cwd=given.cwd,
            yakiire_home=given.state_home or given.home,
            marketplace_dir=marketplace,
            env=given_env,
        )
        docs = load_layers(ctx)
        return ConfigBundle(docs, merge_layers(docs), _no_catalog)

    deps = replace(
        default_deps(),
        roots_for=lambda home, here: roots,
        environ=lambda: env,
        config_for=config_for,
        marketplace_dir_for=lambda _roots: marketplace,
        spawn=RecordingSpawn(),
    )
    result = invoke(build_config_app(deps), argv)
    return result.exit_code, result.stdout, result.stderr


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _company(world: TempWorld) -> Path:
    marketplace = world.root / "marketplace"
    _write(marketplace / "config" / "company.yaml", COMPANY_TEXT)
    return marketplace


def _repo_with_local_layer(world: TempWorld) -> Path:
    repo = world.root / "repo"
    (repo / ".git").mkdir(parents=True)
    _write(repo / ".yakiire.local.yaml", LOCAL_TEXT)
    return repo


def _url_bundle(url: str, plugin_marketplace: str | None = None) -> ConfigBundle:
    """One layer and the config folded from it, both holding `url` as the marketplace url and the
    mcp gateway url (and as the marketplace of one plugin when `plugin_marketplace` is given)."""
    items = (
        ()
        if plugin_marketplace is None
        else (ItemRequest("plugin", "acme", marketplace=plugin_marketplace),)
    )
    doc = LayerDoc(
        kind="company",
        ref=COMPANY_REF,
        plugins=items,
        marketplace={"url": url},
        mcp={"gateway_url": url},
    )
    cfg = EffectiveConfig(
        group=None,
        personas=(),
        agents=(),
        plugins=items,
        skills=(),
        marketplace=MarketplaceRef(url=url),
        sync=SyncConfig(),
        mcp=McpConfig(gateway_url=url),
    )
    return ConfigBundle((doc,), cfg, _no_catalog)


def _assert_no_leak(*texts: str) -> None:
    found = [leak for text in texts for leak in LEAKS if leak in text]
    assert found == []


# --- the merged view and --explain -------------------------------------------------------------


def test_show_table_prints_the_urls_without_their_credentials(world: TempWorld) -> None:
    code, out, err = _run(world, "show", marketplace=_company(world))
    lines = out.splitlines()
    assert (code, err) == (0, "")
    assert f"  url: {SAFE_MARKETPLACE_URL}" in lines
    assert f"  gateway_url: {SAFE_GATEWAY_URL}" in lines
    _assert_no_leak(out, err)


def test_show_json_prints_the_same_urls_as_the_table(world: TempWorld) -> None:
    marketplace = _company(world)
    code, out, err = _run(world, "show", "--json", marketplace=marketplace)
    table = _run(world, "show", marketplace=marketplace)[1].splitlines()
    assert (code, err) == (0, "")
    data = json.loads(out)
    assert data["marketplace"]["url"] == SAFE_MARKETPLACE_URL
    assert data["mcp"]["gateway_url"] == SAFE_GATEWAY_URL
    assert f"  url: {data['marketplace']['url']}" in table
    assert f"  gateway_url: {data['mcp']['gateway_url']}" in table
    _assert_no_leak(out, err)


def test_show_explain_table_hides_the_credentials_of_the_winning_layer(world: TempWorld) -> None:
    repo = _repo_with_local_layer(world)
    code, out, err = _run(world, "show", "--explain", repo=repo, marketplace=_company(world))
    lines = out.splitlines()
    assert (code, err) == (0, "")
    assert any(line.startswith(f"  url: {SAFE_LOCAL_URL} (set by local:") for line in lines)
    assert f"  gateway_url: {SAFE_GATEWAY_URL} (set by {COMPANY_REF})" in lines
    _assert_no_leak(out, err)


def test_show_explain_json_hides_the_credentials_of_the_winning_layer(world: TempWorld) -> None:
    repo = _repo_with_local_layer(world)
    code, out, err = _run(
        world, "show", "--explain", "--json", repo=repo, marketplace=_company(world)
    )
    assert (code, err) == (0, "")
    data = json.loads(out)
    assert data["marketplace"]["url"] == SAFE_LOCAL_URL
    assert data["mcp"]["gateway_url"] == SAFE_GATEWAY_URL
    assert data["set_by"]["marketplace"]["url"].startswith("local:")
    assert data["set_by"]["mcp"]["gateway_url"] == COMPANY_REF
    _assert_no_leak(out, err)


# --- --layer ------------------------------------------------------------------------------------

LAYER_CASES: Final[tuple[tuple[str, tuple[tuple[str, str, str], ...]], ...]] = (
    (
        "company",
        (
            ("marketplace", "url", SAFE_MARKETPLACE_URL),
            ("mcp", "gateway_url", SAFE_GATEWAY_URL),
        ),
    ),
    (
        COMPANY_REF,
        (
            ("marketplace", "url", SAFE_MARKETPLACE_URL),
            ("mcp", "gateway_url", SAFE_GATEWAY_URL),
        ),
    ),
    ("local", (("marketplace", "url", SAFE_LOCAL_URL),)),
)


@pytest.mark.parametrize(("name", "expected"), LAYER_CASES)
def test_show_layer_table_hides_the_credentials(
    world: TempWorld, name: str, expected: tuple[tuple[str, str, str], ...]
) -> None:
    repo = _repo_with_local_layer(world)
    code, out, err = _run(world, "show", "--layer", name, repo=repo, marketplace=_company(world))
    lines = out.splitlines()
    assert (code, err) == (0, "")
    for _block, field, shown in expected:
        assert f"  {field}: {shown}" in lines
    _assert_no_leak(out, err)


@pytest.mark.parametrize(("name", "expected"), LAYER_CASES)
def test_show_layer_json_hides_the_credentials_and_agrees_with_the_table(
    world: TempWorld, name: str, expected: tuple[tuple[str, str, str], ...]
) -> None:
    repo = _repo_with_local_layer(world)
    marketplace = _company(world)
    code, out, err = _run(
        world, "show", "--layer", name, "--json", repo=repo, marketplace=marketplace
    )
    assert (code, err) == (0, "")
    layers = json.loads(out)["layers"]
    for block, field, shown in expected:
        assert any(layer[block].get(field) == shown for layer in layers)
    _assert_no_leak(out, err)


# --- the shapes of a hostile value --------------------------------------------------------------


@pytest.mark.parametrize(("raw", "safe", "secrets"), URL_CASES)
def test_every_view_shows_a_hostile_url_value_cleaned(
    world: TempWorld, raw: str, safe: str, secrets: tuple[str, ...]
) -> None:
    bundle = _url_bundle(raw)
    merged_json = _run(world, "show", "--json", bundle=bundle)
    layer_json = _run(world, "show", "--layer", "company", "--json", bundle=bundle)
    merged_table = _run(world, "show", "--explain", bundle=bundle)
    layer_table = _run(world, "show", "--layer", "company", bundle=bundle)
    for code, out, err in (merged_json, layer_json, merged_table, layer_table):
        assert (code, err) == (0, "")
        for secret in secrets:
            assert secret not in out
    merged = json.loads(merged_json[1])
    layer = json.loads(layer_json[1])["layers"][0]
    assert merged["marketplace"]["url"] == safe
    assert merged["mcp"]["gateway_url"] == safe
    assert layer["marketplace"]["url"] == safe
    assert layer["mcp"]["gateway_url"] == safe
    for lines in (merged_table[1].splitlines(), layer_table[1].splitlines()):
        assert any(line.startswith(f"  url: {safe}") for line in lines)
        assert any(line.startswith(f"  gateway_url: {safe}") for line in lines)


def test_a_url_in_the_marketplace_ref_is_cleaned_too(world: TempWorld) -> None:
    raw = "https://u8:p4ss8@host.example/x.git?token=abcd1234"
    safe = f"https://host.example/x.git?token={REDACTED}"
    doc = LayerDoc(kind="company", ref=COMPANY_REF, marketplace={"ref": raw})
    cfg = EffectiveConfig(
        group=None,
        personas=(),
        agents=(),
        plugins=(),
        skills=(),
        marketplace=MarketplaceRef(ref=raw),
        sync=SyncConfig(),
        mcp=McpConfig(),
    )
    bundle = ConfigBundle((doc,), cfg, _no_catalog)
    merged = _run(world, "show", "--json", bundle=bundle)
    layer = _run(world, "show", "--layer", "company", "--json", bundle=bundle)
    table = _run(world, "show", bundle=bundle)
    for _code, out, _err in (merged, layer, table):
        assert "p4ss8" not in out and "abcd1234" not in out
    assert json.loads(merged[1])["marketplace"]["ref"] == safe
    assert json.loads(layer[1])["layers"][0]["marketplace"]["ref"] == safe
    assert f"  ref: {safe}" in table[1].splitlines()


def test_a_url_in_the_marketplace_of_a_plugin_is_cleaned_in_both_views(world: TempWorld) -> None:
    bundle = _url_bundle(RAW_MARKETPLACE_URL, plugin_marketplace="https://u7:p4ss7@host.example/x")
    merged = _run(world, "show", "--json", bundle=bundle)
    layer = _run(world, "show", "--layer", "company", "--json", bundle=bundle)
    table = _run(world, "show", bundle=bundle)
    for _code, out, _err in (merged, layer, table):
        assert "p4ss7" not in out
    assert json.loads(merged[1])["plugins"][0]["marketplace"] == "https://host.example/x"
    assert (
        json.loads(layer[1])["layers"][0]["plugins"][0]["marketplace"] == "https://host.example/x"
    )
    assert any("marketplace=https://host.example/x" in line for line in table[1].splitlines())


def test_a_very_long_value_is_cleaned_in_linear_time(world: TempWorld) -> None:
    cases = (
        ("a" * LONG_RUN + "://u:pw@h.example/x", "a" * LONG_RUN + "://h.example/x"),
        ("http://" + "@" * LONG_RUN, "http://"),
        ("x://" * LONG_RUN, "x://" * LONG_RUN),
        ("a" * QUADRATIC_RUN + "!", "a" * QUADRATIC_RUN + "!"),
    )
    for raw, safe in cases:
        started = time.perf_counter()
        code, out, err = _run(world, "show", "--json", bundle=_url_bundle(raw))
        elapsed = time.perf_counter() - started
        assert (code, err) == (0, "")
        assert json.loads(out)["marketplace"]["url"] == safe
        assert elapsed < TIME_LIMIT_SECONDS


# --- the other two commands show no URL ---------------------------------------------------------


def test_validate_and_path_print_no_credentials(world: TempWorld) -> None:
    marketplace = _company(world)
    for command in ("validate", "path"):
        for extra in ((), ("--json",)):
            code, out, err = _run(world, command, *extra, marketplace=marketplace)
            assert code == 0
            _assert_no_leak(out, err)
