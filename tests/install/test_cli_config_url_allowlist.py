"""`config show` prints a URL value by allowlist: scheme, host, port and path, nothing else (W9-G9).

A marketplace `url`, an mcp `gateway_url`, a marketplace `ref` (and any value holding `://`) is
shown as `scheme://host[:port]` plus the path when the scheme is https, ssh or file, the host is a
plain host name or an IPv6 literal, the authority holds no `@` at all and the path holds only plain
characters. The query and the fragment are NEVER printed (a documented loss). Everything else, and
every value `urllib.parse.urlsplit` refuses, is shown as the one marker below. The same function
serves the merged view, `--explain` and `--layer`, in the table and in JSON.

The shapes of the three findings of the review of W9-G5 are pinned here: a branch chosen by the
presence of `://` (`u:p@h`, `//u:p@h`), a parser differential (`https://user:pa@ss@host/`,
`scheme://u:p@a@b`) and parameters split on characters a URL parser does not split on
(`https://h/;token=x`, `https://h/?a=1?token=x`).

Mutation check: a `_clean_url` that prints the query or the fragment again turns the dropped cases
red; one that accepts an `@` in the authority turns the marker cases that carry userinfo red; one
that prints a path with `;` turns the matrix-parameter case red.
"""

import json
from collections.abc import Mapping
from dataclasses import replace
from types import MappingProxyType
from typing import Final, NoReturn

import pytest

from tests.install.support import fixtures
from tests.install.support.cli_env import invoke
from tests.install.support.cli_world import RecordingSpawn
from tests.install.support.env import TempWorld
from yakiire.install.cli_config import build_config_app
from yakiire.install.cli_deps import ConfigBundle, default_deps
from yakiire.install.layer_schema import LayerDoc
from yakiire.install.layers import EffectiveConfig, MarketplaceRef, McpConfig, SyncConfig
from yakiire.install.roots import Roots

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

COMPANY_REF: Final = "company:config/company.yaml"
MARKER: Final = "<redacted: not a plain URL>"
URL_FIELDS: Final = (("marketplace", "url"), ("mcp", "gateway_url"))
REF_FIELD: Final = ("marketplace", "ref")  # a git ref: a URL field only when it holds `://`

# (raw value, what is shown): a plain URL is printed unchanged.
PLAIN_CASES: Final[tuple[tuple[str, str], ...]] = (
    ("https://example.org/path", "https://example.org/path"),
    ("https://example.org", "https://example.org"),
    ("https://example.org:8443/a/b.git", "https://example.org:8443/a/b.git"),
    ("ssh://git.example.org:2222/acme/x.git", "ssh://git.example.org:2222/acme/x.git"),
    ("file:///srv/market/acme", "file:///srv/market/acme"),
    ("https://[2001:db8::1]/x", "https://[2001:db8::1]/x"),
    ("https://[2001:db8::1]:8443/x", "https://[2001:db8::1]:8443/x"),
)

# (raw value, what is shown, the text that must not appear): the query and the fragment are dropped.
DROPPED_CASES: Final[tuple[tuple[str, str, str], ...]] = (
    ("https://h.example/?token=qs-7d31e0c4", "https://h.example/", "qs-7d31e0c4"),
    ("https://h.example/x?access_token=qs-7d31e0c4&b=2", "https://h.example/x", "qs-7d31e0c4"),
    ("https://h.example/?a=1?token=qs-7d31e0c4", "https://h.example/", "qs-7d31e0c4"),
    ("https://h.example/#token=qs-7d31e0c4", "https://h.example/", "qs-7d31e0c4"),
    ("https://h.example/x?ref=main#frag-7d31e0c4", "https://h.example/x", "frag-7d31e0c4"),
    ("https://h.example:8443/x?a=1&key=qs-7d31e0c4", "https://h.example:8443/x", "qs-7d31e0c4"),
)

# (raw value, the secret that must not appear): the whole value is shown as the marker.
MARKER_CASES: Final[tuple[tuple[str, str], ...]] = (
    ("https://usr-9f2a:pw-7c1d3e@h.example/", "pw-7c1d3e"),
    ("https://tok-7c1d3e5b@h.example/x.git", "tok-7c1d3e5b"),
    ("https://usr-9f2a:pw-7c@1d3e@h.example/x", "1d3e"),
    ("https://usr-9f2a:pw-7c1d3e@h.example:8443/x?a=1#frag", "pw-7c1d3e"),
    ("scheme://usr-9f2a:pw-7c1d3e@a@b", "pw-7c1d3e"),
    ("https://usr-9f2a:pw-7c1d3e@a@b", "pw-7c1d3e"),
    ("//usr-9f2a:pw-7c1d3e@h.example", "pw-7c1d3e"),
    ("https://h.example/people/a-9f2a@example.org/x", "a-9f2a@example.org"),
    ("https://h.example:/usr-9f2a:pw-7c1d3e@x/y", "pw-7c1d3e"),
    ("https://h.example/x://usr-9f2a:pw-7c1d3e@h2/", "pw-7c1d3e"),
    ("https://h.example:/x", "h.example:"),
    ("https://h.example/r/https://other-9f2a.example/x", "other-9f2a"),
    ("usr-9f2a:pw-7c1d3e@h.example", "pw-7c1d3e"),
    ("usr-9f2a:pw-7c1d3e@h.example/x.git", "pw-7c1d3e"),
    ("git@github.com:acme/x.git", "git@"),
    ("https://h.example/;token=qs-7d31e0c4", "qs-7d31e0c4"),
    ("https://h.example/a;b/;token=qs-7d31e0c4/c", "qs-7d31e0c4"),
    ("https://h.example/x=qs-7d31e0c4", "qs-7d31e0c4"),
    ("https://h.example\\@usr-9f2a:pw-7c1d3e/", "pw-7c1d3e"),
    ("https://usr-9f2a:pw-7c1d3e%40h.example/x", "pw-7c1d3e"),
    ("http://h.example/x", "h.example"),
    ("ftp://h.example/x", "h.example"),
    ("javascript://h.example/%0aalert(1)", "alert"),
    ("https://h.example:99999/x", "h.example"),
    ("https://h.example:port/x", "h.example"),
    ("https://[::1/x", "::1"),
    ("https://[not-an-address]/x", "not-an-address"),
    ("https:///x", "/x"),
    ("https:h.example/x", "h.example"),
    ("https://h.example/x y", "h.example"),
    ("https://h.example/x\x1b[31m", "h.example"),
    ("https://h.example/x\nsecret-7d31e0c4", "secret-7d31e0c4"),
    ("https://ex\u00e4mple.org/x", "mple"),
    ("https://h_1.example/x", "h_1"),
    ("https://h.example/x,https://h2.example/y", "h2.example"),
    ("https://usr-9f2a:pw-7c1d3e@h1.example/x,https://u:p@h2.example/y", "pw-7c1d3e"),
    ("see https://h.example/x for the details", "details"),
    ("just text", "just text"),
)


def _no_catalog(name: str | None) -> NoReturn:
    raise AssertionError("a config command loaded the catalog")


def _run(world: TempWorld, bundle: ConfigBundle, *argv: str) -> tuple[int, str, str]:
    """Run the config app over the temp world with `bundle` as the layers that are read."""
    roots = Roots(home=world.home, project=None, state_home=world.yakiire_home, cwd=world.cwd)
    env: Mapping[str, str] = MappingProxyType({})
    deps = replace(
        default_deps(),
        roots_for=lambda home, here: roots,
        environ=lambda: env,
        config_for=lambda given, given_env: bundle,
        marketplace_dir_for=lambda _roots: None,
        spawn=RecordingSpawn(),
    )
    result = invoke(build_config_app(deps), argv)
    return result.exit_code, result.stdout, result.stderr


def _url_bundle(url: str) -> ConfigBundle:
    """One layer and the config folded from it, holding `url` as the marketplace url and as the mcp
    gateway url, and as the marketplace ref when it holds `://` (else the ref is `main`)."""
    ref = url if "://" in url else "main"
    doc = LayerDoc(
        kind="company",
        ref=COMPANY_REF,
        marketplace={"url": url, "ref": ref},
        mcp={"gateway_url": url},
    )
    cfg = EffectiveConfig(
        group=None,
        personas=(),
        agents=(),
        plugins=(),
        skills=(),
        marketplace=MarketplaceRef(url=url, ref=ref),
        sync=SyncConfig(),
        mcp=McpConfig(gateway_url=url),
    )
    return ConfigBundle((doc,), cfg, _no_catalog)


def _assert_shown(world: TempWorld, raw: str, shown: str, secret: str | None) -> None:
    """Every view (merged, --explain, --layer; table and JSON) prints `shown` for each URL field."""
    bundle = _url_bundle(raw)
    merged_json = _run(world, bundle, "show", "--json")
    layer_json = _run(world, bundle, "show", "--layer", "company", "--json")
    merged_table = _run(world, bundle, "show", "--explain")
    layer_table = _run(world, bundle, "show", "--layer", "company")
    for code, out, err in (merged_json, layer_json, merged_table, layer_table):
        assert (code, err) == (0, "")
        if secret is not None:
            assert secret not in out
    merged = json.loads(merged_json[1])
    layer = json.loads(layer_json[1])["layers"][0]
    for block, field in (*URL_FIELDS, REF_FIELD) if "://" in raw else URL_FIELDS:
        assert merged[block][field] == shown
        assert layer[block][field] == shown
        assert f"  {field}: {shown} (set by {COMPANY_REF})" in merged_table[1].splitlines()
        assert f"  {field}: {shown}" in layer_table[1].splitlines()


@pytest.mark.parametrize(("raw", "shown"), PLAIN_CASES)
def test_a_plain_url_is_printed_unchanged_in_every_view(
    world: TempWorld, raw: str, shown: str
) -> None:
    _assert_shown(world, raw, shown, None)


@pytest.mark.parametrize(("raw", "shown", "secret"), DROPPED_CASES)
def test_the_query_and_the_fragment_are_never_printed(
    world: TempWorld, raw: str, shown: str, secret: str
) -> None:
    _assert_shown(world, raw, shown, secret)


@pytest.mark.parametrize(("raw", "secret"), MARKER_CASES)
def test_anything_that_is_not_a_plain_url_is_shown_as_the_marker(
    world: TempWorld, raw: str, secret: str
) -> None:
    _assert_shown(world, raw, MARKER, secret)


def test_the_marker_names_no_part_of_the_value(world: TempWorld) -> None:
    code, out, err = _run(world, _url_bundle(MARKER_CASES[0][0]), "show")
    assert (code, err) == (0, "")
    assert "h.example" not in out
    assert "usr-9f2a" not in out


def test_the_allowlist_applies_to_url_values_only(world: TempWorld) -> None:
    doc = LayerDoc(
        kind="company",
        ref=COMPANY_REF,
        marketplace={"name": "acme", "ref": "main", "url": "https://example.org/acme.git?x=1"},
    )
    cfg = EffectiveConfig(
        group=None,
        personas=(),
        agents=(),
        plugins=(),
        skills=(),
        marketplace=MarketplaceRef(name="acme", ref="main", url="https://example.org/acme.git?x=1"),
        sync=SyncConfig(),
        mcp=McpConfig(),
    )
    bundle = ConfigBundle((doc,), cfg, _no_catalog)
    code, out, err = _run(world, bundle, "show", "--json")
    assert (code, err) == (0, "")
    shown = json.loads(out)["marketplace"]
    assert (shown["name"], shown["ref"]) == ("acme", "main")
    assert shown["url"] == "https://example.org/acme.git"
