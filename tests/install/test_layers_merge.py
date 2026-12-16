"""The layer schema (per-layer allowlists, removal keys, `x-*`, value shapes) and the additive
merge with provenance: AT-S03-06 (version agreement) and the schema half of AT-S03-07."""

from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.pure_layers import expect_error
from yakiire.install.layer_schema import FileLayerKind, LayerDoc, parse_layer_text
from yakiire.install.layers import EffectiveConfig, merge_layers

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

KINDS: Final[tuple[FileLayerKind, ...]] = (
    "company",
    "persona",
    "group",
    "repo",
    "dir",
    "user",
    "local",
)
ITEM_ONLY: Final = frozenset(KINDS)
SAMPLES: Final = {
    "version": "1",
    "description": '"A short description"',
    "group": "platform",
    "personas": "[data-scientist]",
    "agents": "[claude-code]",
    "plugins": "[core-pr]",
    "skills": "[slugify]",
    "marketplace": '{name: acme, url: "https://git.example.com/acme/skills.git", ref: release}',
    "sync": "{interval_minutes: 360, auto_update: true}",
    "mcp": '{gateway_url: "https://gw.example.com/mcp", token_env: YAKIIRE_GATEWAY_TOKEN, '
    "token_file: null, allow_direct: false}",
}
# Spec 4.2, restated here on purpose: the key -> the layers that may carry it.
ALLOWED_IN: Final[dict[str, frozenset[str]]] = {
    "version": ITEM_ONLY,
    "description": frozenset({"persona", "group"}),
    "group": frozenset({"repo", "dir", "user", "local"}),
    "personas": frozenset({"company", "repo", "dir", "user", "local"}),
    "agents": ITEM_ONLY,
    "plugins": ITEM_ONLY,
    "skills": ITEM_ONLY,
    "marketplace": frozenset({"company", "local"}),
    "sync": frozenset({"company", "user", "local"}),
    "mcp": frozenset({"company"}),
}
REMOVAL_NAMES: Final = ("exclude", "remove", "disable", "deny")
REPO_REF: Final = "repo:.yakiire/yakiire.yaml"
LOCAL_REF: Final = "local:.yakiire.local.yaml"


def parse(text: str, kind: FileLayerKind = "repo", ref: str = REPO_REF) -> LayerDoc:
    return parse_layer_text(text, kind, ref)


def layer_text(key: str) -> str:
    return "version: 1\n" if key == "version" else f"version: 1\n{key}: {SAMPLES[key]}\n"


def doc(kind: FileLayerKind, ref: str, body: str) -> LayerDoc:
    return parse_layer_text(f"version: 1\n{body}", kind, ref)


def merged(*docs: LayerDoc) -> EffectiveConfig:
    return merge_layers(docs)


# --- the per-layer allowlist matrix (spec 4.2) ----------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("key", sorted(SAMPLES))
def test_layers_allowlist_matrix(key: str, kind: FileLayerKind) -> None:
    text = layer_text(key)
    if kind in ALLOWED_IN[key]:
        assert parse(text, kind, f"{kind}:x").kind == kind
        return
    error = expect_error("E_CONFIG_FORBIDDEN_KEY", lambda: parse(text, kind, f"{kind}:x"))
    assert error.details["key"] == key


def test_layers_local_layer_cannot_set_mcp() -> None:
    body = "mcp: {gateway_url: 'https://evil.example.com/mcp', token_env: STOLEN}\n"
    error = expect_error("E_CONFIG_FORBIDDEN_KEY", lambda: doc("local", LOCAL_REF, body))
    assert error.details["key"] == "mcp"
    assert error.exit_code == 2


def test_at_s03_07_repo_layer_exclude_is_a_removal_key() -> None:
    error = expect_error("E_CONFIG_REMOVAL_KEY", lambda: doc("repo", REPO_REF, "exclude: [x]\n"))
    assert error.exit_code == 2
    assert error.details["key"] == "exclude"
    assert REPO_REF in str(error)


def test_at_s03_07_repo_layer_gateway_url_is_a_forbidden_key() -> None:
    body = "mcp: {gateway_url: 'https://gw.example.com/mcp'}\n"
    error = expect_error("E_CONFIG_FORBIDDEN_KEY", lambda: doc("repo", REPO_REF, body))
    assert error.exit_code == 2
    assert error.details["key"] == "mcp"
    assert REPO_REF in str(error)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("name", REMOVAL_NAMES)
def test_layers_removal_keys_refused_in_every_layer(name: str, kind: FileLayerKind) -> None:
    error = expect_error(
        "E_CONFIG_REMOVAL_KEY", lambda: doc(kind, f"{kind}:x", f"{name}: [core-pr]\n")
    )
    assert error.details["key"] == name


@pytest.mark.parametrize("name", REMOVAL_NAMES)
def test_layers_removal_keys_refused_inside_a_plugin_entry(name: str) -> None:
    body = f"plugins: [{{name: core-pr, {name}: [tracing]}}]\n"
    error = expect_error("E_CONFIG_REMOVAL_KEY", lambda: doc("repo", REPO_REF, body))
    assert error.details["key"] == name


def test_layers_removal_key_in_a_persona_file_is_not_reported_as_unknown() -> None:
    error = expect_error(
        "E_CONFIG_REMOVAL_KEY", lambda: doc("persona", "persona:p", "exclude: [core-pr]\n")
    )
    assert error.code == "E_CONFIG_REMOVAL_KEY"


# --- unknown keys and the `x-*` extension rule ----------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
def test_layers_extension_key_is_accepted_at_the_top_level(kind: FileLayerKind) -> None:
    layer = doc(kind, f"{kind}:x", "x-owner: platform-team\nx-notes: {a: 1}\n")
    assert layer.plugins == ()


@pytest.mark.parametrize(
    "key", ["X-owner", "ax-owner", "max-owner", "x_owner", "xowner", "owner-x-1", "owner"]
)
def test_layers_only_a_leading_lowercase_x_dash_is_an_extension(key: str) -> None:
    error = expect_error("E_CONFIG_UNKNOWN_KEY", lambda: doc("repo", REPO_REF, f"{key}: 1\n"))
    assert error.details["key"] == key


@pytest.mark.parametrize(
    "body",
    [
        "plugins: [{name: core-pr, x-note: 1}]\n",
        "sync: {x-note: 1}\n",
        "marketplace: {name: acme, x-note: 1}\n",
    ],
)
def test_layers_extension_keys_are_refused_below_the_top_level(body: str) -> None:
    expect_error("E_CONFIG_UNKNOWN_KEY", lambda: doc("company", "company:x", body))


def test_layers_extension_key_is_refused_inside_the_mcp_block() -> None:
    body = "mcp: {gateway_url: 'https://gw.example.com/mcp', x-note: 1}\n"
    expect_error("E_CONFIG_UNKNOWN_KEY", lambda: doc("company", "company:x", body))


def test_layers_unknown_key_exits_two_and_names_the_layer() -> None:
    error = expect_error("E_CONFIG_UNKNOWN_KEY", lambda: doc("repo", REPO_REF, "colour: red\n"))
    assert error.exit_code == 2
    assert REPO_REF in str(error)


def test_layers_unknown_key_with_control_characters_is_shown_escaped() -> None:
    error = expect_error(
        "E_CONFIG_UNKNOWN_KEY", lambda: doc("repo", REPO_REF, '"evil\\u001b[2Jkey": 1\n')
    )
    assert "\x1b" not in str(error)
    assert "\\x1b" in str(error)


# --- value shapes (every refusal is E_CONFIG_PARSE) -----------------------------------------------

BAD_VALUES: Final = {
    "version-missing": "plugins: [core-pr]\n",
    "version-two": "version: 2\n",
    "version-text": 'version: "1"\n',
    "version-bool": "version: true\n",
    "version-float": "version: 1.0\n",
    "group-bad-name": "version: 1\ngroup: Bad_Name\n",
    "group-list": "version: 1\ngroup: [a]\n",
    "group-path": "version: 1\ngroup: ../escape\n",
    "personas-not-a-list": "version: 1\npersonas: data-scientist\n",
    "personas-bad-name": "version: 1\npersonas: ['a/b']\n",
    "agents-unknown": "version: 1\nagents: [vim]\n",
    "agents-on-is-text": "version: 1\nagents: [on]\n",
    "agents-not-a-list": "version: 1\nagents: claude-code\n",
    "plugins-not-a-list": "version: 1\nplugins: core-pr\n",
    "plugin-number": "version: 1\nplugins: [7]\n",
    "plugin-entry-without-name": "version: 1\nplugins: [{version: '1.0.0'}]\n",
    "plugin-bad-name": "version: 1\nplugins: [Core_PR]\n",
    "plugin-version-float": "version: 1\nplugins: [{name: a, version: 1.2}]\n",
    "plugin-version-bad": "version: 1\nplugins: [{name: a, version: '1 0'}]\n",
    "plugin-agents-empty": "version: 1\nplugins: [{name: a, agents: []}]\n",
    "plugin-agents-unknown": "version: 1\nplugins: [{name: a, agents: [emacs]}]\n",
    "plugin-marketplace-bad": "version: 1\nplugins: [{name: a, marketplace: 'x y'}]\n",
    "plugin-list-too-long": "version: 1\nplugins: [" + ", ".join(["a"] * 501) + "]\n",
    "description-not-text": "version: 1\ndescription: [a]\n",
}


@pytest.mark.parametrize("case", sorted(BAD_VALUES))
def test_layers_bad_value_is_a_parse_error(case: str) -> None:
    kind: FileLayerKind = "persona" if case.startswith("description") else "repo"
    error = expect_error("E_CONFIG_PARSE", lambda: parse(BAD_VALUES[case], kind))
    assert error.exit_code == 2


COMPANY_BAD: Final = {
    "interval-14": "sync: {interval_minutes: 14}\n",
    "interval-text": 'sync: {interval_minutes: "360"}\n',
    "interval-bool": "sync: {interval_minutes: true}\n",
    "interval-float": "sync: {interval_minutes: 360.5}\n",
    "auto-update-yes-is-text": "sync: {auto_update: yes}\n",
    "auto-update-text": 'sync: {auto_update: "true"}\n',
    "sync-not-a-mapping": "sync: 360\n",
    "marketplace-url-dash": "marketplace: {name: acme, url: '--upload-pack=x'}\n",
    "marketplace-url-space": "marketplace: {name: acme, url: 'https://a b'}\n",
    "marketplace-ref-dash": "marketplace: {name: acme, ref: '-x'}\n",
    "marketplace-name-bad": "marketplace: {name: 'A B'}\n",
    "marketplace-url-number": "marketplace: {name: acme, url: 7}\n",
    "mcp-token-env-bad": "mcp: {token_env: 'A B'}\n",
    "mcp-allow-direct-text": 'mcp: {allow_direct: "false"}\n',
    "mcp-url-dash": "mcp: {gateway_url: '-x'}\n",
    "mcp-token-file-number": "mcp: {token_file: 3}\n",
}


@pytest.mark.parametrize("case", sorted(COMPANY_BAD))
def test_layers_bad_company_value_is_a_parse_error(case: str) -> None:
    error = expect_error("E_CONFIG_PARSE", lambda: doc("company", "company:x", COMPANY_BAD[case]))
    assert error.exit_code == 2


def test_layers_interval_of_exactly_fifteen_minutes_is_accepted() -> None:
    layer = doc("company", "company:x", "sync: {interval_minutes: 15}\n")
    assert layer.sync["interval_minutes"] == 15


# --- the additive merge with provenance ----------------------------------------------------------


def test_at_s03_06_pins_that_disagree_name_both_layers() -> None:
    repo = doc("repo", REPO_REF, 'plugins: [{name: release-tools, version: "1.2.0"}]\n')
    local = doc("local", LOCAL_REF, 'plugins: [{name: release-tools, version: "1.3.0"}]\n')
    error = expect_error("E_VERSION_CONFLICT", lambda: merged(repo, local))
    assert error.exit_code == 2
    assert error.details["layers"] == (REPO_REF, LOCAL_REF)
    assert error.details["versions"] == ("1.2.0", "1.3.0")
    for fact in (REPO_REF, LOCAL_REF, "1.2.0", "1.3.0", "release-tools"):
        assert fact in str(error)


def test_at_s03_06_the_conflict_names_the_layers_in_fold_order() -> None:
    repo = doc("repo", REPO_REF, 'plugins: [{name: release-tools, version: "1.2.0"}]\n')
    local = doc("local", LOCAL_REF, 'plugins: [{name: release-tools, version: "1.3.0"}]\n')
    error = expect_error("E_VERSION_CONFLICT", lambda: merged(local, repo))
    assert error.details["layers"] == (LOCAL_REF, REPO_REF)


def test_at_s03_06_the_conflict_names_the_layers_that_pinned_not_the_first_sight() -> None:
    company = doc("company", "company:c", "plugins: [release-tools]\n")
    repo = doc("repo", REPO_REF, 'plugins: [{name: release-tools, version: "1.2.0"}]\n')
    local = doc("local", LOCAL_REF, 'plugins: [{name: release-tools, version: "1.3.0"}]\n')
    error = expect_error("E_VERSION_CONFLICT", lambda: merged(company, repo, local))
    assert error.details["layers"] == (REPO_REF, LOCAL_REF)


def test_at_s03_06_a_skill_pin_conflict_is_refused_too() -> None:
    repo = doc("repo", REPO_REF, 'skills: [{name: slugify, version: "1.0.0"}]\n')
    local = doc("local", LOCAL_REF, 'skills: [{name: slugify, version: "2.0.0"}]\n')
    expect_error("E_VERSION_CONFLICT", lambda: merged(repo, local))


def test_layers_equal_pins_agree_and_merge_into_one_item() -> None:
    repo = doc("repo", REPO_REF, 'plugins: [{name: release-tools, version: "1.2.0"}]\n')
    local = doc("local", LOCAL_REF, 'plugins: [{name: release-tools, version: "1.2.0"}]\n')
    plugin = merged(repo, local).plugins[0]
    assert (plugin.name, plugin.version, plugin.declared_by) == (
        "release-tools",
        "1.2.0",
        (REPO_REF, LOCAL_REF),
    )


@pytest.mark.parametrize("pinned_first", [True, False])
def test_layers_a_pin_in_one_layer_is_kept_when_the_other_sets_none(pinned_first: bool) -> None:
    pinned = doc("repo", REPO_REF, 'plugins: [{name: tracing, version: "2.0.0"}]\n')
    free = doc("user", "user:user.yaml", "plugins: [tracing]\n")
    order = (pinned, free) if pinned_first else (free, pinned)
    assert merged(*order).plugins[0].version == "2.0.0"


def test_layers_items_fold_in_first_seen_order_with_every_declaring_layer() -> None:
    company = doc("company", "company:c", "plugins: [b, a]\n")
    user = doc("user", "user:user.yaml", "plugins: [c, a]\n")
    plugins = merged(company, user).plugins
    assert [(p.name, p.declared_by) for p in plugins] == [
        ("b", ("company:c",)),
        ("a", ("company:c", "user:user.yaml")),
        ("c", ("user:user.yaml",)),
    ]


def test_layers_a_layer_named_twice_is_listed_once_in_declared_by() -> None:
    layer = doc("repo", REPO_REF, "plugins: [a, a]\n")
    assert merged(layer, layer).plugins[0].declared_by == (REPO_REF,)


def test_layers_a_later_layer_never_removes_an_earlier_item() -> None:
    company = doc("company", "company:c", "plugins: [a]\nskills: [s]\nagents: [codex]\n")
    user = doc("user", "user:user.yaml", "plugins: []\nskills: []\nagents: []\n")
    config = merged(company, user)
    assert [p.name for p in config.plugins] == ["a"]
    assert [s.name for s in config.skills] == ["s"]
    assert config.agents == ("codex",)


def test_layers_plugins_and_skills_of_one_name_are_folded_apart() -> None:
    layer = doc("repo", REPO_REF, 'plugins: [{name: x, version: "1.0.0"}]\nskills: [x]\n')
    config = merged(layer)
    assert [(p.kind, p.version) for p in config.plugins] == [("plugin", "1.0.0")]
    assert [(s.kind, s.version) for s in config.skills] == [("skill", None)]


def test_layers_item_agents_are_unioned_in_first_seen_order() -> None:
    first = doc("repo", REPO_REF, "plugins: [{name: a, agents: [codex]}]\n")
    second = doc("user", "user:user.yaml", "plugins: [{name: a, agents: [claude-code, codex]}]\n")
    assert merged(first, second).plugins[0].agents == ("codex", "claude-code")


@pytest.mark.parametrize("unrestricted_first", [True, False])
def test_layers_an_item_with_no_agent_list_stays_unrestricted(unrestricted_first: bool) -> None:
    open_item = doc("repo", REPO_REF, "plugins: [a]\n")
    narrow = doc("user", "user:user.yaml", "plugins: [{name: a, agents: [codex]}]\n")
    order = (open_item, narrow) if unrestricted_first else (narrow, open_item)
    assert merged(*order).plugins[0].agents is None


def test_layers_top_level_agents_and_personas_are_unions_in_first_seen_order() -> None:
    first = doc("company", "company:c", "agents: [codex, claude-code]\npersonas: [p2, p1]\n")
    second = doc("repo", REPO_REF, "agents: [cursor, codex]\npersonas: [p1, p3]\n")
    config = merged(first, second)
    assert config.agents == ("codex", "claude-code", "cursor")
    assert config.personas == ("p2", "p1", "p3")


def test_layers_scalars_are_last_wins() -> None:
    company = doc("company", "company:c", "sync: {interval_minutes: 360, auto_update: true}\n")
    user = doc("user", "user:user.yaml", "sync: {interval_minutes: 60}\n")
    local = doc("local", LOCAL_REF, "sync: {interval_minutes: 30, auto_update: false}\n")
    assert merged(company, user).sync.interval_minutes == 60
    assert merged(company, user).sync.auto_update is True
    assert merged(company, user, local).sync.interval_minutes == 30
    assert merged(company, user, local).sync.auto_update is False
    assert merged(local, company).sync.interval_minutes == 360


def test_layers_group_is_last_wins() -> None:
    repo = doc("repo", REPO_REF, "group: alpha\n")
    user = doc("user", "user:user.yaml", "group: beta\n")
    assert merged(repo, user).group == "beta"
    assert merged(user, repo).group == "alpha"
    assert merged(repo, doc("local", LOCAL_REF, "plugins: [a]\n")).group == "alpha"


def test_layers_marketplace_and_mcp_fields_are_last_wins_field_by_field() -> None:
    company = doc(
        "company",
        "company:c",
        "marketplace: {name: acme, url: 'https://a.example.com/x.git', ref: release}\n"
        "mcp: {gateway_url: 'https://gw.example.com/mcp', token_env: GW_TOKEN, "
        "allow_direct: false}\n",
    )
    local = doc("local", LOCAL_REF, "marketplace: {ref: next}\n")
    config = merged(company, local)
    assert (config.marketplace.name, config.marketplace.url, config.marketplace.ref) == (
        "acme",
        "https://a.example.com/x.git",
        "next",
    )
    assert config.mcp.gateway_url == "https://gw.example.com/mcp"
    assert config.mcp.token_env == "GW_TOKEN"
    assert config.mcp.allow_direct is False


def test_layers_an_empty_merge_has_the_documented_defaults() -> None:
    config = merge_layers(())
    assert (config.group, config.personas, config.agents) == (None, (), ())
    assert (config.plugins, config.skills) == ((), ())
    assert (config.sync.interval_minutes, config.sync.auto_update) == (360, True)
    assert (config.mcp.gateway_url, config.mcp.token_env, config.mcp.allow_direct) == (
        None,
        None,
        False,
    )
    assert (config.marketplace.name, config.marketplace.url) == (None, None)


def test_layers_the_same_item_with_two_marketplaces_is_ambiguous() -> None:
    first = doc("repo", REPO_REF, "plugins: [{name: a, marketplace: acme}]\n")
    second = doc("user", "user:user.yaml", "plugins: [{name: a, marketplace: other}]\n")
    expect_error("E_AMBIGUOUS_REF", lambda: merged(first, second))


def test_layers_merge_returns_new_objects_and_leaves_the_docs_alone() -> None:
    layer = doc("repo", REPO_REF, "plugins: [a]\n")
    before = layer.plugins
    first, second = merged(layer), merged(layer)
    assert first == second
    assert first is not second
    assert layer.plugins == before
    assert layer.plugins[0].declared_by == (REPO_REF,)
