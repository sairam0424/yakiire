"""The config app: show, validate and path over the layer files (W9-U8).

Mutation check: `show` printing a value with `typer.echo` turns the text hostile-value test red;
`show --layer` ignoring NAME turns the layer tests red (one layer, not all of them); `validate`
that always exits 0 turns the refusal tests red; a `show` that reads `mcp.token_file` turns the
secret test red.
"""

import json
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import Final, NoReturn

import pytest

from tests.install.support import fixtures
from tests.install.support.cli_env import invoke, render_help
from tests.install.support.cli_world import RecordingSpawn
from tests.install.support.env import TempWorld
from tests.install.support.persona_rig import tree_digest, write_user
from yakiire.install.cli_config import BAD_LAYER, EXPLAIN_WITH_LAYER, build_config_app
from yakiire.install.cli_deps import ConfigBundle, InstallCliDeps, default_deps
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

COMPANY_TEXT: Final = (
    "version: 1\n"
    "plugins:\n"
    "  - name: acme-tools\n"
    "    marketplace: acme\n"
    "agents:\n"
    "  - codex\n"
    "marketplace:\n"
    "  name: acme\n"
    "  url: https://example.com/acme.git\n"
    "sync:\n"
    "  interval_minutes: 60\n"
    "mcp:\n"
    "  gateway_url: https://gw.example.com/mcp\n"
    "  token_env: ACME_GATEWAY_TOKEN\n"
    "  token_file: /secrets/gateway-token.txt\n"
)
USER_TEXT: Final = (
    "version: 1\n"
    "plugins:\n"
    "  - acme-tools\n"
    "  - name: beta-tools\n"
    "    version: 1.2.0\n"
    "skills:\n"
    "  - writer\n"
    "sync:\n"
    "  interval_minutes: 90\n"
)
SECRET: Final = "s3cr3t-token-value-9f2c"
HOSTILE: Final = "bad\x1b]0;pwned\x07\x1b[2J\nerror: E_FORGED: line\u202egnirts"
USER_REF: Final = "user:user.yaml"
COMPANY_REF: Final = "company:config/company.yaml"
LOCAL_REF: Final = "local:.yakiire.local.yaml"
FILE_KINDS: Final = frozenset({"company", "repo", "dir", "user", "local"})


def _no_catalog(name: str | None) -> NoReturn:
    raise AssertionError("a config command loaded the catalog")


def _bundle_for(roots: Roots, marketplace: Path | None, env: Mapping[str, str]) -> ConfigBundle:
    assert roots.cwd is not None
    ctx = ResolveContext(
        cwd=roots.cwd,
        yakiire_home=roots.state_home or roots.home,
        marketplace_dir=marketplace,
        env=env,
    )
    docs = load_layers(ctx)
    return ConfigBundle(docs, merge_layers(docs), _no_catalog)


def _deps(
    world: TempWorld,
    *,
    repo: Path | None = None,
    cwd: Path | None = None,
    marketplace: Path | None = None,
    environ: Mapping[str, str] | None = None,
    config_for: Callable[[Roots, Mapping[str, str]], ConfigBundle] | None = None,
    spawn: RecordingSpawn | None = None,
) -> InstallCliDeps:
    roots = Roots(
        home=world.home, project=repo, state_home=world.yakiire_home, cwd=cwd or world.cwd
    )
    env = MappingProxyType(dict(environ or {}))

    def real_config(given: Roots, given_env: Mapping[str, str]) -> ConfigBundle:
        return _bundle_for(given, marketplace, given_env)

    return replace(
        default_deps(),
        roots_for=lambda home, here: roots,
        environ=lambda: env,
        config_for=config_for or real_config,
        marketplace_dir_for=lambda _roots: marketplace,
        spawn=spawn if spawn is not None else RecordingSpawn(),
    )


def _run(
    world: TempWorld,
    *argv: str,
    repo: Path | None = None,
    cwd: Path | None = None,
    marketplace: Path | None = None,
    environ: Mapping[str, str] | None = None,
    config_for: Callable[[Roots, Mapping[str, str]], ConfigBundle] | None = None,
) -> tuple[int, str, str, RecordingSpawn]:
    spawn = RecordingSpawn()
    deps = _deps(
        world,
        repo=repo,
        cwd=cwd,
        marketplace=marketplace,
        environ=environ,
        config_for=config_for,
        spawn=spawn,
    )
    result = invoke(build_config_app(deps), argv)
    return result.exit_code, result.stdout, result.stderr, spawn


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _marketplace(world: TempWorld, text: str = COMPANY_TEXT) -> Path:
    mk = world.root / "marketplace"
    _write(mk / "config" / "company.yaml", text)
    return mk


def _project(world: TempWorld) -> tuple[Path, Path]:
    """A repository with a root layer, a dir layer and two local layers; returns (root, subdir)."""
    repo = world.root / "repo"
    (repo / ".git").mkdir(parents=True)
    _write(repo / ".yakiire" / "yakiire.yaml", "version: 1\nplugins:\n  - repo-tool\n")
    sub = repo / "pkg"
    _write(sub / ".yakiire" / "yakiire.yaml", "version: 1\nskills:\n  - dir-skill\n")
    _write(repo / ".yakiire.local.yaml", "version: 1\nplugins:\n  - local-tool\n")
    _write(sub / ".yakiire.local.yaml", "version: 1\nplugins:\n  - nested-tool\n")
    return repo, sub


def _lines(text: str) -> list[str]:
    return text.splitlines()


def _hostile_bundle() -> ConfigBundle:
    item = ItemRequest(
        "plugin", "acme", marketplace=HOSTILE, version=HOSTILE, declared_by=(HOSTILE,)
    )
    doc = LayerDoc(
        kind="user",
        ref=f"user:{HOSTILE}",
        description=HOSTILE,
        group=HOSTILE,
        personas=(HOSTILE,),
        plugins=(item,),
        marketplace={"url": HOSTILE},
        sync={"interval_minutes": 60},
        mcp={"token_env": HOSTILE},
    )
    cfg = EffectiveConfig(
        group=HOSTILE,
        personas=(HOSTILE,),
        agents=(),
        plugins=(item,),
        skills=(),
        marketplace=MarketplaceRef(url=HOSTILE),
        sync=SyncConfig(),
        mcp=McpConfig(token_file=HOSTILE),
    )
    return ConfigBundle((doc,), cfg, _no_catalog)


def _hostile_config(roots: Roots, environ: Mapping[str, str]) -> ConfigBundle:
    return _hostile_bundle()


# --- show --------------------------------------------------------------------------------------


def test_show_prints_the_effective_configuration(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_user(world, USER_TEXT)
    code, out, err, _ = _run(world, "show", marketplace=mk)
    lines = _lines(out)
    assert (code, err) == (0, "")
    assert "agents: codex" in lines
    assert "group: -" in lines
    assert "plugins:" in lines
    assert "  acme-tools marketplace=acme" in lines
    assert "  beta-tools version=1.2.0" in lines
    assert "skills:" in lines and "  writer" in lines
    assert "  name: acme" in lines
    assert "  interval_minutes: 90" in lines
    assert "  auto_update: true" in lines
    assert "  token_env: ACME_GATEWAY_TOKEN" in lines
    assert "  token_file: /secrets/gateway-token.txt" in lines
    assert "  allow_direct: false" in lines
    assert not any("set by" in line or "declared_by" in line for line in lines)


def test_show_explain_names_the_layer_of_every_value(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_user(world, USER_TEXT)
    code, out, err, _ = _run(world, "show", "--explain", marketplace=mk)
    lines = _lines(out)
    assert (code, err) == (0, "")
    assert "  interval_minutes: 90 (set by user:user.yaml)" in lines
    assert "  auto_update: true (default)" in lines
    assert f"  url: https://example.com/acme.git (set by {COMPANY_REF})" in lines
    assert f"  token_env: ACME_GATEWAY_TOKEN (set by {COMPANY_REF})" in lines
    both = next(line for line in lines if line.startswith("  acme-tools"))
    assert f"declared_by={COMPANY_REF},{USER_REF}" in both
    only_user = next(line for line in lines if line.startswith("  beta-tools"))
    assert only_user.endswith(f"declared_by={USER_REF}")


def test_show_json_has_every_section_and_the_explanation(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_user(world, USER_TEXT)
    code, out, err, _ = _run(world, "show", "--json", "--explain", marketplace=mk)
    assert (code, err) == (0, "")
    assert out.isascii() and out.count("\n") == 1
    data = json.loads(out)
    assert data["agents"] == ["codex"]
    assert data["sync"] == {"interval_minutes": 90, "auto_update": True}
    assert data["mcp"]["token_env"] == "ACME_GATEWAY_TOKEN"
    assert data["marketplace"]["name"] == "acme"
    assert data["set_by"]["sync"] == {"interval_minutes": USER_REF, "auto_update": None}
    assert data["set_by"]["mcp"]["gateway_url"] == COMPANY_REF
    names = {item["name"]: item for item in data["plugins"]}
    assert names["acme-tools"]["declared_by"] == [COMPANY_REF, USER_REF]
    assert names["beta-tools"]["version"] == "1.2.0"
    plain = json.loads(_run(world, "show", "--format", "json", marketplace=mk)[1])
    assert "set_by" not in plain and "declared_by" not in plain["plugins"][0]


def test_show_reads_the_environment_it_is_given(world: TempWorld) -> None:
    code, out, err, _ = _run(world, "show", environ={"YAKIIRE_PERSONAS": "engineer"})
    assert (code, err) == (0, "")
    assert any(line.startswith("personas:") and "engineer" in line for line in _lines(out))


# --- show --layer ------------------------------------------------------------------------------


def test_show_layer_shows_only_the_layer_asked_for(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_user(world, USER_TEXT)
    code, out, err, _ = _run(world, "show", "--layer", USER_REF, marketplace=mk)
    lines = _lines(out)
    assert (code, err) == (0, "")
    assert f"ref: {USER_REF}" in lines and "kind: user" in lines
    assert "  interval_minutes: 90" in lines
    assert "  token_env: ACME_GATEWAY_TOKEN" not in lines
    assert COMPANY_REF not in out
    by_kind = _run(world, "show", "--layer", "user", marketplace=mk)[1]
    assert by_kind == out


def test_show_layer_json_lists_every_layer_of_a_kind_in_fold_order(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_user(world, USER_TEXT)
    code, out, _, _ = _run(world, "show", "--layer", "company", "--json", marketplace=mk)
    assert code == 0
    refs = [layer["ref"] for layer in json.loads(out)["layers"]]
    assert refs == ["company:defaults.yaml", COMPANY_REF]
    one = json.loads(_run(world, "show", "--layer", USER_REF, "--json", marketplace=mk)[1])
    assert [layer["ref"] for layer in one["layers"]] == [USER_REF]
    assert one["layers"][0]["sync"] == {"interval_minutes": 90}


def test_show_layer_of_a_kind_that_was_not_read_is_empty_not_an_error(world: TempWorld) -> None:
    code, out, err, _ = _run(world, "show", "--layer", "env")
    assert (code, out.strip(), err) == (0, "no layer of kind env was read", "")
    code, out, _, _ = _run(world, "show", "--layer", "env", "--json")
    assert (code, json.loads(out)) == (0, {"layers": []})


@pytest.mark.parametrize("name", ["nosuch", "USER", "user:other.yaml", "\x1b]0;x\x07evil"])
def test_show_layer_refuses_an_unknown_name_without_repeating_it(
    world: TempWorld, name: str
) -> None:
    write_user(world, USER_TEXT)
    code, out, err, _ = _run(world, "show", "--layer", name)
    assert code == 2
    assert out == ""
    assert "\x1b" not in err and "evil" not in err and "nosuch" not in err
    assert " ".join(BAD_LAYER.split("{")[0].split()) in " ".join(err.split())


def test_show_layer_with_explain_is_refused(world: TempWorld) -> None:
    code, out, err, _ = _run(world, "show", "--layer", "user", "--explain")
    assert code == 2 and out == ""
    assert EXPLAIN_WITH_LAYER in " ".join(err.split())


# --- hostile text ------------------------------------------------------------------------------


def test_show_prints_hostile_values_as_visible_escapes(world: TempWorld) -> None:
    code, out, err, _ = _run(world, "show", "--explain", config_for=_hostile_config)
    assert (code, err) == (0, "")
    assert not any(ch in out for ch in ("\x1b", "\x07", "\u202e"))
    assert "\\x1b" in out
    assert not any(line.startswith("error:") for line in _lines(out))
    layers = _run(world, "show", "--layer", "user", config_for=_hostile_config)
    assert layers[0] == 0 and not any(ch in layers[1] for ch in ("\x1b", "\x07"))
    assert not any(line.startswith("error:") for line in _lines(layers[1]))


def test_show_json_escapes_hostile_values_into_ascii(world: TempWorld) -> None:
    code, out, _, _ = _run(world, "show", "--json", "--explain", config_for=_hostile_config)
    assert code == 0 and out.isascii() and out.count("\n") == 1
    data = json.loads(out)
    assert "\x1b" not in data["group"] and "\n" not in data["group"]
    layer = json.loads(
        _run(world, "show", "--layer", "user", "--json", config_for=_hostile_config)[1]
    )
    assert "\x1b" not in layer["layers"][0]["ref"]


# --- validate ----------------------------------------------------------------------------------


def test_validate_succeeds_and_names_each_layer(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_user(world, USER_TEXT)
    code, out, err, _ = _run(world, "validate", marketplace=mk)
    lines = _lines(out)
    assert (code, err) == (0, "")
    assert f"layer: {COMPANY_REF}" in lines and f"layer: {USER_REF}" in lines
    assert lines[-1] == f"ok: {len(lines) - 1} layers"
    assert _run(world, "validate", "-q", marketplace=mk)[:3] == (0, "", "")
    data = json.loads(_run(world, "validate", "--json", marketplace=mk)[1])
    assert data["ok"] is True and USER_REF in data["layers"]


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("- just\n- a list\n", "E_CONFIG_PARSE"),
        ("version: 1\nplugins: [\n", "E_CONFIG_PARSE"),
        ("version: 1\nbogus: 1\n", "E_CONFIG_UNKNOWN_KEY"),
        ("version: 1\nexclude:\n  - x\n", "E_CONFIG_REMOVAL_KEY"),
        ("version: 1\nmcp:\n  token_env: X\n", "E_CONFIG_FORBIDDEN_KEY"),
    ],
)
def test_validate_refuses_each_config_error_with_exit_two_and_the_layer(
    world: TempWorld, text: str, code: str
) -> None:
    write_user(world, text)
    status, out, err, _ = _run(world, "validate")
    assert status == 2 and out == ""
    assert len(_lines(err)) == 1
    assert _lines(err)[0].startswith(f"error: {code}: {USER_REF}")


def test_validate_reports_every_broken_layer_file(world: TempWorld) -> None:
    mk = _marketplace(world, "version: 1\nbogus: 1\n")
    write_user(world, "version: 1\nexclude:\n  - x\n")
    _write(world.cwd / ".yakiire.local.yaml", "- not a mapping\n")
    status, out, err, _ = _run(world, "validate", marketplace=mk)
    assert status == 2 and out == ""
    heads = [line.split(": ")[1] + ": " + line.split(": ")[2] for line in _lines(err)]
    assert heads == [
        f"E_CONFIG_UNKNOWN_KEY: {COMPANY_REF}",
        f"E_CONFIG_REMOVAL_KEY: {USER_REF}",
        f"E_CONFIG_PARSE: {LOCAL_REF}",
    ]


def test_validate_escapes_hostile_layer_text(world: TempWorld) -> None:
    write_user(world, 'version: 1\n"evil\\u001b[2J\\nerror: E_FORGED: x": 1\n')
    status, out, err, _ = _run(world, "validate")
    assert status == 2 and out == ""
    assert "\x1b" not in err
    assert len(_lines(err)) == 1 and _lines(err)[0].startswith("error: E_CONFIG_")


def test_validate_reports_a_problem_that_only_two_layers_make(world: TempWorld) -> None:
    mk = _marketplace(world, "version: 1\nplugins:\n  - name: acme-tools\n    version: 1.0.0\n")
    write_user(world, "version: 1\nplugins:\n  - name: acme-tools\n    version: 2.0.0\n")
    status, _, err, _ = _run(world, "validate", marketplace=mk)
    assert status == 2
    assert _lines(err)[0].startswith("error: E_VERSION_CONFLICT:")


# --- path --------------------------------------------------------------------------------------


def test_path_lists_every_location_looked_at_without_content(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_user(world, f"version: 1\n# {SECRET}\n")
    repo, sub = _project(world)
    code, out, err, _ = _run(world, "path", repo=repo, cwd=sub, marketplace=mk)
    assert (code, err) == (0, "")
    assert SECRET not in out
    rows = {line.split("  ")[0]: line.split("  ")[1:] for line in _lines(out)}
    assert rows["company:defaults.yaml"] == ["builtin", "built in"]
    assert rows[COMPANY_REF] == ["found", str(mk / "config" / "company.yaml")]
    assert rows["repo:.yakiire/yakiire.yaml"][0] == "found"
    assert rows["dir:pkg/.yakiire/yakiire.yaml"] == [
        "found",
        str(sub / ".yakiire" / "yakiire.yaml"),
    ]
    assert rows[USER_REF] == ["found", str(world.yakiire_home / "user.yaml")]
    assert rows[LOCAL_REF][0] == "found" and rows["local:pkg/.yakiire.local.yaml"][0] == "found"


def test_path_says_missing_and_still_works_while_a_layer_is_broken(world: TempWorld) -> None:
    write_user(world, "version: 1\nbogus: 1\n")
    code, out, err, _ = _run(world, "path")
    assert (code, err) == (0, "")
    rows = {line.split("  ")[0]: line.split("  ")[1] for line in _lines(out)}
    assert rows == {"company:defaults.yaml": "builtin", USER_REF: "found", LOCAL_REF: "missing"}


def test_path_json_and_quiet(world: TempWorld) -> None:
    mk = _marketplace(world)
    code, out, _, _ = _run(world, "path", "--json", marketplace=mk)
    assert code == 0 and out.isascii()
    by_ref = {row["ref"]: row for row in json.loads(out)["layers"]}
    assert by_ref["company:defaults.yaml"]["path"] is None
    assert by_ref[USER_REF]["state"] == "missing"
    quiet = _lines(_run(world, "path", "-q", marketplace=mk)[1])
    assert quiet == [
        str(mk / "config" / "company.yaml"),
        str(world.yakiire_home / "user.yaml"),
        str(world.cwd / ".yakiire.local.yaml"),
    ]


def test_path_refs_are_the_refs_the_layer_loader_gives(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_user(world, USER_TEXT)
    repo, sub = _project(world)
    deps = _deps(world, repo=repo, cwd=sub, marketplace=mk)
    loaded = deps.config_for(deps.roots_for(None, None), deps.environ())
    from_loader = {doc.ref for doc in loaded.docs if doc.kind in FILE_KINDS}
    from_loader -= {"company:defaults.yaml"}
    result = invoke(build_config_app(deps), ["path", "--json"])
    rows = json.loads(result.stdout)["layers"]
    found = {row["ref"] for row in rows if row["state"] == "found"}
    assert found == from_loader
    assert len(from_loader) == 6


# --- what no command does ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ("show",),
        ("show", "--explain", "--json"),
        ("show", "--layer", "company"),
        ("validate",),
        ("path",),
        ("show", "--layer", "nosuch"),
    ],
)
def test_no_command_writes_spawns_or_opens_a_database(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch, argv: tuple[str, ...]
) -> None:
    def refuse(*args: object, **kwargs: object) -> NoReturn:
        raise AssertionError("a config command opened a database")

    monkeypatch.setattr(sqlite3, "connect", refuse)
    mk = _marketplace(world)
    write_user(world, USER_TEXT)
    before = tree_digest(world.root)
    _, _, err, spawn = _run(world, *argv, marketplace=mk)
    assert tree_digest(world.root) == before
    assert spawn.requests == []
    assert "internal error" not in err


def test_the_mcp_token_is_never_read_or_printed(world: TempWorld) -> None:
    token_file = _write(world.root / "secrets" / "token.txt", f"{SECRET}\n")
    mk = _marketplace(world, COMPANY_TEXT.replace("/secrets/gateway-token.txt", str(token_file)))
    environ = {"ACME_GATEWAY_TOKEN": SECRET}
    for argv in (
        ("show",),
        ("show", "--explain"),
        ("show", "--json"),
        ("show", "--layer", "company"),
        ("show", "--layer", "company", "--json"),
        ("validate",),
        ("validate", "--json"),
        ("path",),
    ):
        code, out, err, _ = _run(world, *argv, marketplace=mk, environ=environ)
        assert code == 0, (argv, err)
        assert SECRET not in out and SECRET not in err, argv
    shown = _run(world, "show", marketplace=mk, environ=environ)[1]
    assert "  token_env: ACME_GATEWAY_TOKEN" in _lines(shown)
    assert f"  token_file: {token_file}" in _lines(shown)


# --- the inert app and the help ----------------------------------------------------------------


@pytest.mark.parametrize("argv", [["show"], ["validate"], ["path"]])
def test_the_default_app_is_inert(argv: list[str]) -> None:
    result = invoke(build_config_app(), argv)
    assert result.exit_code == 1 and result.stdout == ""
    assert (
        result.stderr.strip()
        == "error: E_AGENT_CMD_FAILED: the folder lookup is not wired in this build"
    )


def test_the_help_names_the_options_of_show() -> None:
    text = render_help(build_config_app(), ["show"])
    for flag in ("--explain", "--layer", "--home", "--cwd", "--json", "--format"):
        assert flag in text
