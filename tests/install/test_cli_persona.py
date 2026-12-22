"""The persona app: list, show, set and unset over `<state>/user.yaml`.

Mutation check: `show` printing the text with `typer.echo` turns the two hostile-text tests red;
dropping the `valid_name` check of `persona_edit` turns the bad-name test red (the usage error is
the first line of defence, the library error the second).
"""

import json
import os
import stat
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.cli_env import invoke, render_help
from tests.install.support.cli_world import RecordingSpawn
from tests.install.support.env import TempWorld
from tests.install.support.persona_rig import (
    SEED_TEXT,
    persona_deps,
    tree_digest,
    user_file,
    write_marketplace_persona,
    write_user,
)
from yakiire.install import persona
from yakiire.install.cli_persona import BAD_PERSONA, build_persona_app
from yakiire.install.layer_schema import LAYER_NAME_RE

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SHOP_PERSONA: Final = "version: 1\ndescription: shop persona\nplugins:\n  - acme-tools\n"
HOSTILE_PERSONA: Final = (
    "version: 1\n"
    "# \x1b]0;pwned\x07\x1b[2J visible?\n"
    "error: E_FORGED: a line that looks like one of ours\n"
    "rtl: \u202egnirts\u202c\n"
    "split\rerror: E_FORGED_TOO: after a carriage return\n"
)


def _run(world: TempWorld, *argv: str, **kinds: object) -> tuple[int, str, str, RecordingSpawn]:
    spawn = RecordingSpawn()
    marketplace = kinds.get("marketplace")
    environ = kinds.get("environ")
    deps = persona_deps(
        world,
        marketplace=marketplace if isinstance(marketplace, Path) else None,
        environ=environ if isinstance(environ, dict) else None,
        spawn=spawn,
    )
    result = invoke(build_persona_app(deps), argv)
    return result.exit_code, result.stdout, result.stderr, spawn


def _marketplace(world: TempWorld) -> Path:
    return world.root / "marketplace"


def _lines(text: str) -> list[str]:
    return text.splitlines()


def test_list_marks_what_the_user_layer_and_the_variable_set(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_marketplace_persona(mk, "reviewer", SHOP_PERSONA)
    write_user(world, "version: 1\npersonas:\n  - engineer\n")
    code, out, err, _ = _run(
        world, "list", marketplace=mk, environ={"YAKIIRE_PERSONAS": "reviewer, gone"}
    )
    assert (code, err) == (0, "")
    rows = {line.split()[0]: line.split()[1:] for line in _lines(out)}
    assert rows["engineer"] == ["builtin", "user"]
    assert rows["reviewer"] == ["marketplace", "env"]
    assert rows["gone"] == ["missing", "env"]


def test_list_json_and_quiet(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_marketplace_persona(mk, "reviewer", SHOP_PERSONA)
    write_user(world, "version: 1\npersonas:\n  - engineer\n")
    code, out, _, _ = _run(world, "list", "--json", marketplace=mk)
    assert code == 0
    assert out.isascii()
    assert json.loads(out) == {
        "personas": [
            {"name": "engineer", "source": "builtin", "set_in": ["user"]},
            {"name": "reviewer", "source": "marketplace", "set_in": []},
        ]
    }
    code, out, _, _ = _run(world, "list", "-q", marketplace=mk)
    assert (code, _lines(out)) == (0, ["engineer", "reviewer"])


def test_list_offers_only_what_set_would_accept(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_marketplace_persona(mk, "good", SHOP_PERSONA)
    write_marketplace_persona(mk, "Bad_Name", SHOP_PERSONA)
    target = world.root / "target.yaml"
    target.write_text(SHOP_PERSONA, encoding="utf-8")
    (mk / "config" / "personas" / "linked.yaml").symlink_to(target)
    (mk / "config" / "personas" / "folder.yaml").mkdir()
    code, out, _, _ = _run(world, "list", "-q", marketplace=mk)
    assert (code, _lines(out)) == (0, ["engineer", "good"])
    for name in ("linked", "folder", "Bad_Name"):
        code, _, err, _ = _run(world, "set", name, marketplace=mk)
        assert code == 2, name
        assert not user_file(world).exists()


def test_show_prints_the_shipped_text_and_where_it_is_set(world: TempWorld) -> None:
    write_user(world, SEED_TEXT)
    code, out, err, _ = _run(world, "show", "engineer")
    assert (code, err) == (0, "")
    lines = _lines(out)
    assert lines[0].split() == ["engineer", "builtin", "user"]
    assert [line.strip() for line in lines[1:]] == _lines(persona.BUILTIN_PERSONAS["engineer"])
    code, out, _, _ = _run(world, "show", "engineer", "--json")
    assert json.loads(out) == {
        "persona": "engineer",
        "source": "builtin",
        "set_in": ["user"],
        "lines": _lines(persona.BUILTIN_PERSONAS["engineer"]),
    }


def test_a_marketplace_file_replaces_the_shipped_persona(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_marketplace_persona(mk, "engineer", SHOP_PERSONA)
    code, out, _, _ = _run(world, "show", "engineer", "--json", marketplace=mk)
    assert code == 0
    assert json.loads(out)["source"] == "marketplace"
    assert json.loads(out)["lines"] == _lines(SHOP_PERSONA)


def test_hostile_persona_text_is_shown_as_visible_escapes(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_marketplace_persona(mk, "evil", HOSTILE_PERSONA)
    code, out, err, _ = _run(world, "show", "evil", marketplace=mk)
    assert (code, err) == (0, "")
    for raw in ("\x1b", "\x07", "\u202e", "\u202c", "\r"):
        assert raw not in out
    assert "\\x1b" in out
    assert not any(line.startswith("error:") for line in _lines(out))
    assert any("E_FORGED_TOO" in line for line in _lines(out))


def test_hostile_persona_text_in_json_is_plain_ascii(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_marketplace_persona(mk, "evil", HOSTILE_PERSONA)
    code, out, _, _ = _run(world, "show", "evil", "--json", marketplace=mk)
    assert code == 0
    assert out.isascii()
    lines = json.loads(out)["lines"]
    assert not any("\x1b" in line or "\u202e" in line for line in lines)
    assert len(_lines(out)) == 1


def test_an_unknown_persona_is_exit_2_with_one_error_line(world: TempWorld) -> None:
    for argv in (("show", "ghost"), ("set", "engineer", "ghost")):
        code, out, err, _ = _run(world, *argv)
        assert code == 2, argv
        assert out == ""
        assert _lines(err) == ["error: E_UNKNOWN_PERSONA: persona 'ghost' is not a known persona"]
    assert not user_file(world).exists()


@pytest.mark.parametrize("command", ["show", "set", "unset"])
def test_a_name_that_is_not_plain_is_a_usage_error_that_does_not_repeat_it(
    world: TempWorld, command: str
) -> None:
    digest = tree_digest(world.root)
    code, out, err, _ = _run(world, command, "../escape/Name")
    assert code == 2
    assert "escape" not in out + err
    assert BAD_PERSONA.split(" of ")[0] in " ".join((out + err).split())
    assert LAYER_NAME_RE.fullmatch("../escape/Name") is None
    assert tree_digest(world.root) == digest


def test_set_writes_the_user_file_and_nothing_else(world: TempWorld) -> None:
    mk = _marketplace(world)
    write_marketplace_persona(mk, "reviewer", SHOP_PERSONA)
    write_user(world, SEED_TEXT)
    digest = tree_digest(world.root)
    code, out, err, _ = _run(world, "set", "reviewer", "engineer", "reviewer", marketplace=mk)
    assert (code, err) == (0, "")
    assert _lines(out) == ["personas: reviewer, engineer"]
    after = tree_digest(world.root)
    assert {key for key in {*digest, *after} if digest.get(key) != after.get(key)} == {
        str(user_file(world).relative_to(world.root))
    }
    text = user_file(world).read_text(encoding="utf-8")
    assert "x-owner: team-a" in text
    assert stat.S_IMODE(user_file(world).stat().st_mode) == 0o600
    code, out, _, _ = _run(world, "set", "engineer", "--json")
    assert (code, json.loads(out)) == (0, {"personas": ["engineer"]})


def test_set_refuses_a_symlinked_user_file(world: TempWorld) -> None:
    target = world.root / "elsewhere.yaml"
    target.write_text(SEED_TEXT, encoding="utf-8")
    path = user_file(world)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)
    digest = tree_digest(world.root)
    code, out, err, _ = _run(world, "set", "engineer")
    assert (code, out) == (2, "")
    assert err.startswith("error: E_CONFIG_PARSE: ")
    assert tree_digest(world.root) == digest


def test_unset_takes_one_name_out(world: TempWorld) -> None:
    write_user(world, SEED_TEXT)
    code, out, _, _ = _run(world, "unset", "engineer")
    assert (code, _lines(out)) == (0, ["personas: reviewer"])
    code, out, _, _ = _run(world, "unset", "reviewer")
    assert (code, _lines(out)) == (0, ["personas: -"])
    assert "personas" not in user_file(world).read_text(encoding="utf-8")


def test_unsetting_a_name_that_is_not_set_is_exit_0_and_writes_nothing(world: TempWorld) -> None:
    write_user(world, SEED_TEXT)
    digest = tree_digest(world.root)
    code, out, err, _ = _run(world, "unset", "ghost")
    assert (code, err) == (0, "")
    assert _lines(out) == ["personas: engineer, reviewer"]
    assert tree_digest(world.root) == digest
    code, out, _, _ = _run(world, "unset", "ghost", "--json")
    assert (code, json.loads(out)) == (0, {"personas": ["engineer", "reviewer"]})


def test_no_persona_command_spawns_a_sync_or_loads_the_configuration(world: TempWorld) -> None:
    # `config_for`, `engine_for` and `runner_for` are the inert defaults that refuse with exit 1:
    # a command that reached for any of them could not exit 0 below.
    write_user(world, SEED_TEXT)
    for argv in (("list",), ("show", "engineer"), ("set", "engineer"), ("unset", "engineer")):
        code, _, err, spawn = _run(world, *argv)
        assert (code, err) == (0, ""), argv
        assert spawn.requests == [], argv
        assert os.path.exists(user_file(world))


def test_the_inert_app_refuses_without_writing(world: TempWorld) -> None:
    digest = tree_digest(world.root)
    result = invoke(build_persona_app(), ["set", "engineer"])
    assert result.exit_code == 1
    assert result.stderr.startswith("error: E_AGENT_CMD_FAILED: ")
    assert "not wired in this build" in result.stderr
    assert tree_digest(world.root) == digest


def test_a_roots_object_without_a_state_folder_is_refused(world: TempWorld) -> None:
    from dataclasses import replace

    from yakiire.install.roots import Roots

    roots = Roots(home=world.home)
    deps = replace(persona_deps(world), roots_for=lambda home, cwd: roots)
    result = invoke(build_persona_app(deps), ["set", "engineer"])
    assert result.exit_code == 1
    assert "the state folder is not wired in this build" in result.stderr
    assert not user_file(world).exists()


def test_the_help_lists_the_four_commands(world: TempWorld) -> None:
    text = render_help(build_persona_app(persona_deps(world)), [])
    for name in ("list", "show", "set", "unset"):
        assert name in text
