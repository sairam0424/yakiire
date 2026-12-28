"""S05 pipeline M3, unit U1: hostile input to the `otel-env` renderer.

An endpoint, a user ref or a team ends up on a line that a person pastes into a shell, so each
refusal below is a way to smuggle a second command or a hidden value into that line. The module
under test is read through its public names only; it is also scanned (as source) for the imports
and calls that would make it impure. A test module outside the four judge-guard families: no
guard module is imported.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.telemetry.pipeline import support
from yakiire.telemetry import otel_env

LOOPBACK: Final = "http://127.0.0.1:4318"
EXPORT_LINE: Final = re.compile(r"export [A-Z_]+=")
FORBIDDEN_ROOTS: Final = frozenset(
    {
        "typer",
        "urllib",
        "urllib3",
        "socket",
        "socketserver",
        "ssl",
        "http",
        "httpx",
        "requests",
        "ftplib",
        "smtplib",
        "subprocess",
        "multiprocessing",
        "webbrowser",
        "importlib",
        "pickle",
        "jinja2",
        "pydantic",
    }
)
FORBIDDEN_YAKIIRE: Final = ("yakiire.market", "yakiire.supplychain", "yakiire.security")
ENVIRONMENT_NAMES: Final = frozenset({"environ", "getenv", "getenvb"})
SOURCE: Final = Path(otel_env.__file__).resolve()


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)


HOSTILE_ENDPOINTS: Final = (
    "",
    " ",
    "http://",
    "http://u:p@127.0.0.1:4318",
    "http://user@127.0.0.1",
    "http://127.0.0.1:4318/v1/metrics",
    "http://127.0.0.1:4318//",
    "http://127.0.0.1:4318?x=1",
    "http://127.0.0.1:4318#frag",
    "http://127.0.0.1:4318 ",
    " http://127.0.0.1:4318",
    "http://127.0.0.1 :4318",
    "http://127.0.0.1:4318\n",
    "http://127.0.0.1\nexport X=1",
    "http://127.0.0.1:4318\r",
    "http://127.0.0.1\x00",
    "http://127.0.0.1\x1b[31m",
    "http://`id`",
    "http://$(id)",
    "http://${HOME}",
    "http://127.0.0.1$x",
    'http://127.0.0.1"',
    "http://127.0.0.1'",
    "http://127.0.0.1;ls",
    "http://127.0.0.1|ls",
    "http://127.0.0.1&ls",
    "http://exämple.com",
    "http://例え.jp",
    "http://127.0.0.1:４３１８",
    "http://127.0.0.1:0",
    "http://127.0.0.1:65536",
    "http://127.0.0.1:99999",
    "http://127.0.0.1:123456",
    "http://127.0.0.1:-1",
    "http://127.0.0.1:+80",
    "http://127.0.0.1:abc",
    "http://127.0.0.1:",
    "ftp://127.0.0.1",
    "file:///etc/passwd",
    "127.0.0.1:4318",
    "//127.0.0.1",
    "HTTP://127.0.0.1",
    "http:/127.0.0.1",
    "http://-bad.example.com",
    "http://bad-.example.com",
    "http://a..b",
    "http://.example.com",
    "http://example.com.",
    "http://[::1",
    "http://::1",
    "http://[127.0.0.1]:4318",
    "http://[zz::1]",
    "http://[::1%25eth0]",
    "http://[]",
    "http://a_b.example.com",
    "http://" + "a" * 254,
    "http://" + "a" * 400,
)


@pytest.mark.parametrize("endpoint", HOSTILE_ENDPOINTS)
def test_a_hostile_endpoint_is_refused_everywhere(endpoint: str) -> None:
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.normalize_endpoint(endpoint)
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.is_loopback(endpoint)
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.render("shell", endpoint=endpoint, user_ref="ur-7", team=None)
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.env_pairs(endpoint=endpoint, user_ref="ur-7", team=None)


HOSTILE_LABELS: Final = (
    "",
    "a;b",
    "a b",
    'a"b',
    "a'b",
    "a$b",
    "a`b",
    "a,b",
    "a=b",
    "a/b",
    "a\\b",
    "a\nb",
    "ur-7\n",
    "ur-7\r",
    "ur-7 ",
    " ur-7",
    "ur-7\x00",
    "-leading-hyphen",
    ".leading-dot",
    "_leading-underscore",
    "x" * 65,
    "é",
    "ur-é",
    "ｕｒ",
    "１２３",
    "$(id)",
    "${HOME}",
)


@pytest.mark.parametrize("value", HOSTILE_LABELS)
def test_a_hostile_user_ref_is_refused(value: str) -> None:
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.validate_user_ref(value)
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.render("shell", endpoint=LOOPBACK, user_ref=value, team=None)


@pytest.mark.parametrize("value", HOSTILE_LABELS)
def test_a_hostile_team_is_refused(value: str) -> None:
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.validate_team(value)
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.render("shell", endpoint=LOOPBACK, user_ref="ur-7", team=value)


def test_an_empty_team_is_not_the_same_as_no_team() -> None:
    with pytest.raises(otel_env.OtelEnvError):
        otel_env.render("shell", endpoint=LOOPBACK, user_ref="ur-7", team="")


@pytest.mark.parametrize(
    "endpoint", [LOOPBACK, "https://collector.example.com:443", "https://[::1]"]
)
@pytest.mark.parametrize("headless", [False, True])
@pytest.mark.parametrize("team", [None, "platform"])
def test_every_output_line_is_an_export_with_no_control_character(
    endpoint: str, headless: bool, team: str | None
) -> None:
    text = otel_env.render(
        "shell", endpoint=endpoint, user_ref="ur-7", team=team, headless=headless
    )
    assert text.endswith("\n")
    for line in text.splitlines():
        assert EXPORT_LINE.match(line), line
        assert not any(ord(char) < 0x20 or ord(char) == 0x7F for char in line), line
        assert "`" not in line
        assert "$(" not in line
        assert ";" not in line
    assert "\r" not in text
    assert text.count("\n") == len(text.splitlines())


def test_only_the_headers_and_resource_values_are_quoted() -> None:
    text = otel_env.render(
        "shell", endpoint="https://collector.example.com", user_ref="ur-7", team="t1", headless=True
    )
    for line in text.splitlines():
        key = line.removeprefix("export ").split("=", 1)[0]
        quoted = '"' in line
        assert quoted is (key in {"OTEL_EXPORTER_OTLP_HEADERS", "OTEL_RESOURCE_ATTRIBUTES"}), line


def test_a_refusal_quotes_at_most_eighty_printable_characters() -> None:
    hostile = "http://" + "x" * 100 + "@TAIL-MARKER"
    with pytest.raises(otel_env.OtelEnvError) as caught:
        otel_env.normalize_endpoint(hostile)
    message = str(caught.value)
    assert "TAIL-MARKER" not in message
    assert "x" * 73 in message
    assert "x" * 74 not in message


def test_a_label_refusal_quotes_at_most_eighty_printable_characters() -> None:
    hostile = "y" * 100 + ";TAIL-MARKER"
    for check in (otel_env.validate_user_ref, otel_env.validate_team):
        with pytest.raises(otel_env.OtelEnvError) as caught:
            check(hostile)
        message = str(caught.value)
        assert "TAIL-MARKER" not in message
        assert "y" * 80 in message
        assert "y" * 81 not in message


def test_an_unknown_format_quotes_at_most_eighty_printable_characters() -> None:
    with pytest.raises(otel_env.OtelEnvError) as caught:
        otel_env.render("z" * 100, endpoint=LOOPBACK, user_ref="ur-7", team=None)
    assert "z" * 80 in str(caught.value)
    assert "z" * 81 not in str(caught.value)


@pytest.mark.parametrize("hostile", ["http://h\x1b[31mred", "a\x07b\nc", "http://h\u202eevil"])
def test_a_refusal_message_carries_no_raw_control_character(hostile: str) -> None:
    actions: tuple[Callable[[], object], ...] = (
        lambda: otel_env.normalize_endpoint(hostile),
        lambda: otel_env.validate_user_ref(hostile),
        lambda: otel_env.validate_team(hostile),
        lambda: otel_env.render(hostile, endpoint=LOOPBACK, user_ref="ur-7", team=None),
    )
    messages: list[str] = []
    for action in actions:
        with pytest.raises(otel_env.OtelEnvError) as caught:
            action()
        messages.append(str(caught.value))
    for message in messages:
        assert not any(ord(char) < 0x20 or char == "\u202e" for char in message), message


def imported_modules(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None and node.level == 0:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def test_the_module_is_pure_by_its_source() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    modules = imported_modules(tree)
    roots = {name.split(".")[0] for name in modules}
    assert not roots & FORBIDDEN_ROOTS, roots & FORBIDDEN_ROOTS
    assert not [m for m in modules if m.startswith(FORBIDDEN_YAKIIRE)]
    assert "yakiire.cli" not in modules
    assert not [m for m in modules if m.startswith("yakiire.telemetry.cli")]
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            assert node.attr not in ENVIRONMENT_NAMES, ast.dump(node)
        if isinstance(node, ast.Name):
            assert node.id not in ENVIRONMENT_NAMES | {"open", "print", "input", "exec", "eval"}
        if isinstance(node, ast.ImportFrom) and node.module == "os":
            assert not {alias.name for alias in node.names} & ENVIRONMENT_NAMES


def test_the_module_does_not_start_a_process_or_open_a_file_by_its_source() -> None:
    source = SOURCE.read_text(encoding="utf-8")
    for needle in ("os.system", ".read_text", ".write_text", ".open("):
        assert needle not in source, needle
