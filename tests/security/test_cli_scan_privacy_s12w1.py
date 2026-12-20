"""F10, the privacy canary of the scan options, through the real root app (S12-B, wave 1).

A secret-shaped token is built when the test runs (never a committed literal) and planted in a
scanned skill and in a scanned plugin. Every option that stores or shows a report is then run over
it: `--record` with `--tier` (the database and the ledger mirror are written), `--output` and
`--json`. The token, and two fragments of it, must be absent from standard output, standard error,
the `--output` file and every file below the five watched folders: `yakiire.db`, its `-wal`,
`-shm` and `-journal` files and `security/ledger.jsonl` among them. The run must have found the
secret (SCAN-SECRET-001), so that the absence is not the absence of a finding, and must have
recorded the run, so that the files are not empty ones.

With a stand-in `skillspector` first on PATH and the HOME config enabling it, the stand-in writes a
report whose message and file name hold the token, an escape character and a bidirectional override.
What comes back in `--json` standard output and in the `--output` file is redacted and holds no
control, format, surrogate or line-separator character; what the child printed never arrives; and
the child saw an environment of exactly PATH and HOME, never a canary variable of the parent.
"""

import hashlib
import json
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import invoke, write_plugin, write_skill
from tests.supplychain.test_skillspector_run_s12p2 import (
    CANARY,
    INTERPRETER_NAMES,
    Fake,
    good_report,
    install,
    issue,
)

PRIVATE_HOME_MODE: Final = 0o700
ENABLING: Final = "scanner:\n  skillspector:\n    enabled: true\n    osv_ack: true\n"
SECRET_RULE: Final = "SCAN-SECRET-001"
UNSAFE_CATEGORIES: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
ENV_CANARY_NAME: Final = "YAKIIRE_PRIVACY_CANARY_VARIABLE"
ENV_CANARY_VALUE: Final = "env-canary-value-3f9a"
ESCAPE: Final = "\x1b[31m"
BIDI_OVERRIDE: Final = "\u202e"


@dataclass(frozen=True, slots=True, eq=False)
class Sandbox:
    """Fresh folders: HOME, YAKIIRE_HOME (`state`, mode 0700), the working folder, TMPDIR, the
    `targets` folder and `root`, the folder that holds them all."""

    root: Path
    home: Path
    state: Path
    cwd: Path
    tmp: Path
    targets: Path

    def watched(self) -> dict[str, Path]:
        return {
            "home": self.home,
            "state": self.state,
            "cwd": self.cwd,
            "tmp": self.tmp,
            "targets": self.targets,
        }


@pytest.fixture
def sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    folders = {name: tmp_path / name for name in ("home", "state", "cwd", "tmp", "targets")}
    for folder in folders.values():
        folder.mkdir()
    folders["state"].chmod(PRIVATE_HOME_MODE)
    for name, key in (("home", "HOME"), ("state", "YAKIIRE_HOME"), ("tmp", "TMPDIR")):
        monkeypatch.setenv(key, str(folders[name]))
    monkeypatch.chdir(folders["cwd"])
    return Sandbox(root=tmp_path, **folders)


@pytest.fixture
def token() -> str:
    """A GitHub-token-shaped secret, built here from a digest and never written as a literal."""
    return "gh" + "p_" + hashlib.sha256(b"yakiire-scan-privacy-canary").hexdigest()[:36]


def _fragments(token: str) -> tuple[str, ...]:
    return (token, token[4:], token[10:34])


def _target_with_secret(sandbox: Sandbox, kind: str, token: str) -> Path:
    if kind == "skill":
        files = {
            "references/notes.md": f"Notes: {token}\n".encode(),
            "scripts/use.py": f'KEY = "{token}"\n'.encode(),
        }
        return write_skill(sandbox.targets, "demo", files=files)
    return write_plugin(
        sandbox.targets, "plug", files={"skills/one/scripts/use.py": f'KEY = "{token}"\n'.encode()}
    )


def _files_below(sandbox: Sandbox, skip: Path) -> dict[str, bytes]:
    """Every regular file below the watched folders except those of the scanned target."""
    found: dict[str, bytes] = {}
    for name, folder in sandbox.watched().items():
        for path in sorted(folder.rglob("*")):
            if path.is_symlink() or not path.is_file() or skip in path.parents:
                continue
            found[f"{name}/{path.relative_to(folder).as_posix()}"] = path.read_bytes()
    return found


def _unsafe_characters(text: str) -> list[str]:
    """The characters of `text` that a terminal could act on (a line feed is the line end)."""
    return [
        f"U+{ord(char):04X}"
        for char in text
        if char != "\n" and unicodedata.category(char) in UNSAFE_CATEGORIES
    ]


# --- the secret planted in the scanned target ---------------------------------------------------


@pytest.mark.parametrize("to_file", [True, False], ids=["output-file", "stdout"])
@pytest.mark.parametrize("flags", [["--json"], []], ids=["json", "text"])
@pytest.mark.parametrize("kind", ["skill", "plugin"])
def test_the_secret_is_in_no_stream_no_report_file_and_no_store_file(
    sandbox: Sandbox, token: str, kind: str, flags: list[str], to_file: bool
) -> None:
    target = _target_with_secret(sandbox, kind, token)
    report = sandbox.cwd / "out" / "report"
    argv = ["scan", kind, str(target), "--record", "--tier", "domain", *flags]
    if to_file:
        report.parent.mkdir()
        argv += ["--output", str(report)]
    run = invoke(*argv)
    assert run.exit_code in (0, 1), run.stderr
    assert "note: recorded run " in run.stderr
    shown = report.read_text(encoding="utf-8") if to_file else run.stdout
    assert SECRET_RULE in shown
    assert (run.stdout == "") is to_file
    for fragment in _fragments(token):
        assert fragment not in run.stdout
        assert fragment not in run.stderr
        assert fragment not in shown
    files = _files_below(sandbox, target)
    assert any(name.endswith("yakiire.db") for name in files)
    assert any(name.endswith("security/ledger.jsonl") for name in files)
    for name, data in files.items():
        for fragment in _fragments(token):
            assert fragment.encode("utf-8") not in data, name


# --- the outside scanner ------------------------------------------------------------------------


def _hostile_message(token: str) -> str:
    return f"it loads {token} and then {ESCAPE}shows red {BIDI_OVERRIDE}gnp.exe"


def _hostile_file() -> str:
    return f"scripts/{ESCAPE}run{BIDI_OVERRIDE}.py"


@pytest.fixture
def fake(sandbox: Sandbox, token: str, monkeypatch: pytest.MonkeyPatch) -> Fake:
    """A stand-in `skillspector` first (and alone) on PATH, a HOME config that enables it and a
    canary variable in the environment of the process."""
    folder = sandbox.root / "fake"
    folder.mkdir()
    found = install(
        folder,
        report=good_report(
            recommendation="CAUTION",
            score=40,
            severity="MEDIUM",
            issues=[
                issue(
                    rule_id="P1",
                    severity="HIGH",
                    finding=_hostile_message(token),
                    file=_hostile_file(),
                )
            ],
        ),
    )
    sandbox.state.joinpath("config.yaml").write_text(ENABLING, encoding="utf-8")
    monkeypatch.setenv("PATH", str(found.bin_dir))
    monkeypatch.setenv(ENV_CANARY_NAME, ENV_CANARY_VALUE)
    return found


def _verdict_of(result: object) -> dict[str, object] | None:
    """`external.skillspector` of one result document, None when no verdict was merged."""
    assert isinstance(result, dict)
    external = result["external"]
    assert isinstance(external, dict)
    verdict = external["skillspector"]
    if verdict is None:
        return None
    assert isinstance(verdict, dict)
    return {str(key): value for key, value in verdict.items()}


def _external(document: dict[str, object]) -> dict[str, object]:
    """The verdict of a report line: of the skill itself, or of the plugin root, where the one
    run of the scanner is merged (the skills inside a plugin carry none)."""
    if "plugin" not in document:
        verdict = _verdict_of(document)
    else:
        verdict = _verdict_of(document["plugin"])
        skills = document["skills"]
        assert isinstance(skills, list) and skills
        assert [_verdict_of(each) for each in skills] == [None] * len(skills)
    assert verdict is not None
    return verdict


def _only_issue(verdict: dict[str, object]) -> dict[str, object]:
    issues = verdict["issues"]
    assert isinstance(issues, list) and len(issues) == 1
    found = issues[0]
    assert isinstance(found, dict)
    return {str(key): value for key, value in found.items()}


def _assert_came_back_safe(text: str, token: str) -> None:
    """`text` (a report) holds the verdict with the message redacted and every unsafe character
    of the stand-in's report made visible."""
    assert _unsafe_characters(text) == []
    for fragment in _fragments(token):
        assert fragment not in text
    assert CANARY not in text
    verdict = _external(json.loads(text.splitlines()[0]))
    assert verdict["recommendation"] == "CAUTION"
    found = _only_issue(verdict)
    message = found["message"]
    assert isinstance(message, str)
    assert "<redacted" in message and "shows red" in message
    assert ESCAPE not in message and BIDI_OVERRIDE not in message
    shown_file = found["file"]
    assert isinstance(shown_file, str)
    assert shown_file.startswith("scripts/") and shown_file != _hostile_file()
    assert ESCAPE not in shown_file and BIDI_OVERRIDE not in shown_file


@pytest.mark.parametrize("kind", ["skill", "plugin"])
def test_a_hostile_external_report_comes_back_redacted_and_display_safe_in_json(
    sandbox: Sandbox, fake: Fake, token: str, kind: str
) -> None:
    target = write_skill(sandbox.targets) if kind == "skill" else write_plugin(sandbox.targets)
    run = invoke("scan", kind, str(target), "--skillspector", "--json")
    assert run.exit_code == 0, run.stderr
    assert fake.ran
    _assert_came_back_safe(run.stdout, token)
    assert "note: skillspector CAUTION, 1 issue(s); --json shows them" in run.stderr
    assert _unsafe_characters(run.stderr) == []
    for fragment in _fragments(token):
        assert fragment not in run.stderr


def test_the_same_report_is_redacted_and_display_safe_in_the_output_file_and_the_store(
    sandbox: Sandbox, fake: Fake, token: str
) -> None:
    target = write_skill(sandbox.targets)
    report = sandbox.cwd / "out" / "report"
    report.parent.mkdir()
    run = invoke(
        "scan",
        "skill",
        str(target),
        "--skillspector",
        "--json",
        "--record",
        "--tier",
        "domain",
        "--output",
        str(report),
    )
    assert run.exit_code == 0, run.stderr
    assert run.stdout == ""
    _assert_came_back_safe(report.read_text(encoding="utf-8"), token)
    assert _unsafe_characters(run.stderr) == []
    files = _files_below(sandbox, target)
    assert any(name.endswith("yakiire.db") for name in files)
    for name, data in files.items():
        for fragment in _fragments(token):
            assert fragment.encode("utf-8") not in data, name
        assert CANARY.encode("utf-8") not in data, name


def test_the_child_environment_never_carries_a_canary_variable(
    sandbox: Sandbox, fake: Fake, token: str
) -> None:
    run = invoke("scan", "skill", str(write_skill(sandbox.targets)), "--skillspector")
    assert run.exit_code == 0, run.stderr
    seen = fake.seen()
    names = set(seen["env_names"]) - INTERPRETER_NAMES
    assert names == {"PATH", "HOME"}
    assert ENV_CANARY_NAME not in names
    assert seen["home"] == str(sandbox.home)
    assert ENV_CANARY_VALUE not in json.dumps(seen)
    assert ENV_CANARY_VALUE not in run.stdout + run.stderr
    assert CANARY not in run.stdout + run.stderr
