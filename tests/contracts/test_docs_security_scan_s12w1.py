"""SECURITY.md says what a scan writes, starts and trusts now that `scan` has options.

The scan used to write nothing at all, and the policy said so in three places. `scan skill` and
`scan plugin` now take `--output`, `--record`, `--home`, `--baseline`, `--tier` and
`--skillspector`, so "the scan writes nothing" is true only by default. What is pinned here:

* every sentence of SECURITY.md that says `scan` writes nothing says under what condition (a
  report with `--output`, a run with `--record`) and says that SkillSpector, which `--skillspector`
  starts, also writes its report to a private temporary folder;
* the vulnerability list covers the baseline, the optional scanner and the state folder;
* the section on data says what each option writes, reads and starts, and which one starts a
  program, and the process bullet names SkillSpector next to `claude`;
* the limits say that a baseline counts only with a verified approval, name the tiers that ignore
  it (read from the code), say that the chain of the ledger has no key, and say what the adapter
  of SkillSpector is trusted with and that the program may send data to OSV;
* the sentence about what the scan stores says that a recorded run stores more;
* the `doctor` bullet no longer says that no switch of `config.yaml` does anything: the two
  switches of SkillSpector decide whether `--skillspector` may start it (checked against the code),
  and the other switches still do nothing.

The ledger tests tie each inline code token of these sentences to the code; this file ties what
the sentences promise.
"""

from typing import Final

import pytest

from tests.contracts.test_docs_support import read_doc, section, squash
from yakiire.core.settings import ScannerSettings, Settings, SkillSpectorSettings
from yakiire.security.baseline import BASELINE_IGNORED_TIERS, TIERS
from yakiire.supplychain.skillspector import is_enabled

SECURITY: Final = "SECURITY.md"
VULNERABILITY: Final = "What counts as a vulnerability"
DATA: Final = "What yakiire does with your data"
LIMITS: Final = "Known limits (these are documented behaviour, not bugs)"
WRITES_NOTHING: Final = "`scan` writes nothing"
CONDITION: Final = "unless you pass `--output` or `--record`"
SKILLSPECTOR_REPORT: Final = (
    "(with `--skillspector`, SkillSpector also writes its report to a private temporary folder "
    "that is removed afterwards)"
)
READING_START: Final = "- `lint check` and the `scan` commands read the folders you name"
HOSTILE: Final = "What a hostile folder cannot make them do"
WRITE_START: Final = "- **Make them write anywhere.**"
OPTIONS_START: Final = "- `scan skill` and `scan plugin` write and send only what you ask for."
PROCESS_START: Final = "- yakiire starts no outside program"
VULNERABILITY_START: Final = "- `yakiire scan` letting a baseline suppress"
BASELINE_START: Final = "- **A scan baseline is only as trustworthy as the state folder.**"
ADAPTER_START: Final = (
    "- **SkillSpector is a program of its own, and it is off until you turn it on"
)
DOCTOR_START: Final = "- `yakiire doctor` reads `config.yaml`"
SWITCHES_STALE: Final = "none of them does anything yet"
SWITCHES_TRUE: Final = (
    "(only `scanner.skillspector.enabled` and `scanner.skillspector.osv_ack` do anything yet: "
    "with `--skillspector` they decide whether `scan` may start SkillSpector, and the other "
    "switches still do nothing)"
)


def _bullet(title: str, start: str) -> str:
    """The text of the one bullet of the section `title` that starts with `start`, squashed."""
    lines = [
        line for line in section(read_doc(SECURITY), title).splitlines() if line.startswith(start)
    ]
    assert len(lines) == 1, f"{len(lines)} bullets of {title!r} start with {start!r}"
    return squash(lines[0])


def test_every_sentence_that_says_scan_writes_nothing_gives_the_condition() -> None:
    sentences = squash(read_doc(SECURITY)).split(". ")
    saying = [sentence for sentence in sentences if WRITES_NOTHING in sentence]
    assert len(saying) >= 2, "the two places that say what a scan writes are gone"
    unqualified = [sentence for sentence in saying if CONDITION not in sentence]
    assert not unqualified, unqualified


def test_every_sentence_that_says_scan_writes_nothing_names_the_skillspector_report() -> None:
    sentences = squash(read_doc(SECURITY)).split(". ")
    saying = [sentence for sentence in sentences if WRITES_NOTHING in sentence]
    assert len(saying) >= 2, "the two places that say what a scan writes are gone"
    silent = [sentence for sentence in saying if SKILLSPECTOR_REPORT not in sentence]
    assert not silent, silent


def test_the_reading_bullet_gives_both_conditions_of_the_scan() -> None:
    bullet = _bullet(DATA, READING_START)
    assert (
        f"{WRITES_NOTHING} {CONDITION} {SKILLSPECTOR_REPORT}, and starts no program and makes no "
        "network connection unless you pass `--skillspector`; the next bullet says what these "
        "options do." in bullet
    )


def test_the_hostile_folder_section_gives_the_condition_and_the_report() -> None:
    bullet = _bullet(HOSTILE, WRITE_START)
    assert (
        f"{WRITES_NOTHING} {CONDITION}, and then only what they name {SKILLSPECTOR_REPORT}."
        in bullet
    )


def test_the_vulnerability_list_covers_the_scan_options() -> None:
    listed = squash(section(read_doc(SECURITY), VULNERABILITY))
    assert (
        "writing anything that `lint` or `yakiire scan` was not asked to write with `--output` "
        "or `--record` (the private temporary report of SkillSpector with `--skillspector` aside)"
        in listed
    )
    bullet = _bullet(VULNERABILITY, VULNERABILITY_START)
    assert "without a verified approval in the ledger of the state folder" in bullet
    assert "starting SkillSpector without `--skillspector`" in bullet
    assert "a state folder that is not yours or that group or others can use" in bullet


@pytest.mark.parametrize(
    "needle",
    (
        "`--output` writes the report to the file you name instead of standard output",
        "a link or a folder as the destination is refused before the scan runs",
        "`--record` stores the run in `yakiire.db` in the state folder",
        "with `--tier` it also appends a scan event to the ledger of that folder",
        "has to be yours and private",
        "only `--record` creates a state folder that is missing",
        "not that it is your default folder",
        "`--skillspector` is the only option that starts a program",
    ),
)
def test_the_data_section_says_what_each_scan_option_does(needle: str) -> None:
    assert needle in _bullet(DATA, OPTIONS_START)


def test_the_process_bullet_names_skillspector_next_to_claude() -> None:
    bullet = _bullet(DATA, PROCESS_START)
    assert "`claude` is Claude Code's own program and what it does is not under" in bullet
    assert (
        "`skillspector` when you pass `--skillspector` to `scan skill` or `scan plugin`" in bullet
    )
    assert bullet.index("`skillspector`") < bullet.index("and `claude` when you pass")


def test_the_baseline_limit_names_the_tiers_that_ignore_the_file() -> None:
    bullet = _bullet(LIMITS, BASELINE_START)
    ignoring, _, counting = bullet.partition("ignore the file")
    assert counting, "the bullet no longer says which tiers ignore the file"
    for tier in BASELINE_IGNORED_TIERS:
        assert f"`{tier}`" in ignoring
        assert f"`{tier}`" not in counting
    for tier in set(TIERS) - set(BASELINE_IGNORED_TIERS):
        assert f"`{tier}`" in counting
        assert f"`{tier}`" not in ignoring


@pytest.mark.parametrize(
    "needle",
    (
        "holds a baseline event for the hash of that exact file",
        "the scan says `baseline_unapproved`",
        "It detects a row that was changed while the hashes after it were not recomputed, and "
        "a mirror file that does not match the database, but it cannot stop someone",
        "The chain has no key.",
        "recomputing every hash and every mirror line, and that forges an approval",
        "not that it is your default folder",
        "The command that records an approval asks for your own terminal, so a baseline "
        "suppresses nothing until it is approved there.",
    ),
)
def test_the_baseline_limit_says_what_an_approval_is_worth(needle: str) -> None:
    assert needle in _bullet(LIMITS, BASELINE_START)


@pytest.mark.parametrize(
    "needle",
    (
        "only through its own process helper (`core.proc`)",
        "a fixed argument list that keeps its language model off",
        "the variables `PATH` and `HOME` of your environment and no other",
        "a private working folder that is removed afterwards",
        "may send hashes and the names of the dependencies it finds to the OSV service",
        "yakiire neither sees nor limits that",
        "whoever can write its `config.yaml` can turn the scanner on",
        "never lower them",
        "without the flag it never runs, whatever the config says",
    ),
)
def test_the_adapter_limit_says_what_skillspector_is_trusted_with(needle: str) -> None:
    assert needle in _bullet(LIMITS, ADAPTER_START)


def test_the_secrets_limit_says_a_recorded_run_stores_more() -> None:
    text = squash(read_doc(SECURITY))
    assert "and without `--record` the scan stores nothing." in text
    assert "and the scan stores nothing." not in text
    assert "or a database that `--record` wrote, can test guesses" in text


def test_no_sentence_says_that_no_switch_of_the_config_does_anything() -> None:
    assert SWITCHES_STALE not in squash(read_doc(SECURITY))


def test_the_doctor_bullet_says_which_switches_of_the_config_do_something() -> None:
    bullet = _bullet(DATA, DOCTOR_START)
    assert SWITCHES_STALE not in bullet
    assert (
        "because the switches it holds are meant to widen what yakiire may do " + SWITCHES_TRUE
        in bullet
    )


@pytest.mark.parametrize(
    ("enabled", "osv_ack", "starts"),
    ((False, False, False), (True, False, False), (False, True, False), (True, True, True)),
)
def test_the_two_switches_the_doctor_bullet_names_decide_whether_skillspector_may_start(
    enabled: bool, osv_ack: bool, starts: bool
) -> None:
    skillspector = SkillSpectorSettings(enabled=enabled, osv_ack=osv_ack)
    settings = Settings(scanner=ScannerSettings(skillspector=skillspector))
    assert is_enabled(settings) is starts
