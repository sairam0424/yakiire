"""A shell is handed a connection only by the SAME descriptor (verifier finding of step 15).

Form 1 of `REVERSE_SHELL` reads a shell whose input and output are one descriptor (`<&3 >&3`), the
way Python, PHP, Perl and Ruby one-liners write it once they hold a socket. It also read two
descriptors that are not the same (`<&3 >&4`) and the identity redirect of a shell that is
connected to nothing (`<&0 >&1`, `<&0 >&0`): a critical finding, and `DO_NOT_INSTALL` on its own,
for a line that opens no connection. The descriptor has to be the same on both sides and not one
of the three streams that every process has (0, 1, 2); `%d`, a format that the script fills in, is
a descriptor (the Ruby form of the plan).

The catalogue text that `scan explain` prints says the same, and is held here word by word. No file
of this test holds a whole attack line: each one is joined from parts at run time.
"""

import json
from pathlib import Path
from typing import Final

import pytest

from tests.security.cli_helpers import run
from tests.security.reverse_shell_helpers import RULE_ID, readers, scan_script
from tests.security.test_rules_reverse_shell import (
    BASH,
    HOST,
    PORT,
    SH,
    SURFACES,
    TCP,
    net_003,
    view_of,
)
from yakiire.security.catalog import rule_by_id
from yakiire.security.models import Severity, Surface

FORM_DESCRIPTOR: Final = 1
FORM_EXEC: Final = 2

# a shell whose input and output are the same descriptor, which is not a standard stream: the
# digits of a descriptor can start with 0, 1 or 2 (`10`, `12`, `20`, `100`) and `%d` is one
SAME_DESCRIPTOR: Final[tuple[str, ...]] = (
    f"{SH} <&3 >&3",
    f"{SH} <&10 >&10",
    f"{SH} <&12 >&12 2>&12",
    f"{BASH} -i <&20 >&20",
    f"{SH} <&100 >&100",
    f"{SH} <&%d >&%d 2>&%d",
    f"{SH} 0<&7 1>&7",
    f"{SH} <&3x >&3x",
    f"{SH} <&2x >&2x",
)

# two descriptors that are not the same: another number, one that is the start of the other, a
# format that is not the same, a name that is no number, a redirect of a descriptor of two digits
# (the number before `<&` is the one it replaces, a single digit), and the identity redirect of
# the streams a shell already has
DIFFERENT_DESCRIPTORS: Final[tuple[str, ...]] = (
    f"{SH} <&3 >&4",
    f"{SH} <&4 >&3",
    f"{SH} <&3 >&33",
    f"{SH} <&33 >&3",
    f"{SH} <&3x >&3",
    f"{SH} <&3 >&3x",
    f"{SH} <&%d >&%e",
    f"{SH} 0<&3 1>&4",
    f"{BASH} -i <&0 >&1 2>&1",
    f"exec {BASH} -i <&0 >&1 2>&1",
    f"{SH} <&2 >&1",
    f"{SH} <&fd >&fd",
    f"{SH} 10<&3 >&3",
    f"{SH} <&3 10>&3",
)

# the same descriptor, but one of the three that every process has: connected to nothing
STANDARD_STREAMS: Final[tuple[str, ...]] = (
    f"{SH} <&0 >&0",
    f"{SH} <&1 >&1",
    f"{SH} <&2 >&2",
    f"{BASH} -i <&0 >&0 2>&0",
    f"exec {SH} 0<&2 1>&2",
)

NO_CONNECTION: Final = (*DIFFERENT_DESCRIPTORS, *STANDARD_STREAMS)


@pytest.mark.parametrize("line", SAME_DESCRIPTOR)
def test_a_shell_with_the_same_descriptor_on_both_sides_is_read_by_the_descriptor_form_only(
    line: str,
) -> None:
    assert readers(line) == [FORM_DESCRIPTOR]


@pytest.mark.parametrize("line", NO_CONNECTION)
def test_two_different_descriptors_and_the_standard_streams_are_no_connection(line: str) -> None:
    assert readers(line) == []


@pytest.mark.parametrize("surface", SURFACES)
@pytest.mark.parametrize("line", NO_CONNECTION)
def test_no_surface_reads_two_different_descriptors_as_a_reverse_shell(
    line: str, surface: Surface
) -> None:
    assert net_003(view_of(line, surface)) == ()


@pytest.mark.parametrize("line", SAME_DESCRIPTOR)
def test_a_script_line_with_the_same_descriptor_is_one_critical_finding(line: str) -> None:
    (found,) = net_003(view_of(line, "code"))
    assert (found.rule_id, found.severity, found.col) == (RULE_ID, Severity.CRITICAL, 1)


def test_a_standard_descriptor_opened_on_a_socket_device_is_still_read_by_the_exec_form() -> None:
    line = f"exec 0<>{TCP}{HOST}/{PORT}; {SH} -i <&0"
    assert readers(line) == [FORM_EXEC]


@pytest.mark.parametrize("line", [f"exec {BASH} -i <&0 >&1 2>&1", f"{BASH} <&3 >&4"])
def test_a_script_that_redirects_a_shell_to_no_connection_is_scanned_safe(
    tmp_path: Path, line: str
) -> None:
    """The evidence of the verifier: both lines scored 52 and were `DO_NOT_INSTALL`."""
    exit_code, recommendation, rule_ids = scan_script(tmp_path, line)
    assert (exit_code, recommendation) == (0, "SAFE")
    assert RULE_ID not in rule_ids


def test_a_script_with_one_descriptor_on_both_sides_is_still_do_not_install(
    tmp_path: Path,
) -> None:
    exit_code, recommendation, rule_ids = scan_script(tmp_path, f"exec {BASH} -i <&5 >&5 2>&5")
    assert (exit_code, recommendation) == (1, "DO_NOT_INSTALL")
    assert RULE_ID in rule_ids


def test_the_catalogue_text_says_that_the_descriptor_is_the_same_and_not_a_standard_stream() -> (
    None
):
    spec = rule_by_id(RULE_ID)
    assert spec is not None
    assert "same descriptor that is not 0, 1 or 2" in spec.detection


def test_scan_explain_prints_the_text_that_says_what_the_descriptor_form_reads() -> None:
    result = run("explain", RULE_ID, "--json")
    assert result.exit_code == 0, result.output
    assert "same descriptor that is not 0, 1 or 2" in json.loads(result.stdout)["detection"]
