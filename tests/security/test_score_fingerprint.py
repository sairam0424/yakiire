"""The fingerprint of a finding (S12 5.3): the identity a baseline will use to recognise it.

`sha256(rule_id NUL file NUL line_digest [NUL note])`, where the digest is the sha256 of the
stripped matched line (of the file's bytes for a finding on the file as a whole) and the note is
added only when it is not empty, so that the golden of the spec, EXEC-001 on
`scripts/install.sh`, holds while two findings of one rule on one line (a plain one and a decoded
one, or one per capability) stay apart. The formula is recomputed here with `hashlib`, not copied
from the module.
"""

import hashlib

import pytest

from tests.security.score_helpers import F02_LINE, FRONTMATTER
from yakiire.security.rules.view import line_digest
from yakiire.security.score import fingerprint

SPEC_GOLDEN = "857c64a398a8cff907748b51ff291a4827e53aab53958b2b13074a3a7d31427d"
F02_LINE_DIGEST = hashlib.sha256(F02_LINE.encode()).hexdigest()
DIGEST = "ab" * 32
HEX = "0123456789abcdef"


def _expected(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8", errors="surrogatepass")).hexdigest()


def test_the_spec_golden_for_exec_001_on_the_install_script_holds() -> None:
    assert fingerprint("SCAN-EXEC-001", "scripts/install.sh", F02_LINE_DIGEST) == SPEC_GOLDEN


def test_the_digest_the_rules_make_is_the_one_of_the_golden() -> None:
    assert line_digest(F02_LINE) == F02_LINE_DIGEST
    assert fingerprint("SCAN-EXEC-001", "scripts/install.sh", line_digest(F02_LINE)) == SPEC_GOLDEN


def test_the_fingerprint_is_the_sha256_of_rule_file_and_digest_joined_by_nul() -> None:
    assert fingerprint("SCAN-NET-001", "a/b.py", DIGEST) == _expected(
        "SCAN-NET-001", "a/b.py", DIGEST
    )


def test_a_note_is_added_after_a_nul_and_an_empty_note_adds_nothing() -> None:
    with_note = fingerprint("SCAN-NET-001", "a.py", DIGEST, "decoded")
    assert with_note == _expected("SCAN-NET-001", "a.py", DIGEST, "decoded")
    assert fingerprint("SCAN-NET-001", "a.py", DIGEST, "") == fingerprint(
        "SCAN-NET-001", "a.py", DIGEST
    )
    assert with_note != fingerprint("SCAN-NET-001", "a.py", DIGEST)


def test_the_fingerprint_is_64_lowercase_hex_characters() -> None:
    found = fingerprint("SCAN-NET-001", "a.py", DIGEST, "x")
    assert len(found) == 64
    assert set(found) <= set("0123456789abcdef")


@pytest.mark.parametrize(
    "other",
    [
        ("SCAN-NET-002", "a.py", DIGEST, ""),
        ("SCAN-NET-001", "b.py", DIGEST, ""),
        ("SCAN-NET-001", "a.py", "cd" * 32, ""),
        ("SCAN-NET-001", "a.py", DIGEST, "decoded"),
    ],
)
def test_changing_any_one_part_changes_the_fingerprint(other: tuple[str, str, str, str]) -> None:
    assert fingerprint(*other) != fingerprint("SCAN-NET-001", "a.py", DIGEST)


def test_the_parts_are_kept_apart_by_the_nul_not_run_together() -> None:
    assert fingerprint("SCAN-NET-001", "ab", DIGEST) != fingerprint("SCAN-NET-001a", "b", DIGEST)


def test_a_file_name_with_a_lone_surrogate_does_not_raise() -> None:
    """`os.fsdecode` gives such a name for a file name that is not UTF-8."""
    name = "scripts/\udcff.sh"
    found = fingerprint("SCAN-NET-001", name, DIGEST)
    assert found == _expected("SCAN-NET-001", name, DIGEST)
    assert found != fingerprint("SCAN-NET-001", "scripts/\udcfe.sh", DIGEST)


@pytest.mark.parametrize(
    "digest",
    ["", "ab" * 31, "ab" * 33, "AB" * 32, "g" * 64, "ab" * 31 + "a ", " " + "ab" * 31 + "a"],
)
def test_a_digest_that_is_not_64_lowercase_hex_characters_is_refused(digest: str) -> None:
    with pytest.raises(ValueError, match="64 lowercase"):
        fingerprint("SCAN-NET-001", "a.py", digest)


@pytest.mark.parametrize("character", [chr(code) for code in range(256) if chr(code) not in HEX])
def test_one_character_outside_the_lowercase_hex_alphabet_is_refused_anywhere(
    character: str,
) -> None:
    """Every one of the 256 first code points that is not a lowercase hex digit, first and last."""
    for digest in (character + "a" * 63, "a" * 63 + character):
        with pytest.raises(ValueError, match="64 lowercase"):
            fingerprint("SCAN-NET-001", "a.py", digest)


def test_the_refusal_of_a_digest_says_what_a_digest_is_and_shows_the_one_given() -> None:
    with pytest.raises(ValueError) as refused:
        fingerprint("SCAN-NET-001", "a.py", "XYZ")
    assert str(refused.value) == "the line digest must be 64 lowercase hex characters: 'XYZ'"


@pytest.mark.parametrize("character", list(HEX))
def test_every_lowercase_hex_digit_is_accepted_in_a_digest(character: str) -> None:
    assert fingerprint("SCAN-NET-001", "a.py", character * 64) == _expected(
        "SCAN-NET-001", "a.py", character * 64
    )


def test_the_doc_001_fingerprint_of_fixture_f02_matches_the_lane_harness() -> None:
    """The digest of a finding on the file as a whole is the sha256 of the file's bytes.

    The value comes from the plan's harness (the spec prints `<64 hex>` there), and this
    formula reproduces it: SKILL.md of F02 is the frontmatter and `# Demo`, `Installs the tool.`.
    """
    skill = (FRONTMATTER + "# Demo\nInstalls the tool.\n").encode()
    digest = hashlib.sha256(skill).hexdigest()
    found = fingerprint("SCAN-DOC-001", "SKILL.md", digest, "network")
    assert found == "ba70d1f8a6fc21d90b4b553d306c7dc4825677f34fcd80e7232ff1b101fe843e"
