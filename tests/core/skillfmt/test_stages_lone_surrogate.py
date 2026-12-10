"""A stage report never raises on text that is not valid Unicode (F01, S01 5.3).

A skill read from disk is strict UTF-8, but one parsed from text can hold a lone surrogate (a
caller's string, or a YAML `"\\ud800"` escape). The report counts such a character as the three
bytes `surrogatepass` gives it, the way the token estimate does, instead of failing the whole run
with an encoding error. The other stage tests use valid text only.
"""

from yakiire.core.skillfmt.parser import parse_text
from yakiire.core.skillfmt.stages import stage1_from, stage_report

LONE_SURROGATE = "\ud800"
SURROGATE_BYTES = 3  # what `surrogatepass` writes for one of them


def test_a_body_with_a_lone_surrogate_is_measured_and_does_not_raise() -> None:
    parsed = parse_text(f"---\nname: a\ndescription: d\n---\n{LONE_SURROGATE}\n", dir_name="a")
    report = stage_report(parsed)
    assert report.stage2 is not None
    assert report.stage2.body_bytes == SURROGATE_BYTES + len("\n")
    assert report.stage2.body_lines == 1


def test_a_listing_with_a_lone_surrogate_is_measured_and_does_not_raise() -> None:
    text = '---\nname: a\ndescription: "x\\ud800"\n---\nbody\n'
    parsed = parse_text(text, dir_name="a")
    assert parsed.frontmatter is not None
    assert parsed.frontmatter["description"] == "x" + LONE_SURROGATE
    stage1 = stage1_from(parsed)
    assert stage1 is not None
    assert stage1.description_chars == len("x" + LONE_SURROGATE)
    assert stage1.listing_text_bytes == len("a: x") + SURROGATE_BYTES
