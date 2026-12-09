"""The eight frontmatter forms that SECURITY.md says the scanner cannot see: seven shown here.

The scanner reads the frontmatter of a SKILL.md with a reader of its own that is not a YAML
parser. Five of the forms below are read by the linter, which parses real YAML, and not by the
scanner; the two that use a YAML alias are not read by the linter either, which refuses an alias
as an error (SK-FM-003), so a skill that holds one fails the lint gate while the scanner stays
silent. If the scanner learns to see one of them, the sentence in SECURITY.md that lists it has to
go and the test turns red; if a form is added to the list there, it needs a row here (the count is
pinned). The plain form is the control: both see it.

The eighth form hides a value, not a key (a tool named in `allowed-tools` inside double quotes with
an escape), and is shown in `test_docs_blind_spot_count.py`, which also ties the number in the
documents to the forms of both files.
"""

from dataclasses import dataclass
from typing import Final

import pytest

from yakiire.core.skillfmt.parser import parse_text
from yakiire.security.frontmatter import read_frontmatter

HIDDEN_FORMS: Final = 8
VALUE_FORMS: Final = 1  # the eighth form, shown in test_docs_blind_spot_count.py
ALIAS_MESSAGE: Final = "YAML aliases are not allowed in the frontmatter"


@dataclass(frozen=True, slots=True)
class Form:
    label: str
    block: str
    key: str


def _skill(block: str) -> str:
    return f"---\n{block}\n---\nbody\n"


LOADED_BY_THE_LINTER: Final = (
    Form("one flow mapping", "{name: demo, hooks: {}}", "hooks"),
    Form("an escape", 'name: demo\n"ho\\u006fks": {}', "hooks"),
    Form("explicit", "name: demo\n? hooks\n: {}", "hooks"),
    Form("node properties", "&anchor\n  name: demo\n  hooks: {}", "hooks"),
    Form("merge key", "name: demo\n<<: {hooks: {}}", "hooks"),
)
REFUSED_BY_THE_LINTER: Final = (
    Form("an alias for a value", "x: &a Bash\nallowed-tools: *a", "allowed-tools"),
    Form("an alias used as a key", "name: &h hooks\n*h : {}", "hooks"),
)
PLAIN: Final = Form("plain", "name: demo\nhooks: {}", "hooks")


def test_the_two_lists_and_the_value_form_hold_eight_forms() -> None:
    key_forms = len(LOADED_BY_THE_LINTER) + len(REFUSED_BY_THE_LINTER)
    assert key_forms + VALUE_FORMS == HIDDEN_FORMS


@pytest.mark.parametrize("form", LOADED_BY_THE_LINTER, ids=lambda form: form.label)
def test_a_key_in_this_form_is_loaded_by_the_linter_and_missed_by_the_scanner(form: Form) -> None:
    parsed = parse_text(_skill(form.block), dir_name="demo")
    assert parsed.frontmatter is not None
    assert form.key in parsed.frontmatter
    assert form.key not in read_frontmatter(_skill(form.block)).keys


@pytest.mark.parametrize("form", REFUSED_BY_THE_LINTER, ids=lambda form: form.label)
def test_a_form_with_an_alias_is_refused_by_the_linter_and_not_read_by_the_scanner(
    form: Form,
) -> None:
    parsed = parse_text(_skill(form.block), dir_name="demo")
    assert parsed.frontmatter is None
    assert [item.message for item in parsed.diagnostics] == [ALIAS_MESSAGE]
    seen = read_frontmatter(_skill(form.block))
    assert seen.ok
    if form.key == "allowed-tools":
        assert seen.allowed_tools == ("*a",)  # the alias itself, which names no tool
    else:
        assert form.key not in seen.keys


def test_the_plain_form_is_seen_by_both() -> None:
    parsed = parse_text(_skill(PLAIN.block), dir_name="demo")
    assert parsed.frontmatter is not None and PLAIN.key in parsed.frontmatter
    assert PLAIN.key in read_frontmatter(_skill(PLAIN.block)).keys
