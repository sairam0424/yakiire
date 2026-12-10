"""The edges of the link scan: blanks, the characters a target may hold and the shapes it may take.

`references` finds a link by a scan of the line, not by a Markdown parser (see `rules.links`), so
the tests below hold each edge of that scan: a line led by blanks, a target padded with blanks, the
characters that end a plain target, the title after a target, a link definition and its label, a
URL scheme, and a percent escape after a path. Each expectation is `(line, column, written)`.
"""

import pytest

from yakiire.core.lint.rules.links import references

type Found = list[tuple[int, int, str]]

FIRST_BODY_LINE = 5


def _found(text: str, first_line: int = 1, base: str = "") -> Found:
    return [(r.line, r.col, r.written) for r in references(text, first_line, base=base)]


# --- lines led by blanks -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("   [a](docs/a.md)\n", [(1, 8, "docs/a.md")]),
        ("\t[a](docs/a.md)\n", [(1, 6, "docs/a.md")]),
        ("   [a]: docs/a.md\n", [(1, 9, "docs/a.md")]),
        ("    run scripts/a.py\n", [(1, 9, "scripts/a.py")]),
        ("\n\n[a](docs/a.md)\n", [(3, 5, "docs/a.md")]),
        ("\t\n \n[a]: docs/a.md\n", [(3, 6, "docs/a.md")]),
    ],
)
def test_a_name_after_blanks_keeps_its_own_line_and_column(text: str, expected: Found) -> None:
    assert _found(text) == expected


def test_the_blank_lines_before_a_name_count_in_its_line_number() -> None:
    assert _found("\n\n[a](docs/a.md)\n", FIRST_BODY_LINE) == [
        (FIRST_BODY_LINE + 2, 5, "docs/a.md")
    ]


@pytest.mark.parametrize("count", [12, 20, 60])
@pytest.mark.parametrize("blank", [" ", "\t"], ids=["spaces", "tabs"])
def test_a_link_inside_inline_code_is_no_link_however_far_the_line_is_indented(
    blank: str, count: int
) -> None:
    assert _found(f"{blank * count}`[a](docs/a.md)`\n") == []
    assert _found(f"{blank * count}``[a](<docs/a b.md>)``\n") == []


@pytest.mark.parametrize("blank", ["    ", "\t", " \t "], ids=["four spaces", "a tab", "mixed"])
def test_a_bracket_after_the_link_marker_is_not_the_bracket_that_opens_it(blank: str) -> None:
    assert _found(f"{blank}](<[x.md>)\n") == []
    assert _found(f"{blank}](docs/a.md) [b]\n") == []


@pytest.mark.parametrize("indent", ["    ", "\t", " \t"], ids=["four spaces", "a tab", "mixed"])
def test_a_definition_that_is_indented_by_four_columns_or_a_tab_is_no_definition(
    indent: str,
) -> None:
    assert _found(f"{indent}[a]: docs/a.md\n") == []


@pytest.mark.parametrize("blanks", ["\n\n", "\t\n", " \n\n"], ids=["newlines", "tab", "mixed"])
def test_blank_lines_before_a_fence_do_not_move_the_fence(blanks: str) -> None:
    text = f"{blanks}```\n[a](<docs/a b.md>)\n```\n[b](<docs/c d.md>)\n"
    lines = blanks.count("\n") + 4
    assert _found(text) == [(lines, 6, "docs/c d.md")]


# --- targets padded with blanks ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("[a](<scripts/z.py >)\n", [(1, 6, "scripts/z.py ")]),
        ("[a](< scripts/z.py>)\n", [(1, 6, " scripts/z.py"), (1, 7, "scripts/z.py")]),
        ("[a](< /etc/x>)\n", [(1, 6, " /etc/x")]),
        ("[a](< https://x>)\n", [(1, 6, " https://x")]),
        ("[a](< a.md#top>)\n", [(1, 6, " a.md")]),
        ("[a](<a.md >)\n", [(1, 6, "a.md ")]),
        ("[a](<\ta.md\t>)\n", [(1, 6, "\ta.md\t")]),
        ("[a](<a.md >#x)\n", []),
        ("[a](<  >)\n", []),
        ("[a](<\t>)\n", []),
        ("[a]: <  >\n", []),
    ],
)
def test_the_blanks_of_a_target_in_angle_brackets_are_part_of_the_name(
    text: str, expected: Found
) -> None:
    assert _found(text) == expected


@pytest.mark.parametrize("blank", [" ", "  ", "\t", " \t "], ids=["1", "2", "tab", "mixed"])
def test_blanks_around_a_plain_target_are_not_part_of_it(blank: str) -> None:
    text = f"[a]({blank}docs/a.md{blank})\n"
    assert _found(text) == [(1, 5 + len(blank), "docs/a.md")]


@pytest.mark.parametrize("blank", [" ", "\t", " \t "], ids=["a space", "a tab", "mixed"])
def test_the_folder_a_link_is_taken_from_keeps_its_blanks(blank: str) -> None:
    base = f"{blank}refs{blank}"
    found = [(r.line, r.col, r.resolved.rel) for r in references("[a](b.md)\n", 1, base=base)]
    assert found == [(1, 5, f"{base}/b.md")]


# --- the characters a plain target holds -------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("[a](docs/f(1).md)", [(1, 5, "docs/f(1).md")]),
        ("[a](docs/f1).md)", [(1, 5, "docs/f1")]),
        ("[a](docs/f()).md)", [(1, 5, "docs/f()")]),
        ("[a](docs/f(1.md)", []),
        ("[a](docs/(x.md)", []),
        ("[a](docs/<x.md)", []),
        ("[a](docs/x>.md)", []),
        ("[a](docs/[x.md)", []),
        ("[a](docs/x].md)", []),
        ("[a](docs/a b.md)", []),
        ("[a](docs/a\tb.md)", []),
        ("[a](docs/f(a b).md)", []),
        ("[a](docs/f(x\ty).md)", []),
        ("[a](docs/f(<).md)", []),
        ("[a](docs/f(>).md)", []),
        ("[a](docs/f([).md)", []),
        ("[a](docs/f(]).md)", []),
        ("[a](docs/f(().md)", []),
    ],
)
def test_a_plain_target_ends_at_a_blank_a_bracket_or_an_unbalanced_parenthesis(
    text: str, expected: Found
) -> None:
    assert _found(text + "\n") == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("[a](<docs/a b.md>)", [(1, 6, "docs/a b.md")]),
        ("[a](<docs/a(b.md>)", [(1, 6, "docs/a(b.md")]),
        ("[a](<docs/<x.md>)", []),
        ("[a](<docs/x>y.md>)", []),
        ("[a](<>)", []),
        ("[a]()", []),
    ],
)
def test_a_target_in_angle_brackets_holds_blanks_and_parentheses_but_no_angle_bracket(
    text: str, expected: Found
) -> None:
    assert _found(text + "\n") == expected


@pytest.mark.parametrize(
    "text",
    ["[a]( docs/a.md)", "[a](\tdocs/a.md)", "[a](docs/a.md )", "[a](docs/a.md\t)"],
)
def test_blanks_inside_the_parentheses_of_a_link_are_skipped(text: str) -> None:
    ((_, _, written),) = _found(text + "\n")
    assert written == "docs/a.md"


# --- the title after a target ------------------------------------------------------------------


@pytest.mark.parametrize(
    "tail",
    [
        ' "t"',
        " 't'",
        ' ""',
        " ''",
        '\t"t"',
        "\t't'",
        ' "t"\t',
        " 't' ",
        ' "it\'s"',
        " 'say \"x\"'",
        '  "two blanks"',
    ],
)
def test_a_title_after_a_target_in_angle_brackets_is_part_of_the_link(tail: str) -> None:
    assert _found(f"[a](<docs/a.md>{tail})\n") == [(1, 6, "docs/a.md")]


@pytest.mark.parametrize(
    "tail",
    [
        '"t"',
        "'t'",
        ' "t" and "u"',
        " 't' and 'u'",
        ' "t',
        " 't",
        ' t"',
        ' "t"x',
    ],
)
def test_a_title_the_scan_cannot_take_makes_no_link(tail: str) -> None:
    assert _found(f"[a](<docs/a.md>{tail})\n") == []


# --- a link definition -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("[a]: docs/a.md", [(1, 6, "docs/a.md")]),
        ("[a]:\tdocs/a.md", [(1, 6, "docs/a.md")]),
        ("[a]:docs/a.md", [(1, 5, "docs/a.md")]),
        ("[a b]: docs/a.md", [(1, 8, "docs/a.md")]),
        ("[ a ]: docs/a.md", [(1, 8, "docs/a.md")]),
        ("[a\\]b]: docs/a.md", [(1, 9, "docs/a.md")]),
        ("[a\\\\]: docs/a.md", [(1, 8, "docs/a.md")]),
        ("[a]: <docs/a b.md>", [(1, 7, "docs/a b.md")]),
        ("[a]: <docs/x>y.md>", [(1, 7, "docs/x")]),
        ("[a]: <docs/<x.md>", [(1, 6, "<docs/<x.md>")]),
        ("[]: docs/a.md", []),
        ("[a]b]: docs/a.md", []),
        ("[a\\]: docs/a.md", []),
        ("[a]: <>", []),
        ("[a]: ", []),
    ],
)
def test_the_label_and_the_target_of_a_link_definition(text: str, expected: Found) -> None:
    assert _found(text + "\n") == expected


# --- a URL scheme and a percent escape ---------------------------------------------------------


@pytest.mark.parametrize(
    "target",
    [
        "s3://b/x",
        "git+ssh://h/x",
        "a.b://x",
        "a-b://x",
        "hTTP://x",
        "HTTP://x",
        "a1://x",
        "C:/x",
        "mailto:a@b.c",
    ],
)
def test_a_target_with_a_url_scheme_names_no_file(target: str) -> None:
    assert _found(f"[a]({target})\n") == []


@pytest.mark.parametrize("target", ["1a:x", "+a:x", "-a:x", ".a:x", "a_b:x"])
def test_a_colon_after_something_that_is_no_scheme_is_part_of_a_file_name(target: str) -> None:
    assert _found(f"[a]({target})\n") == [(1, 5, target)]


@pytest.mark.parametrize("escape", ["%20", "%2F", "%2f", "%A0", "%a0", "%00", "%0a", "%0A", "%fF"])
def test_a_path_that_goes_on_as_a_percent_escape_is_left_to_the_link_that_holds_it(
    escape: str,
) -> None:
    assert _found(f"run scripts/a{escape}.py\n") == []


@pytest.mark.parametrize("tail", ["%2.py", "%G0.py", "%2", "%", "%-1"])
def test_a_percent_sign_that_is_no_escape_ends_the_path_and_the_path_is_named(tail: str) -> None:
    assert _found(f"run scripts/a{tail}\n") == [(1, 5, "scripts/a")]


@pytest.mark.parametrize("blank", [" ", "\t", " \t "], ids=["a space", "a tab", "mixed"])
def test_the_folder_a_definition_is_taken_from_keeps_its_blanks(blank: str) -> None:
    base = f"{blank}refs{blank}"
    found = [(r.col, r.resolved.rel) for r in references("[a]: b.md\n", 1, base=base)]
    assert found == [(6, f"{base}/b.md")]


@pytest.mark.parametrize(
    ("text", "written", "rel", "outside"),
    [
        ("[a](<a.md >)\n", "a.md ", "a.md ", False),
        ("[a](<\ta.md>)\n", "\ta.md", "\ta.md", False),
        ("[a](< /etc/x>)\n", " /etc/x", " /etc/x", False),
        ("[a](<../x.md >)\n", "../x.md ", "../x.md ", True),
        ("[a](<.. >)\n", ".. ", ".. ", False),
        ("[a](< ..>)\n", " ..", " ..", False),
        ("[a](<docs/ a.md>)\n", "docs/ a.md", "docs/ a.md", False),
    ],
)
def test_where_a_padded_target_leads_is_worked_out_from_the_name_with_its_blanks(
    text: str, written: str, rel: str, outside: bool
) -> None:
    (item,) = references(text, 1)
    assert (item.written, item.resolved.rel, item.resolved.outside) == (written, rel, outside)
