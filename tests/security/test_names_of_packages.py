"""Where the name of a package ends in a word of an install line or a requirements file.

`package_name` cuts a word at the first character that cannot belong to a name: the marks of a
version (`@ = < > ~ !`), of extras and markers (`[` and `;`), a bracket or a blank. Every one of
them is held here, and so is the rest: letters of any case, digits, dots, dashes, underscores and a
leading scope mark belong to the name, an `X` among them (a stray character in the set that ends a
name would cut `Xlib` to nothing).
"""

import pytest

from yakiire.security.rules.deps import package_name


@pytest.mark.parametrize("mark", ["@", "=", "<", ">", "~", "!", "[", ";", "(", " ", "\t"])
def test_a_name_ends_at_each_mark_that_cannot_belong_to_it(mark: str) -> None:
    assert package_name(f"requests{mark}2.0") == "requests"


@pytest.mark.parametrize(
    ("word", "name"),
    [
        ("Xlib", "xlib"),
        ("pyXML", "pyxml"),
        ("xmltodict", "xmltodict"),
        ("zope.interface", "zope.interface"),
        ("my_pkg-2", "my_pkg-2"),
        ("Django", "django"),
        ("@scope/pkg", "@scope/pkg"),
        ("@Scope/Pkg@1.2.3", "@scope/pkg"),
        ("left-pad@1.3.0", "left-pad"),
        ("a", "a"),
    ],
)
def test_the_rest_of_a_word_belongs_to_the_name(word: str, name: str) -> None:
    assert package_name(word) == name


@pytest.mark.parametrize("word", ["", "@", "==1.0", "[extra]", "@=1"])
def test_a_word_with_no_name_gives_an_empty_one(word: str) -> None:
    assert package_name(word) == ""
