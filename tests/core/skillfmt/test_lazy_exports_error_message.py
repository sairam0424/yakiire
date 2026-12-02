"""The error for a name the lazy export module does not promise says which module and which name.

`test_lean_imports.py` pins that the error is an AttributeError that mentions the name; the module
is what tells a caller which package they asked, so the message names it too, as Python's own does.
"""

import pytest

import yakiire.core.skillfmt as skillfmt


@pytest.mark.parametrize("name", ["nope", "lint_skill"])
def test_the_error_for_a_name_that_is_not_exported_names_the_module_and_the_name(name: str) -> None:
    with pytest.raises(AttributeError) as caught:
        getattr(skillfmt, name)
    assert str(caught.value) == f"module 'yakiire.core.skillfmt' has no attribute '{name}'"
