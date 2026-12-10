"""Which characters a command of `Bash(command *)` may hold.

`bash_prefix_tool` names the command of a restricted Bash token: letters, digits and `_ . + -`
(`g++`, `python3.13`, `ts-node`), and nothing else, so a path or a glob is no command. The cases of
the base test use plain names, so a character dropped from the class of the pattern was not seen.
"""

import pytest

from yakiire.core.skillfmt.allowed_tools import bash_prefix_tool


@pytest.mark.parametrize(
    "command", ["g++", "c++", "python3.13", "ts-node", "a_b", "A9", "+", "-", "."]
)
@pytest.mark.parametrize("form", ["Bash({} *)", "Bash({}:*)", "Bash({})", "Bash( {} * )"])
def test_a_command_of_the_allowed_characters_is_named(command: str, form: str) -> None:
    assert bash_prefix_tool(form.format(command)) == command


@pytest.mark.parametrize("command", ["a/b", "a b c", "a*b", "a$b", "a@b", "a;b", "a~"])
def test_a_command_with_another_character_is_not_named(command: str) -> None:
    assert bash_prefix_tool(f"Bash({command})") is None
    assert bash_prefix_tool(f"Bash({command} *)") is None
