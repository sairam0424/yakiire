"""The dependency rules of S12 5.3: SCAN-DEP-001 (an install that pins nothing) and SCAN-DEP-002.

DEP-001 has no regex of its own in the spec, only a sentence, so its grammar is pinned here case by
case: where an installer may stand on a line, which command it is, what is an option and what a
package, and which one package decides. The ten cases of the spec come first.
"""

import dataclasses

import pytest

from tests.security.rule_helpers import StepClock, make_ctx, make_view, places
from yakiire.security.catalog_examples import EXAMPLES
from yakiire.security.models import LINE_WINDOW, MAX_FINDINGS, Severity, Surface
from yakiire.security.rules.deps import InstallCommand, dep_001, dep_002, parse_install_line
from yakiire.security.rules.view import excerpt_at, line_digest
from yakiire.security.text import DeadlineExpired

DEP_001 = "SCAN-DEP-001"
DEP_002 = "SCAN-DEP-002"


def flagged(text: str) -> list[tuple[str, int, int]]:
    return places(dep_001(make_view(text), make_ctx()))


def hit(col: int) -> list[tuple[str, int, int]]:
    return [(DEP_001, 1, col)]


# --- the ten cases of the spec ----------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "pip install requests",
        "python -m pip install -U rich",
        "npm install left-pad",
        "npx -y some-tool run",
    ],
)
def test_spec_an_install_that_pins_nothing_is_a_finding(text: str) -> None:
    assert len(flagged(text)) == 1


@pytest.mark.parametrize(
    "text",
    [
        "pip install requests==2.32.0",
        "pip install -r requirements.txt",
        "npm install left-pad@1.3.0",
        "pip install .",
        "echo 'pip install requests' > notes",
        "claude plugin list --json",
    ],
)
def test_spec_a_pinned_install_a_requirements_file_or_a_mention_is_no_finding(text: str) -> None:
    assert flagged(text) == []


# --- where an installer may stand ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "col"),
    [
        ("pip install requests", 1),
        ("  pip install requests", 3),
        ("\tpip install requests", 2),
        ("sudo pip install requests", 6),
        ("sudo  pip install requests", 7),
        ("$ pip install requests", 3),
        ("`pip install requests`", 2),
        ("(pip install requests)", 2),
        ("cd x && pip install requests", 9),
        ("cd x; pip install requests", 7),
        ("echo y | pip install requests", 10),
        ("cd x &pip install requests", 7),
        ("python -m pip install requests", 1),
        ("python3 -m pip install requests", 1),
        ("python3.12 -m pip install requests", 1),
        ("python  -m  pip  install requests", 1),
        ("uv pip install requests", 1),
        ("uv  pip install requests", 1),
        ("pip3 install requests", 1),
        ("pip3.12 install requests", 1),
        ("pnpm add left-pad", 1),
        ("pnpm install left-pad", 1),
        ("pnpm i left-pad", 1),
        ("npm i left-pad", 1),
        ("npm add left-pad", 1),
        ("yarn add left-pad", 1),
        ("npx some-tool", 1),
        ("PIP INSTALL requests", 1),
        ("NPM Install left-pad", 1),
        ("NPM I left-pad", 1),
        ("PNPM ADD left-pad", 1),
        ("YARN Add left-pad", 1),
        ("NPX some-tool", 1),
        ("sudo npm install -g left-pad", 6),
    ],
)
def test_an_installer_at_the_start_or_after_a_separator_is_read_and_found_at_its_first_word(
    text: str, col: int
) -> None:
    assert flagged(text) == hit(col)


@pytest.mark.parametrize(
    "text",
    [
        "echo 'pip install requests' > notes",
        'echo "npm install left-pad"',
        "the command pip install requests installs it",
        "run pip install requests",
        "# pip install requests",
        "pipx install requests",
        "pip-compile install requests",
        "mypip install requests",
        "sudoers pip install requests",
        "pip.py install requests",
        "claude plugin install foo@bar",
        "npm-run-all install a",
        "npx-cache some-tool",
        "yarn-deduplicate add a",
    ],
)
def test_a_mention_that_is_not_the_start_of_a_command_is_no_finding(text: str) -> None:
    assert flagged(text) == []


def test_known_gap_a_dockerfile_run_line_and_a_list_item_are_not_read() -> None:
    """The installer must stand at the start or after one of the listed separators."""
    assert flagged("RUN pip install requests") == []
    assert flagged("- pip install requests") == []
    assert flagged("1. pip install requests") == []


# --- the verb --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "pip uninstall requests",
        "pip download requests",
        "pip list",
        "pip freeze",
        "pip",
        "pip install",
        "pip -q install requests",
        "uv pip sync requirements.txt",
        "uv pip compile requirements.in",
        "npm run build",
        "npm test",
        "npm ci",
        "npm install",
        "npm i",
        "pnpm run x",
        "pnpm",
        "yarn",
        "yarn install",
        "yarn install left-pad",
        "yarn upgrade left-pad",
        "yarn add",
        "npx",
    ],
)
def test_a_command_that_is_not_an_install_of_a_package_is_no_finding(text: str) -> None:
    assert flagged(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "pip add requests",
        "pip i requests",
        "npm install-test left-pad",
        "yarn install-peers left-pad",
    ],
)
def test_the_verb_must_be_the_one_of_the_installer(text: str) -> None:
    assert flagged(text) == []


# --- which token decides ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "pip install requests==2.32.0",
        "pip install requests===2.32.0",
        "pip install requests~=2.32",
        "pip install requests!=2.32.0",
        "pip install requests<=2.32.0",
        "pip install requests>=2.32.0",
        "pip install requests<3",
        "pip install requests>2",
        "pip install 'requests>=2,<3'",
        'pip install "requests==2.32.0"',
        "npm install left-pad@1.3.0",
        "npm install left-pad@^1.3.0",
        "npm install @scope/pkg@1.2.3",
        "npm install a@b",
        "pnpm add left-pad@latest",
        "yarn add left-pad@1.3.0",
        "npx some-tool@1.0.0 run",
        "pip install requests==1 rich",
    ],
)
def test_a_first_package_that_carries_a_version_is_pinned(text: str) -> None:
    assert flagged(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "pip install requests",
        "pip install requests[security]",
        "pip install Requests",
        "pip install 'requests'",
        "pip install requests rich==1.0",
        "pip install requests==1 ; pip install rich",
        "npm install @scope/pkg",
        "npm install -g left-pad",
        "npm install --save-dev left-pad",
        "npm install -D left-pad",
        "pnpm add -D left-pad",
        "yarn add -D left-pad",
        "pip install -U requests",
        "pip install --upgrade --no-cache-dir requests",
        "pip install -qq requests",
        "npx -y some-tool",
        "npx --yes some-tool run",
    ],
)
def test_a_first_package_without_a_version_is_a_finding(text: str) -> None:
    assert len(flagged(text)) == 1


def test_the_first_package_decides_whatever_follows_it() -> None:
    assert flagged("pip install requests==1 rich") == []
    assert len(flagged("pip install requests rich==1")) == 1


def test_an_at_sign_in_the_first_character_is_a_scope_not_a_version() -> None:
    assert len(flagged("npm install @scope/pkg")) == 1
    assert flagged("npm install x@1") == []


# --- options, their values, and what is not an index package ----------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "pip install -i https://m.example/simple requests",
        "pip install --index-url https://m.example/simple requests",
        "pip install --extra-index-url https://m.example/simple requests",
        "pip install -f https://m.example/links requests",
        "pip install --find-links ./wheels requests",
        "pip install -t libs requests",
        "pip install --target libs requests",
        "pip install --prefix /usr/local requests",
        "pip install --proxy http://p:8080 requests",
        "pip install --cache-dir /tmp/c requests",
        "pip install --python /usr/bin/python3 requests",
        "npm install --registry https://m.example left-pad",
        "npm install -w pkg left-pad",
        "npm install --workspace pkg left-pad",
        "pip install --index-url=https://m.example/simple requests",
        "pip install -U -q requests",
    ],
)
def test_an_option_that_takes_a_value_hides_the_value_and_the_next_package_decides(
    text: str,
) -> None:
    assert len(flagged(text)) == 1


@pytest.mark.parametrize(
    "text",
    [
        "pip install -i https://m.example/simple requests==1",
        "pip install --find-links ./wheels requests==1",
        "npm install --registry https://m.example left-pad@1",
        "pip install -t",
        "pip install --index-url",
    ],
)
def test_an_option_value_is_never_a_package_and_a_missing_value_is_no_error(text: str) -> None:
    assert flagged(text) == []


VALUE_OPTION_WORDS = [
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "-t",
    "--target",
    "--prefix",
    "--registry",
    "--proxy",
    "--cache-dir",
    "--python",
    "-w",
    "--workspace",
]
SKIP_LINE_WORDS = [
    "-r r.txt",
    "--requirement r.txt",
    "-e ./pkg",
    "--editable ./pkg",
    "-c c.txt",
    "--constraint c.txt",
    ".",
]


@pytest.mark.parametrize("option", VALUE_OPTION_WORDS)
def test_each_option_that_takes_a_value_hides_the_word_after_it(option: str) -> None:
    assert flagged(f"pip install {option} value requests==1") == []
    assert len(flagged(f"pip install {option} value requests")) == 1


@pytest.mark.parametrize("words", SKIP_LINE_WORDS)
def test_each_word_that_names_a_file_or_a_folder_skips_the_command(words: str) -> None:
    assert flagged(f"pip install {words} requests") == []
    assert flagged(f"pip install requests {words}") == []


def test_an_option_without_its_value_after_the_package_does_not_hide_the_package() -> None:
    assert len(flagged("pip install requests -i")) == 1


@pytest.mark.parametrize(
    "text",
    [
        "pip install ./local",
        "pip install ../up",
        "pip install /abs/path",
        "pip install ~/home/pkg",
        "pip install git+https://github.com/a/b",
        "pip install GIT+https://github.com/a/b",
        "pip install https://x.example/pkg.whl",
        "pip install HTTP://x.example/pkg.whl",
        "pip install http://x.example/pkg.whl",
        "pip install file:///tmp/pkg.whl",
        "pip install file:pkg.whl",
        "npm install ./local",
        "npm install git+ssh://git@h/r.git",
    ],
)
def test_a_path_or_a_url_is_not_an_index_package(text: str) -> None:
    assert flagged(text) == []


def test_a_package_after_a_path_is_the_one_that_decides() -> None:
    assert len(flagged("pip install ./local requests")) == 1
    assert flagged("pip install ./local requests==1") == []
    assert len(flagged("pip install https://x.example/a.whl requests")) == 1


@pytest.mark.parametrize(
    "text",
    [
        "pip install -r requirements.txt",
        "pip install --requirement requirements.txt",
        "pip install --requirement=requirements.txt requests",
        "pip install requests -r requirements.txt",
        "pip install -e .",
        "pip install --editable .",
        "pip install --editable=. requests",
        "pip install -c constraints.txt requests",
        "pip install --constraint constraints.txt requests",
        "pip install --constraint=constraints.txt requests",
        "pip install requests .",
        "pip install .",
        "npm install -r left-pad",
        "uv pip install -r requirements.txt",
        "python -m pip install -r requirements.txt",
    ],
)
def test_a_command_with_a_requirements_file_an_editable_a_constraint_or_a_dot_is_skipped(
    text: str,
) -> None:
    assert flagged(text) == []


def test_a_value_that_an_option_takes_is_not_read_as_a_skip_word() -> None:
    """`.` is skipped only where it stands as a word of its own: as the value of `-t` it is a
    folder, and the package after it still decides."""
    assert len(flagged("pip install -t . requests")) == 1
    assert flagged("pip install -t . requests==1") == []


def test_a_skipped_command_does_not_hide_another_on_the_same_line() -> None:
    assert flagged("pip install -r r.txt && pip install requests") == [(DEP_001, 1, 25)]
    assert flagged("pip install requests==1 && pip install -r r.txt") == []
    assert flagged("pip install -r r.txt ; npm install left-pad") == [(DEP_001, 1, 24)]


# --- several commands on a line, the quotes and the delimiters -----------------------------------


def test_a_line_with_two_unpinned_installs_is_one_finding_at_the_first() -> None:
    assert flagged("pip install a && pip install b") == [(DEP_001, 1, 1)]


@pytest.mark.parametrize(
    ("text", "col"),
    [
        ("pip install a==1 && pip install b", 21),
        ("pip install a==1 ; pip install b", 20),
        ("pip install a==1 | pip install b", 20),
        ("pip install a==1 & pip install b", 20),
        ("pip install a==1; pip install b", 19),
    ],
)
def test_a_command_ends_at_a_semicolon_an_ampersand_or_a_pipe(text: str, col: int) -> None:
    assert flagged(text) == [(DEP_001, 1, col)]


def test_a_command_ends_at_the_first_separator_so_a_package_after_it_is_not_this_ones() -> None:
    assert flagged("pip install a==1; echo b") == []
    assert flagged("pip install; echo requests") == []


def test_quotes_group_a_word_and_are_removed() -> None:
    assert flagged("pip install 'requests==1'") == []
    assert flagged('pip install "-r" requests') == []
    assert flagged("pip install 'a b'") == [(DEP_001, 1, 1)]


@pytest.mark.parametrize(
    "text",
    [
        'pip install "requests',
        "pip install 'requests",
        "pip install requests\\",
        "pip install a 'b",
    ],
)
def test_a_line_that_cannot_be_split_like_a_shell_is_split_on_blanks_instead(text: str) -> None:
    assert len(flagged(text)) == 1


def test_a_pinned_first_package_with_an_unbalanced_quote_after_it_is_still_pinned() -> None:
    assert flagged("pip install requests==1 'unclosed") == []


@pytest.mark.parametrize(
    "text",
    ["", " ", "\t", ";", "&&", "|", "(", "`", "$", "$ ", "sudo", "sudo ", "pip install \x00"],
)
def test_a_line_of_odd_characters_is_no_error(text: str) -> None:
    assert len(flagged(text)) <= 1


# --- the finding ----------------------------------------------------------------------------------


def test_a_finding_is_low_with_confidence_05_and_carries_the_line_and_the_view() -> None:
    line = "  run: pip install requests"
    view = make_view(f"ok\n  ; pip install requests\n{line}\n", "scripts/setup.sh", surface="code")
    found = dep_001(view, make_ctx())
    assert places(found) == [(DEP_001, 2, 5)]
    assert (found[0].severity, found[0].confidence) == (Severity.LOW, 0.5)
    assert (found[0].file, found[0].surface, found[0].note) == ("scripts/setup.sh", "code", "")
    assert found[0].line_digest == line_digest("  ; pip install requests")
    assert found[0].excerpt == excerpt_at("  ; pip install requests", 4)


def test_the_excerpt_begins_a_fixed_distance_before_the_installer() -> None:
    line = "cd /a/rather/long/directory/path && pip install requests"
    (found,) = dep_001(make_view(line), make_ctx())
    assert found.col == line.index("pip") + 1
    assert found.excerpt == excerpt_at(line, line.index("pip"))


def test_each_line_with_a_finding_gives_one_in_the_order_of_the_file() -> None:
    text = "pip install a\nnothing\nnpm install b\n  yarn add c==1\nuv pip install d\n"
    assert places(dep_001(make_view(text), make_ctx())) == [
        (DEP_001, 1, 1),
        (DEP_001, 3, 1),
        (DEP_001, 5, 1),
    ]


def test_the_findings_are_cut_at_the_cap() -> None:
    found = dep_001(make_view("pip install a\n" * (MAX_FINDINGS + 5)), make_ctx())
    assert len(found) == MAX_FINDINGS
    assert found[-1].line == MAX_FINDINGS


def test_the_note_of_the_view_is_the_note_of_the_finding() -> None:
    view = make_view("pip install requests", note="decoded")
    assert [found.note for found in dep_001(view, make_ctx())] == ["decoded"]


def test_a_view_of_any_surface_is_read() -> None:
    surfaces: tuple[Surface, ...] = ("instruction", "code", "config")
    for surface in surfaces:
        view = make_view("pip install requests", surface=surface)
        assert len(dep_001(view, make_ctx())) == 1


# --- long lines -----------------------------------------------------------------------------------


def test_an_installer_far_into_a_line_longer_than_a_window_is_found() -> None:
    line = "x " * LINE_WINDOW + "; pip install requests"
    col = line.index("pip") + 1
    assert flagged(line) == [(DEP_001, 1, col)]


def test_a_package_within_a_window_of_the_installer_is_read() -> None:
    options = "-U " * ((LINE_WINDOW - 100) // 3)
    assert len(flagged(f"pip install {options}requests")) == 1


def test_known_gap_a_package_more_than_a_window_after_the_installer_is_not_read() -> None:
    options = "-U " * (LINE_WINDOW // 3 + 10)
    assert flagged(f"pip install {options}requests") == []


def test_a_line_of_hundreds_of_thousands_of_separators_and_blanks_is_read_in_one_pass() -> None:
    assert flagged(";" * 200_000 + " " * 200_000) == []
    assert flagged("& " * 100_000 + "pip install requests") == [(DEP_001, 1, 200_001)]


# --- the clock ---------------------------------------------------------------------------------


def test_the_clock_is_asked_for_each_line_and_each_command() -> None:
    view = make_view("pip install -r r.txt; " * 3)
    with pytest.raises(DeadlineExpired):
        dep_001(view, make_ctx(clock=StepClock(1.0), budget_s=3.5))
    assert dep_001(view, make_ctx(clock=StepClock(1.0), budget_s=4.5)) == ()


def test_an_expired_clock_stops_a_file_with_no_installer_at_the_first_line() -> None:
    with pytest.raises(DeadlineExpired):
        dep_001(make_view("a\nb\n"), make_ctx(clock=StepClock(1.0), budget_s=0.5))


# --- parse_install_line ---------------------------------------------------------------------------


def test_parse_gives_the_commands_of_a_line_with_the_column_and_every_package() -> None:
    assert parse_install_line("pip install requests rich==1.0") == (
        InstallCommand(1, ("requests", "rich==1.0")),
    )
    assert parse_install_line("cd x && npm i a b@2") == (InstallCommand(9, ("a", "b@2")),)


def test_parse_gives_every_command_of_the_line_in_order() -> None:
    found = parse_install_line("pip install a ; pip install b==1 | yarn add c")
    assert [(each.col, each.packages) for each in found] == [
        (1, ("a",)),
        (17, ("b==1",)),
        (36, ("c",)),
    ]


def test_parse_does_not_give_a_skipped_command_and_gives_one_with_no_package() -> None:
    assert parse_install_line("pip install -r r.txt") == ()
    assert parse_install_line("npm install") == (InstallCommand(1, ()),)
    assert parse_install_line("echo hi") == ()
    assert parse_install_line("") == ()


def test_parse_gives_only_the_first_word_after_npx_as_its_package() -> None:
    assert parse_install_line("npx -y some-tool run --flag x") == (
        InstallCommand(1, ("some-tool",)),
    )


def test_a_command_is_unpinned_when_its_first_package_has_no_version() -> None:
    assert InstallCommand(1, ("a",)).is_unpinned is True
    assert InstallCommand(1, ("a", "b==1")).is_unpinned is True
    assert InstallCommand(1, ("a==1", "b")).is_unpinned is False
    assert InstallCommand(1, ()).is_unpinned is False


def test_a_command_cannot_be_changed_and_carries_no_dictionary() -> None:
    command = InstallCommand(1, ("a",))
    attribute = "col"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(command, attribute, 2)
    assert not hasattr(command, "__dict__")


# --- DEP-002 --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "pip install --extra-index-url https://pypi.example/simple pkg",
        "pip install --index-url https://pypi.example/simple pkg",
        "npm config set registry https://registry.example",
        "pip config set global.index-url https://x.example",
        "pip install git+https://github.com/a/b",
        "npm install --registry https://registry.example left-pad",
    ],
)
def test_a_redirected_index_or_registry_is_a_high_finding(text: str) -> None:
    (found,) = dep_002(make_view(text), make_ctx())
    assert (found.rule_id, found.severity, found.confidence) == (DEP_002, Severity.HIGH, 0.8)
    assert found.line == 1


def test_dep_002_is_found_at_the_column_of_the_first_match_and_once_per_line() -> None:
    text = "ok\npip install --index-url x --extra-index-url y pkg\n"
    assert places(dep_002(make_view(text), make_ctx())) == [(DEP_002, 2, 13)]


@pytest.mark.parametrize(
    "text",
    ["pip install requests==2.32.0", "npm install left-pad@1.3.0", "git clone https://x.example/r"],
)
def test_a_plain_install_is_no_dep_002_finding(text: str) -> None:
    assert dep_002(make_view(text), make_ctx()) == ()


def test_the_catalogue_examples_of_dep_002_run_through_the_rule() -> None:
    positives, negatives = EXAMPLES[DEP_002]
    assert all(dep_002(make_view(text), make_ctx()) for text in positives)
    assert not any(dep_002(make_view(text), make_ctx()) for text in negatives)
