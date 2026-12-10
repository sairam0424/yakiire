"""The names of the dependencies a skill installs or declares (S12 5.5 `dependency_count`).

`dependency_count` is the number of distinct package names among the packages of the install lines
of DEP-001 and the names listed in `requirements*.txt` and in the dependency maps of `package.json`.
An install line gives its packages as the grammar of `parse_install_line` reads them (`requests==2`
and `left-pad@1.3.0` are packages); a name is the package without its version, extras, markers or
scope version, in lower case, so the same package written two ways counts once.
"""

import json

import pytest

from tests.security.rule_helpers import StepClock, make_ctx
from yakiire.security.rules.deps import (
    MAX_DEPENDENCIES,
    dependency_names,
    install_line_names,
    package_name,
)
from yakiire.security.text import DeadlineExpired

# --- the name of one package ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("token", "name"),
    [
        ("requests", "requests"),
        ("requests==2.32.0", "requests"),
        ("requests===2.32.0", "requests"),
        ("rich>=13", "rich"),
        ("rich<=13", "rich"),
        ("rich<14", "rich"),
        ("rich>12", "rich"),
        ("pkg~=1.2", "pkg"),
        ("pkg!=1.0", "pkg"),
        ("Django", "django"),
        ("Pillow==10", "pillow"),
        ("pkg[extra]>=1", "pkg"),
        ("pkg[a,b]", "pkg"),
        ("pkg;python_version<'3'", "pkg"),
        ("pkg (>=1)", "pkg"),
        ("pkg >= 1", "pkg"),
        ("pkg(>=1)", "pkg"),
        ("pkg\t>=1", "pkg"),
        ("pkg @ https://x.example/p.whl", "pkg"),
        ("left-pad@1.3.0", "left-pad"),
        ("left-pad@latest", "left-pad"),
        ("@scope/pkg", "@scope/pkg"),
        ("@scope/pkg@1.2.3", "@scope/pkg"),
        ("@SCOPE/Pkg@^2", "@scope/pkg"),
        ("python-dateutil", "python-dateutil"),
        ("zope.interface", "zope.interface"),
        ("", ""),
        ("==1.0", ""),
        ("<1", ""),
        ("@", ""),
        ("@@x", ""),
        ("@=1", ""),
    ],
)
def test_the_name_of_a_package_has_no_version_extras_marker_or_scope_version(
    token: str, name: str
) -> None:
    assert package_name(token) == name


# --- the packages of an install line -------------------------------------------------------------


def _names(line: str) -> tuple[str, ...]:
    return install_line_names(make_ctx(), line)


@pytest.mark.parametrize(
    ("line", "names"),
    [
        ("pip install requests", ("requests",)),
        ("pip install requests rich==13.0", ("requests", "rich")),
        ("pip install -U 'rich>=13' click", ("rich", "click")),
        ("python -m pip install -U rich", ("rich",)),
        ("uv pip install Requests", ("requests",)),
        ("npm install left-pad@1.3.0", ("left-pad",)),
        ("npm i -g left-pad @scope/x@2", ("left-pad", "@scope/x")),
        ("pnpm add react", ("react",)),
        ("yarn add react@18 react-dom", ("react", "react-dom")),
        ("npx -y some-tool run --flag", ("some-tool",)),
        ("npx some-tool@1.2.3", ("some-tool",)),
        ("pip install a; npm install b", ("a", "b")),
        ("sudo pip install a && pip install b", ("a", "b")),
        ("pip install --index-url https://i.example/simple pkg", ("pkg",)),
        ("pip install ./local-pkg ../other git+https://x.example/r.git file:y.whl pkg", ("pkg",)),
        ("pip install -r requirements.txt", ()),
        ("pip install ==1.0", ()),
        ("pip install -e .", ()),
        ("pip install .", ()),
        ("pip install -c cons.txt a", ()),
        ("npm install", ()),
        ("npm run build", ()),
        ("pip freeze", ()),
        ("echo 'pip install requests' > notes", ()),
        ("Run pip install requests first", ()),
        ("", ()),
    ],
)
def test_the_names_of_an_install_line_are_those_of_the_packages_the_grammar_reads(
    line: str, names: tuple[str, ...]
) -> None:
    assert _names(line) == names


def test_a_pinned_and_an_unpinned_package_both_count() -> None:
    assert _names("pip install requests==2.32.0 rich") == ("requests", "rich")


def test_the_deadline_is_asked_for_each_installer_of_a_line() -> None:
    line = "pip install -r r.txt; " * 100
    with pytest.raises(DeadlineExpired):
        install_line_names(make_ctx(clock=StepClock(1.0), budget_s=30.5), line)
    assert install_line_names(make_ctx(clock=StepClock(0.0)), line) == ()


# --- requirements files and package manifests ----------------------------------------------------


@pytest.mark.parametrize(
    "rel",
    [
        "requirements.txt",
        "requirements-dev.txt",
        "requirements_test.txt",
        "ci/requirements.txt",
        "a/b/Requirements.TXT",
        "requirementsx.txt",
    ],
)
def test_any_requirements_txt_at_any_depth_is_read(rel: str) -> None:
    assert dependency_names(rel, "requests==2\n") == ("requests",)


@pytest.mark.parametrize(
    "rel",
    [
        "requirements.txt.bak",
        "requirements",
        "notrequirements.txt",
        "docs/requirement.txt",
        "requirements.md",
        "pyproject.toml",
        "scripts/run.sh",
        ".txt",
    ],
)
def test_a_file_that_is_not_a_requirements_file_or_a_manifest_gives_no_names(rel: str) -> None:
    assert dependency_names(rel, "requests==2\n") == ()


def test_a_requirements_file_gives_the_names_and_skips_what_is_not_a_package() -> None:
    text = "\n".join(
        [
            "# a comment",
            "",
            "   ",
            "requests==2.32.0  # pinned",
            "Rich>=13",
            "click[extra] ; python_version >= '3.9'",
            "-r other.txt",
            "--index-url https://i.example/simple",
            "-e .",
            "-c constraints.txt",
            "./local",
            "../up",
            "/abs/path",
            "~/home",
            "git+https://x.example/r.git",
            "GIT+https://x.example/r.git",
            "HTTPS://x.example/p.whl",
            "File:pkg.whl",
            "https://x.example/p.whl",
            "file:pkg.whl",
            "pkg @ https://x.example/p.whl",
            "attrs==23 \\",
            "    --hash=sha256:abc",
            "    indented==1  ",
            "\ttabbed==1\t# comment",
            "requests",
        ]
    )
    assert dependency_names("requirements.txt", text) == (
        "requests",
        "rich",
        "click",
        "pkg",
        "attrs",
        "indented",
        "tabbed",
    )


def test_a_requirements_file_with_windows_line_ends_is_read_the_same() -> None:
    assert dependency_names("requirements.txt", "a==1\r\nb\r\n") == ("a", "b")


def test_a_comment_needs_a_blank_before_its_hash_inside_a_line() -> None:
    assert dependency_names("requirements.txt", "pkg#x\nother #y\n") == ("pkg#x", "other")


def test_a_manifest_gives_the_keys_of_its_four_dependency_maps() -> None:
    manifest = {
        "name": "demo",
        "dependencies": {"left-pad": "1.0.0", "@scope/pkg": "^2"},
        "devDependencies": {"Vitest": "2"},
        "peerDependencies": {"react": "*"},
        "optionalDependencies": {"fsevents": "2"},
        "scripts": {"build": "tsc"},
        "bundledDependencies": ["ignored"],
        "engines": {"node": ">=18"},
    }
    assert dependency_names("package.json", json.dumps(manifest)) == (
        "left-pad",
        "@scope/pkg",
        "vitest",
        "react",
        "fsevents",
    )
    assert dependency_names("ui/PACKAGE.JSON", json.dumps(manifest)) == dependency_names(
        "package.json", json.dumps(manifest)
    )


def test_a_name_in_two_dependency_maps_of_a_manifest_is_given_once() -> None:
    text = json.dumps({"dependencies": {"a": "1"}, "devDependencies": {"a": "2", "b": "1"}})
    assert dependency_names("package.json", text) == ("a", "b")


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[]",
        '"dependencies"',
        "null",
        "42",
        '{"dependencies": []}',
        '{"dependencies": "left-pad"}',
        '{"dependencies": null}',
        '{"dependencies": {"": "1"}}',
        "{",
        "[" * 100_000,
        '{"a":' * 100_000,
    ],
)
def test_a_manifest_that_is_not_an_object_of_maps_gives_no_names(text: str) -> None:
    assert dependency_names("package.json", text) == ()


def test_a_manifest_with_a_byte_order_mark_is_read() -> None:
    manifest = "\ufeff" + '{"dependencies": {"a": "1"}}'
    assert dependency_names("package.json", manifest) == ("a",)


def test_no_more_than_the_cap_of_names_is_returned_from_one_file() -> None:
    text = "\n".join(f"pkg{number}" for number in range(MAX_DEPENDENCIES + 50))
    names = dependency_names("requirements.txt", text)
    assert len(names) == MAX_DEPENDENCIES
    assert names[0] == "pkg0"
    manifest = json.dumps({"dependencies": {f"p{n}": "1" for n in range(MAX_DEPENDENCIES + 50)}})
    assert len(dependency_names("package.json", manifest)) == MAX_DEPENDENCIES


def test_a_name_listed_twice_in_a_requirements_file_is_given_once() -> None:
    assert dependency_names("requirements.txt", "A==1\na==2\nB\n") == ("a", "b")
