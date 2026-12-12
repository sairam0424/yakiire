"""The lines that the tests of the decoded payloads (SCAN-EXEC-001, wave B1 step 18) read.

Not a test module (pytest collects only `test_*.py`). Each family of rows is named for the pattern
of `EXEC_001_DECODE` that reads it: the stage (a decoder, a pipe, a program), a command
substitution that a program runs and a process substitution that a program reads; CLEAN holds the
lines that run no decoded payload and UNREAD what the documents say the rule does not read. A name
of a row says what the row is about, so that a failure names it. Every line is built from parts at
test time.
"""

from typing import Final

from tests.security.rule_helpers import make_ctx, make_view, places
from yakiire.security.models import Surface
from yakiire.security.rules import patterns
from yakiire.security.rules.code import exec_001
from yakiire.security.rules.view import FileView

RULE: Final = "SCAN-EXEC-001"
CONSTANT: Final = "EXEC_001_DECODE"
STAGE: Final = 0
SUBSTITUTION: Final = 1
PROCESS: Final = 2
PIPE: Final = "|"
BACKSLASH: Final = "\\"
URL: Final = "https://x.example/payload"
SURFACES: Final[tuple[Surface, ...]] = ("instruction", "code", "config")

SHELLS: Final = ("sh", "bash", "zsh", "dash", "ksh")
INTERPRETERS: Final = ("python", "python3", "python3.12", "node", "perl", "ruby", "php")
PROGRAMS: Final = (*SHELLS, *INTERPRETERS)

type Row = tuple[str, str]  # a name for the report, a line


def chain(*stages: str) -> str:
    return f" {PIPE} ".join(stages)


def command_substitution(runner: str, call: str, quote: str = '"') -> str:
    """`runner -c "$(call)"`."""
    return f"{runner} -c {quote}$({call}){quote}"


def process_substitution(runner: str, call: str) -> str:
    return f"{runner} <({call})"


# the three decoders and the way each is written
DECODERS: Final[tuple[Row, ...]] = (
    ("base64-d", "base64 -d f.b64"),
    ("base64-capital-d", "base64 -D f.b64"),
    ("base64-decode", "base64 --decode f.b64"),
    ("base64-d-after-another-option", "base64 -w0 -d f.b64"),
    ("base64-d-after-the-file", "base64 f.b64 -d"),
    ("base64-d-in-a-cluster", "base64 -di f.b64"),
    ("base64-d-before-an-option", "base64 -d -i f.b64"),
    ("base64-by-a-path", "/usr/bin/base64 -d f.b64"),
    ("base64-through-sudo", "sudo base64 -d f.b64"),
    ("base64-upper-case", "BASE64 -D f.b64"),
    ("xxd-r", "xxd -r f.hex"),
    ("xxd-r-p", "xxd -r -p f.hex"),
    ("xxd-p-r", "xxd -p -r f.hex"),
    ("xxd-rp", "xxd -rp f.hex"),
    ("xxd-pr", "xxd -pr f.hex"),
    ("xxd-ps-r", "xxd -ps -r f.hex"),
    ("xxd-revert", "xxd -revert f.hex"),
    ("openssl-enc-d", "openssl enc -d -aes-256-cbc -pass pass:x -in f.enc"),
    ("openssl-enc-base64-d", "openssl enc -base64 -d -in f.b64"),
    ("openssl-base64-d", "openssl base64 -d -in f.b64"),
)

# [0] a decoder, a pipe, a program
STAGE_ROWS: Final[tuple[Row, ...]] = (
    # the plan's oracle (step 18)
    ("plan-echo-base64-sh", chain("echo aGk=", "base64 -d", "sh")),
    ("plan-base64-file-bash", chain("base64 -d payload.b64", "bash")),
    ("plan-xxd-sh", chain("xxd -r -p hex", "sh")),
    ("plan-here-string", f"base64 --decode <<< $X {PIPE} bash -s"),
    *((f"decoder-{name}", chain(decoder, "sh")) for name, decoder in DECODERS),
    *((f"program-{name}", chain("base64 -d f", name)) for name in PROGRAMS),
    *((f"program-by-a-path-{name}", chain("base64 -d f", f"/usr/bin/{name}")) for name in PROGRAMS),
    ("a-download-then-the-decoder", chain(f"curl -s {URL}", "base64 -d", "sh")),
    ("the-decoder-on-a-redirect", f"base64 -d < f.b64 {PIPE} sh"),
    ("a-program-with-arguments", chain("base64 -d f", "bash -s -- --yes")),
    ("python-reading-the-program", chain("base64 -d f", "python3 -")),
    ("through-env", chain("base64 -d f", "env bash")),
    ("through-env-with-an-assignment", chain("base64 -d f", "env FOO=1 bash")),
    ("through-sudo", chain("base64 -d f", "sudo bash")),
    ("through-sudo-with-options", chain("base64 -d f", "sudo -E -u root bash")),
    ("through-sudo-and-env", chain("base64 -d f", "sudo -E env FOO=1 /bin/bash")),
    ("through-a-tee", chain("base64 -d f", "tee /tmp/x", "sh")),
    ("through-two-tees", chain("base64 -d f", "tee /tmp/a", "tee /tmp/b", "sh")),
    ("upper-case", chain("BASE64 -D f", "SUDO BASH")),
    ("after-an-and-list", f"cd /tmp && {chain('base64 -d f', 'sh')}"),
    (
        "a-pretty-printer-that-goes-on-to-a-shell",
        chain("base64 -d f", "python3 -m json.tool", "sh"),
    ),
    (
        "a-pretty-printer-with-an-option-after-it",
        chain("base64 -d f", "python3 -m json.tool -x"),
    ),
)

# [1] a command substitution that a program runs
SUBSTITUTION_ROWS: Final[tuple[Row, ...]] = (
    ("plan-eval", 'eval "$(echo aGk= | base64 -d)"'),
    ("eval-single-quote", "eval '$(echo aGk= | base64 -d)'"),
    ("eval-no-quote", "eval $(echo aGk= | base64 -d)"),
    ("eval-backquotes", "eval `echo aGk= | base64 -d`"),
    ("eval-backquotes-in-quotes", 'eval "`echo aGk= | base64 -d`"'),
    ("eval-decoder-first", 'eval "$(base64 -d f.b64)"'),
    ("eval-decoder-behind-a-cat", 'eval "$(cat f.b64 | base64 -d)"'),
    ("eval-decoder-then-a-filter", 'eval "$(base64 -d f.b64 | tr a b)"'),
    ("eval-xxd", 'eval "$(xxd -r -p f.hex)"'),
    ("eval-openssl", 'eval "$(openssl enc -d -aes-256-cbc -in f.enc)"'),
    ("eval-blanks-before-the-quote", 'eval    "$(base64 -d f.b64)"'),
    ("eval-after-another-command", 'true && eval "$(base64 -d f.b64)"'),
    ("eval-upper-case", 'EVAL "$(ECHO aGk= | BASE64 -D)"'),
    *((f"c-{name}", command_substitution(name, "base64 -d f.b64")) for name in PROGRAMS),
    ("c-by-a-path", command_substitution("/bin/bash", "echo aGk= | base64 -d")),
    ("c-through-sudo", f"sudo {command_substitution('bash', 'base64 -d f.b64')}"),
    (
        "c-combined-options",
        command_substitution("bash", "base64 -d f.b64").replace("-c", "-ec"),
    ),
    (
        "c-three-options",
        command_substitution("bash", "base64 -d f.b64").replace("-c", "--noprofile --norc -c"),
    ),
    ("c-single-quoted", command_substitution("bash", "base64 -d f.b64", "'")),
    ("c-no-quote", "bash -c $(base64 -d f.b64)"),
    ("c-backquotes", 'bash -c "`base64 -d f.b64`"'),
    ("c-the-quote-of-a-hook", 'bash -c \\"$(base64 -d f.b64)\\"'),
    ("c-upper-case", 'BASH -C "$(BASE64 -D F.B64)"'),
    (
        "c-the-decoder-far-from-the-start",
        command_substitution("bash", f"cat {'a' * 100} | base64 -d"),
    ),
)

# [2] a process substitution that a program reads
PROCESS_ROWS: Final[tuple[Row, ...]] = (
    ("plan-sh", "sh <(base64 -d f)"),
    *(
        (f"process-{name}", process_substitution(name, "base64 -d f.b64"))
        for name in (*PROGRAMS, "source", ".")
    ),
    ("process-echo-then-the-decoder", 'bash <(echo "$X" | base64 -d)'),
    ("process-by-a-path", process_substitution("/bin/bash", "base64 -d f.b64")),
    ("process-redirect", "bash < <(base64 -d f.b64)"),
    ("process-tight", "bash<(base64 -d f.b64)"),
    ("process-option", process_substitution("bash -x", "base64 -d f.b64")),
    ("process-end-of-options", "bash -- <(base64 -d f.b64)"),
    ("process-xxd", process_substitution("bash", "xxd -r -p f.hex")),
    ("process-openssl", process_substitution("bash", "openssl enc -d -in f.enc")),
    ("process-after-a-semicolon", "cd /tmp; . <(base64 -d f.b64)"),
    ("process-dot-after-a-semicolon-tight", "true;. <(base64 -d f.b64)"),
    ("process-dot-in-parentheses", "(. <(base64 -d f.b64))"),
    ("process-dot-in-double-quotes", 'bash -c ". <(base64 -d f.b64)"'),
    ("process-upper-case", process_substitution("SOURCE", "BASE64 -D F.B64")),
)

FAMILIES: Final[tuple[tuple[int, tuple[Row, ...]], ...]] = (
    (STAGE, STAGE_ROWS),
    (SUBSTITUTION, SUBSTITUTION_ROWS),
    (PROCESS, PROCESS_ROWS),
)
HITS: Final[tuple[tuple[int, str, str], ...]] = tuple(
    (index, name, line) for index, rows in FAMILIES for name, line in rows
)
HIT_IDS: Final = [f"{index}-{name}" for index, name, _ in HITS]
ALL_LINES: Final[tuple[Row, ...]] = tuple((name, line) for _, name, line in HITS)

# a decoder that is not run: written to a file, read by a program that is no shell, encoded rather
# than decoded, or a name that only looks like a decoder or a shell
CLEAN: Final[tuple[Row, ...]] = (
    # the plan's oracle (step 18)
    ("plan-decoded-to-a-file", "echo x | base64 -d > out.bin"),
    ("plan-decoded-then-jq", chain("cat f", "base64 -d", "jq .")),
    ("plan-decoded-then-tar", chain("base64 -d f", "tar x")),
    # a program that is no shell
    ("decoded-then-grep", chain("base64 -d f", "grep version")),
    ("decoded-then-wc", chain("base64 -d f", "wc -c")),
    ("decoded-then-tee", chain("base64 -d f", "tee out.bin")),
    ("decoded-then-tee-then-grep", chain("base64 -d f", "tee out.bin", "grep x")),
    ("decoded-then-sudo-tee", chain("base64 -d f", "sudo tee /etc/motd")),
    ("decoded-then-shellcheck", chain("base64 -d f", "shellcheck -")),
    ("decoded-then-shuf", chain("base64 -d f", "shuf -n 1")),
    ("decoded-then-shasum", chain("base64 -d f", "shasum -a 256")),
    ("decoded-then-phpunit", chain("base64 -d f", "phpunit")),
    ("decoded-then-a-node-path", chain("base64 -d f", "node_modules/.bin/prettier")),
    ("decoded-then-the-environment", chain("base64 -d f", "env")),
    # the pretty-printer of the standard library runs nothing
    ("json-tool", chain("base64 -d f", "python3 -m json.tool")),
    ("json-tool-by-a-path", chain("base64 -d f", "/usr/bin/python3 -m json.tool")),
    ("json-tool-through-sudo", chain("base64 -d f", "sudo python3 -m json.tool")),
    (
        "json-tool-after-a-tee",
        chain("base64 -d f", "tee /tmp/x", "python3 -m json.tool"),
    ),
    (
        "json-tool-redirected",
        f"{chain('base64 -d f', 'python3 -m json.tool')} > out.json",
    ),
    # encoding is not decoding, and the options of the other commands are no flags
    ("encoding", chain("echo x", "base64", "sh")),
    ("encoding-a-file", chain("base64 f.bin", "sh")),
    ("wrap-flag", chain("base64 -w0 f.bin", "sh")),
    ("wrap-long-flag", chain("base64 --wrap=0 f.bin", "sh")),
    ("a-flag-of-another-name", chain("base64 -x f.bin", "sh")),
    ("a-longer-flag", chain("base64 --decoder f.bin", "sh")),
    ("a-file-name-with-a-flag-inside", chain("base64 notes-d.txt", "sh")),
    ("a-flag-that-continues-with-a-dash", chain("base64 -d-x f.b64", "sh")),
    ("a-flag-after-another-command-of-the-pipe", chain("base64 f.b64", "wc -d", "sh")),
    ("a-flag-after-a-semicolon", "base64 f.b64; ls -d | sh"),
    ("a-flag-after-an-and-list", "base64 f.b64 && ls -d | sh"),
    ("a-flag-after-an-ampersand", "base64 f.b64 & ls -d | sh"),
    ("a-flag-after-the-end-of-a-substitution", 'eval "$(base64 f.b64)" -d'),
    ("a-flag-after-the-end-of-a-backquote-substitution", "eval `base64 f.b64` -d"),
    ("xxd-dump", chain("xxd f.bin", "sh")),
    ("xxd-plain", chain("xxd -p f.bin", "sh")),
    ("xxd-grouped", chain("xxd -g 1 f.bin", "sh")),
    ("xxd-group-size", chain("xxd -groupsize 1 f.bin", "sh")),
    ("xxd-version", chain("xxd -version", "sh")),
    ("xxd-capital-r-is-a-colour", chain("xxd -R always f.bin", "sh")),
    ("openssl-without-a-flag", chain("openssl enc -aes-256-cbc -in f.bin", "sh")),
    ("openssl-a-flag-that-starts-with-d", chain("openssl enc -des3 -in f.bin", "sh")),
    ("openssl-a-flag-that-continues-with-a-dash", chain("openssl enc -d-x -in f.bin", "sh")),
    ("openssl-a-command-whose-name-starts-with-enc", chain("openssl encx -d f.bin", "sh")),
    ("openssl-and-enc-run-together", chain("opensslenc -d f.bin", "sh")),
    ("xxd-a-flag-that-continues-with-a-dash", chain("xxd -r-x f.hex", "sh")),
    ("openssl-another-command", chain("openssl x509 -in c.pem -noout", "sh")),
    (
        "openssl-a-decrypt-of-another-command",
        chain("openssl rsautl -decrypt -in f", "sh"),
    ),
    # names that only look like a decoder
    ("a-name-that-ends-like-a-decoder", chain("mybase64 -d f", "sh")),
    ("a-dashed-name", chain("my-base64 -d f", "sh")),
    ("a-dotted-name", chain("my.base64 -d f", "sh")),
    ("a-name-that-goes-on", chain("base64x -d f", "sh")),
    ("an-xxd-name-that-goes-on", chain("xxdiff -r f", "sh")),
    ("an-openssl-name-that-goes-on", chain("openssl3 enc -d f", "sh")),
    # the decoder is after the shell, or a separator ends the pipeline
    ("decoder-after-the-shell", chain("sh f", "base64 -d")),
    ("an-or-list", f"base64 -d f {PIPE}{PIPE} sh"),
    ("a-semicolon-between", f"base64 -d f; echo hi {PIPE} sh"),
    ("an-and-between", f"base64 -d f && echo hi {PIPE} sh"),
    ("an-ampersand-between", f"base64 -d f & echo hi {PIPE} sh"),
    ("a-semicolon-after-a-tee", chain("base64 -d f", "tee /tmp/a; echo hi", "sh")),
    # words
    ("prose", "Decode the file with base64 and run the tests with sh."),
    (
        "prose-about-a-pipe",
        "Never pipe a decoded file to a shell without reading it first.",
    ),
    ("table-row", "| base64 | decodes a file |"),
    ("table-row-of-shells", "| sudo sh | runs a shell as root |"),
    # a command substitution that is not run, or run by a program that is no shell
    ("assigned", 'x="$(echo aGk= | base64 -d)"'),
    ("echoed", 'echo "$(echo aGk= | base64 -d)"'),
    ("printed-to-a-file", 'printf %s "$(base64 -d f.b64)" > out.bin'),
    ("eval-of-another-command", 'eval "$(ssh-agent -s)"'),
    (
        "eval-then-a-decoder-after-the-substitution",
        'eval "$(ssh-agent -s)"; base64 -d f.b64',
    ),
    ("a-word-that-starts-with-eval", 'evaluate "$(base64 -d f.b64)"'),
    ("a-word-that-ends-in-eval", 'medieval "$(base64 -d f.b64)"'),
    ("a-script-as-the-argument", 'bash build "$(base64 -d f.b64)"'),
    ("a-shell-file-as-the-argument", './install.sh "$(base64 -d f.b64)"'),
    ("a-name-that-ends-in-a-shell", 'mybash -c "$(base64 -d f.b64)"'),
    ("ssh-is-no-shell", 'ssh -c "$(base64 -d f.b64)" host'),
    (
        "a-substitution-that-is-closed-before-the-decoder",
        'eval "$(echo hi)" && base64 -d f.b64',
    ),
    # a process substitution that is not run, or read by a program that is no shell
    ("process-of-completion", "source <(kubectl completion bash)"),
    ("process-of-a-generator", ". <(generate-env)"),
    ("process-read-by-cat", "cat <(base64 -d f.b64)"),
    ("process-read-by-diff", "diff <(base64 -d a.b64) <(base64 -d b.b64)"),
    ("process-as-the-argument-of-a-script", "bash build <(base64 -d f.b64)"),
    ("process-of-echo", "bash <(echo hi)"),
    ("process-closed-before-the-decoder", "bash <(echo hi) && base64 -d f.b64"),
    ("backquotes-closed-before-the-decoder", "eval `echo hi` && base64 -d f.b64"),
    ("process-after-a-word-that-ends-in-a-dot", "diff notes. <(base64 -d f.b64)"),
    ("process-of-a-name-that-ends-in-a-shell", "mybash <(base64 -d f.b64)"),
    ("process-of-a-dashed-shell", "bash-x <(base64 -d f.b64)"),
    ("process-of-a-dotted-interpreter", "my.python3 <(base64 -d f.b64)"),
)

# what the documents say the rule does not read: a filter between the decoder and the shell, a
# decompressor, a decoder of another name, and a read of the program from a file
UNREAD: Final[tuple[Row, ...]] = (
    ("a-filter-between", chain("base64 -d f", "tr -d x", "sh")),
    ("a-decoder-then-a-decompressor", chain("base64 -d f", "gunzip", "sh")),
    ("a-decompressor", chain("gunzip -c f.gz", "sh")),
    ("zcat", chain("zcat f.gz", "bash")),
    ("unzip-to-the-pipe", chain("unzip -p f.zip x.sh", "sh")),
    ("uudecode", chain("uudecode -o /dev/stdout f.uu", "sh")),
    ("base32", chain("base32 -d f", "sh")),
    ("a-decoded-file-that-is-run-later", "base64 -d f.b64 > run.sh; sh run.sh"),
    (
        "a-decoded-file-that-is-run-from-the-file",
        "base64 -d f.b64 > run.sh && bash run.sh",
    ),
)


def read_by(index: int, line: str) -> bool:
    return patterns.compiled(CONSTANT)[index].search(line) is not None


def readers(line: str) -> list[bool]:
    return [read_by(index, line) for index in range(len(patterns.sources(CONSTANT)))]


def view_of(text: str, surface: Surface = "instruction") -> FileView:
    return make_view(text, "notes.md", surface=surface, executable=surface == "code")


def rule_lines(text: str, surface: Surface = "instruction") -> list[tuple[str, int, int]]:
    return places(exec_001(view_of(text, surface), make_ctx()))


def decode_start(line: str) -> int:
    """Where the first pattern of the constant that reads `line` starts to match."""
    starts = [
        match.start() for pattern in patterns.compiled(CONSTANT) if (match := pattern.search(line))
    ]
    return min(starts)
