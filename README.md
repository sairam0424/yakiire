# yakiire

Which Claude Code skills do you actually use, and which have you never touched?

yakiire reads the session files that Claude Code already keeps on your machine and tells you. The commands below only read: they write nothing, install nothing into Claude Code and send nothing anywhere. The one part that writes, and only to its own folder, is the optional, experimental [hook collector](#experimental-the-hook-collector): `init` creates the folder with collection off, and no event is recorded until you run `enable`. (`top` and `unused` are top-level commands. The group `telemetry` is for the optional collector (`init`, `enable`, `disable`, `hooks`, `status`) and also keeps `top` and `unused` under their old names. Nothing leaves your machine.)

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
$ yakiire scan hash path/to/a-skill
0d8c954531fba4fdb1789419a00aaf445af1bc30c948030eb9ec6251d456ee44  (1 files, 53 bytes)
```

The hash covers the regular files of the folder (sorted by path, with the execute bit; hidden files included; no line-ending changes). yakiire reimplements the folder-hash algorithm of Uber's open-source ADR (`adr-skill-sha256-v1`) from its documented behaviour (see `NOTICE`); its output has not been compared with ADR's own tool, so do not assume the two give equal hashes. Symlinks and special files inside the folder are skipped (a symlink given as the path itself is followed), and a note on stderr says how many and names the first three; `--json` reports `symlinks_skipped` and `special_skipped`. So the hash identifies content; it does not prove a folder is untampered, and `--verify` refuses a folder that has any symlink or special file (a change behind a link would still verify) unless you pass `--allow-links` to verify the regular files only. File boundaries are not length-framed, and empty directories and file modes other than the execute bit are not part of it (see [SECURITY.md](SECURITY.md)). Use it to compare a copy with an original you control. `--files` lists what was hashed (`x` marks an executable file; file names with control characters or backslashes are shown as escapes such as `\x1b`, `\n` and `\\`; it has no effect with `--json`), `--json` gives a machine-readable result, and `--verify HASH` exits 1 on a mismatch or a refusal (with `--json`, `verified` is `false` for a mismatch and `null` for a refusal, which also carries `"refused": "links_not_covered"`). It refuses more than 10,000 files, 20 MiB for one file or 100 MiB in total.

## Related: Claude Code's own `/skill-doctor`

Claude Code has a built-in `/skill-doctor` (its documentation says version 2.1.252 or later; the release notes announce it in 2.1.261). The documentation says it shows what each skill costs in context and how often it is used, flags skills that were never invoked, and lists plugins not used recently (it is not available when Claude Code skips feature-flag fetching, which the documentation says it does with `DO_NOT_TRACK`, `DISABLE_TELEMETRY`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` or `CLAUDE_CODE_DISABLE_FEATURE_FLAGS` set, on a third-party provider such as Amazon Bedrock, Claude Platform on AWS, Google Cloud's Agent Platform or Microsoft Foundry, and in a Claude apps gateway session; it leaves out bundled and enterprise skills). Its documentation does not state a time window, a split between model-chosen and typed calls, or machine-readable output, and it does not say how skills switched off in `skillOverrides` are treated. yakiire is a separate, offline, read-only command with a window you choose, that split, `--json` output and a count of skills you switched off, so the two can disagree; if `/skill-doctor` works for you, read both. yakiire reads the session files directly, so it works in the sessions where `/skill-doctor` is unavailable. It says nothing about context cost.

## What it reads, and what it keeps

`top` and `unused` are read-only (with their default source): they write nothing, create no state directory and make no network connection. `top` reads only the session files under `~/.claude/projects` (or `$CLAUDE_CONFIG_DIR/projects`, `<--config-dir>/projects`, or the directory you pass with `--projects-dir`), to find skill calls and typed commands. `unused` and `top --all` (a plain `top` does not) read those and also:

- the `settings.json` in your config directory: the file is parsed whole (one over 8 MiB is treated as unreadable, with a note), but only `skillOverrides` and `enabledPlugins` are used and the rest is discarded, never printed or stored;
- whether `settings.json` in your config directory and `.claude/settings.local.json` in the folder you run it from exist (to say so in a note; the second file is never opened);
- the plugin registry (`plugins/installed_plugins.json`) and the names of the skill folders in your own `skills/`, in each installed plugin (at the path the registry records) and in any `--skills-dir`. They check that a `SKILL.md` exists but never read it. A folder the registry names is read wherever it points (an absolute path, or one relative to the folder you run from), and a symlinked skill folder is followed. The output names the skills and plugins it lists, including private ones and ones never used: check it before pasting it anywhere.

Message text, tool inputs and results, arguments and working directories are never copied into any output. Skill names must look like names (ASCII letters and digits, `.`, `_`, `-`, starting with a letter or digit, each part up to 64 characters, with an optional `plugin:` prefix); anything else, including names with accented or non-Latin letters, is shown as `invalid:<hash>` (that covers names the model sent and the spool: a typed command whose name has characters outside letters, digits and `. _ - :` is not counted, and a skill folder on disk whose name does not look like a name is not listed: `unreadable` counts it, with a note). A secret that happens to look like a name would be shown as it is; see [SECURITY.md](SECURITY.md). One note does print a path: when a session file or folder cannot be opened or listed, it names the first three, relative to the sessions folder and with control characters escaped. Claude Code names a project's folder after its working directory, so check that line before pasting the output anywhere. The `scanning` line and the note about `settings.json` also print the path of your config directory (with control characters escaped).

Results go to stdout. `scanning...` and every `note:` line go to stderr, so `--json` is one clean JSON document you can pipe. With `--json` the notes are not printed; the same facts are fields (for example `transcript_files_read`, `eval_excluded`, `unreadable_files`, `symlinks_skipped`, `special_skipped`, `oldest_session_file` and, for the spool, `spool_capped`), except that a spool which began inside the window, the names of files that could not be opened, a missing `settings.json`, a project `settings.local.json` and the count of zero rows (count the rows yourself) have no field. `unused` prints its own `showing N of M` line under the table, on stdout; `top` prints its line on stderr. With `--json`, `top` sets `truncated` to true when `--limit` cut the list, and `skills_total` counts every row before it, or with `--only` the rows the filter kept (`unused` has `truncated` and `never_used` instead). `top --by agent|user` adds `by` after `window_days` (it is left out of the default and of an explicit `--by usage` without `--all`, so a missing `by` means `usage`); `top --all` also adds `by`, `available` and the inventory fields of `unused --json` (`switched_off`, `switched_off_skills`, `plugins_read`, `plugins_disabled`, `disabled_plugin_skills`, `unreadable`, `settings_readable`, `skills_dirs_without_skills`) and an `origin` on every row (`null` for a name that is not among the skills found). The default `top --json` has none of these. On exit 2 `top` and `unused` print nothing on stdout (the message is on stderr), so a pipeline should check the exit code. `top` prints `(no skill invocations in the window)` on stdout when nothing was used, even when `--all` listed zero rows; a `--skills-dir` that does not exist or holds no skills gives a note and exit 0. A closed pipe (`yakiire ... | head`) ends the program quietly, as it does any Unix tool (a shell with `pipefail` then reports status 141), and the `note:` lines not yet printed are lost with it. Exit codes: 0 success; 2 for a usage or configuration problem (an unknown option, a missing `--config-dir` or `--projects-dir`, a state directory that was never initialised); 1 for a failed check (`hooks verify`, `scan hash --verify`), a refused hash (including a path that cannot be listed) or an operating-system error such as a state directory that cannot be written.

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
- A day's file is capped at 64 MiB. yakiire never deletes collected data. To stop completely: run `disable`, delete the hook entries you merged into Claude Code's settings, delete the state directory (`~/.yakiire`, or whatever `--home` / `YAKIIRE_HOME` points at), and only then `uv tool uninstall yakiire` (hook entries left behind would point at a missing program).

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
