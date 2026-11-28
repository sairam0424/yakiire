# Changelog

All notable changes are listed here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), with an extra "Known limits" section. Nothing has been released yet: everything below is under `Unreleased` and the version is still `0.0.0`. Bugs found and fixed during development, before any release, are not listed.

## [Unreleased]

### Added

- `yakiire telemetry unused`: skills that are available but were not used in the window (default 28 days), read from your Claude Code session files with no setup (`--source spool` reads the hook collector's spool instead). "Available" approximates what Claude Code loads: your own skill folders, the skills of installed plugins that `settings.json` does not disable (`plugin:skill`), minus skills set to `"off"` in `skillOverrides`. Names that were used but are not among the available skills are listed separately. `--skills-dir` adds project skill folders. Only the `settings.json` in the config directory is read.
- `yakiire telemetry top`: skills ranked by use, read from your Claude Code session files with no setup, telling typed commands apart from model-chosen calls and counting calls that never completed as attempts. `--source spool` reads the experimental hook collector's spool instead (exit 2 until `init`). `--home` only goes with `--source spool`, as `--projects-dir` only goes with `--source transcripts`.
- `yakiire scan hash`: the content hash of a skill folder (`adr-skill-sha256-v1`), with `--files`, `--json` and `--verify`.
- An experimental opt-in hook collector (`init`, `enable`, `disable`, `hooks print`, `hooks verify`, `status`, and the `yakiire-hook` program) that records skill, session and subagent events (event names, times, ids, skill names, the model name; with `hooks print --all-tools` also tool and MCP server names) into a private local spool. `DO_NOT_TRACK=1` or `YAKIIRE_TELEMETRY=off` makes it write nothing. `hooks print --home` carries a chosen state directory into the hook. Only an explicit `YAKIIRE_EVAL=1` marks events as eval traffic; session files are never tagged.
- `yakiire.core.redact`: a best-effort redaction helper for secret-shaped text. No command uses it yet, so it protects nothing in this version (see SECURITY.md).
- `yk` as a short alias for `yakiire`, `--version`, `-h` and `python -m yakiire`.
- Notes on stderr in text output, so stdout stays a clean table, when events were left out as eval traffic, when `top` cut its list by `--limit`, when a spool began inside the window, when spool files could not be read, when reading the spool stopped at a limit, and when `settings.json`, a plugin or a `--skills-dir` could not be used. With `--json` the same facts are fields (`eval_excluded`, `skills_total`, `settings_readable`, `transcript_files_read`, `unreadable_files` and, for the spool, `spool_capped`), except that a spool beginning inside the window has no field. `unused` prints its own `showing N of M` line under the table, on stdout.
- The help defines the words the numbers use (usage, agent, user, attempts, users, available, used).
- Continuous integration on Linux (Python 3.12 and 3.13) and macOS (3.13): lint, format, strict type checks and the tests that gate a change (the wall-clock `slow` tests run in a separate job that does not gate), plus a package check: the wheel must carry `LICENSE`, `NOTICE` and a README description, and the source release must not contain `live/`.

### Known limits

Listed in [SECURITY.md](SECURITY.md) (section "Known limits"); the README's section "Limits you should know" repeats the ones that show in the numbers. Among them: the transcript format is not a public contract, "used" means seen by name, the redaction helper is best effort and not used by any command, name-shaped secrets are stored and printed as they are, someone who can write to the state directory can forge or fill the spool, the config directory is trusted to say where plugins live, and `scan hash` is a content identity, not tamper evidence.
