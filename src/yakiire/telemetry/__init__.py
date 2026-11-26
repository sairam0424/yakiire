"""Telemetry: the hook emitter, its privacy rules, the spool and the hook-only measure.

`hook`, `privacy` and `spool` run in a fresh process on every Claude Code hook event, so they
import only the cheapest standard-library modules and never `yakiire.core` (S05 test T6(h)).
This package's `__init__` therefore imports nothing at all.
"""
