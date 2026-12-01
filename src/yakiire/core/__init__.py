"""Core kernel: ids, clock, config, errors, storage, redaction and the folder hash.

Importing this package must stay cheap and import nothing beyond the standard library; the
hook emitter deliberately never imports it (S05 test T6(h)).

Standard library only (each imported under `python -S` by a test): errors, clock, ids, config,
db, folderhash, redact and terminal (tests/core/test_stdlib_only.py), and exitcodes, events,
canonical_json, displaypath, safeio, mcpsurfaces and the skillfmt leaves split, allowed_tools and
ignore_grammar (tests/core/test_stdlib_only_wave_a.py).

The two declared exceptions are core.skillfmt (the parser) and core.lint (the engine and its
command group). They use ruamel.yaml and markdown_it, and core.lint.cli_lint uses typer, but
the heavy imports sit inside functions, so `import yakiire.cli` loads none of them.
"""
