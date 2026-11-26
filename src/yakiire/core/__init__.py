"""Core kernel: ids, clock, config, errors, storage, redaction and the folder hash.

Importing this package must stay cheap and import nothing beyond the standard library; the
hook emitter deliberately never imports it (S05 test T6(h)).
"""
