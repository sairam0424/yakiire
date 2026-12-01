"""The skill file format: the pieces `lint` and `scan` share.

Three small modules here import nothing but the standard library and are used by both commands,
so the two cannot read a SKILL.md differently: `split` (where the frontmatter ends and the body
starts, with line numbers), `allowed_tools` (a tokenizer that does not break on a space inside
parentheses) and `ignore_grammar` (the one spelling of a suppression comment). The parser, the
stages and the discovery that need a YAML library are added to this package by the lint lane.
"""
