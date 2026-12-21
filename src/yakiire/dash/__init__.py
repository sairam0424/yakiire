"""The static dashboard of the S05 telemetry pipeline: pages built from the stored measures.

Nothing here is imported by `yakiire.cli` or `yakiire.telemetry.hook`; the package is built by
`yakiire dash build` once that command is registered. Every module except `dash.cli` is free of
Typer, and none opens a socket or starts a process.
"""
