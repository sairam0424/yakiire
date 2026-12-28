"""The composition root: what hands the real process, folders and files to the installer apps.

The apps take everything from outside (`install.cli_deps`). This package builds those values, so
it lives outside `install`.

`ambient` is the one module that reads the process; `context` builds the roots, the layered
configuration, the trusted marketplace and the child-process helpers from an `Ambient`;
`apply_context` builds the one context every apply run gets. Importing this package loads nothing.
"""
