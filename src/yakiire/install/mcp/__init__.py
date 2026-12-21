"""The MCP gateway commands of the installer (S03): the settings seam, the scope rule, and (in
later modules of this package) call, list, search, register and the Cursor `mcp.json` merge.

Nothing here is imported by `yakiire.cli`; the command group is exposed by `cli_mcp` and
registered in a later wave. This package starts no process, opens no socket and reads no
environment: the gateway client, the token and the roots are all injected.
"""
