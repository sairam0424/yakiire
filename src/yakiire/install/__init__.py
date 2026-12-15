"""The installer (S03): the frozen seam the wave-2 install lanes build against.

This package starts as the seam only: shared types and protocols (`seam`), the one error family
and its exit classes (`errors`, `exitmap`), the injected roots (`roots`) and the per-agent
capability table (`capabilities`). Nothing here starts a process, opens a database or a socket,
or reads the real home (`roots.default_roots` is the one place that does).
"""
