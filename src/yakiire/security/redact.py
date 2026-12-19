"""The public path to the redactor (D-S12-29).

S05 owns `redact_text` (`yakiire.core.redact`, D-S05-23). This module only gives it a name under
the scanner's package, so that code which wants the redactor of the security layer imports
`yakiire.security.redact` and no second pattern set exists. The name is the very function object of
the S05 module (not a copy, not a wrapper), so a spy that swaps the function in the modules that
hold it sees every caller.
"""

from yakiire.core.redact import redact_text

__all__ = ["redact_text"]
