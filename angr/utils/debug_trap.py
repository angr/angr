"""Developer debug traps that do not abort batch runs.

The VM deobfuscation analyses mark unexpected states with `import ipdb; ipdb.set_trace()`.
A batch run has no tty, so ipdb raises `BdbQuit` and the whole analysis dies.

`debug_trap` logs the diagnostic and continues. Set `PUSHAN_DEBUG_TRAPS=1` to get the interactive debugger
back.
"""

from __future__ import annotations

import logging
import os
import sys

_l = logging.getLogger(__name__)

_ENV = "PUSHAN_DEBUG_TRAPS"


def traps_enabled() -> bool:
    return os.environ.get(_ENV, "").lower() in {"1", "true", "yes", "y"}


def debug_trap(message: str, **context) -> None:
    """Log that an unexpected state was reached and continue.

    When `PUSHAN_DEBUG_TRAPS=1` is set, we break into ipdb at the frame of the caller.
    """
    if traps_enabled():
        import ipdb  # pylint:disable=import-outside-toplevel

        ipdb.set_trace(sys._getframe().f_back)
        return
    if context:
        detail = ", ".join(f"{k}={v!r}" for k, v in context.items())
        _l.warning("debug trap: %s (%s)", message, detail)
    else:
        _l.warning("debug trap: %s", message)
