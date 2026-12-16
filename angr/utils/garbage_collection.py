from __future__ import annotations

import contextlib
import gc
import threading
from collections.abc import Iterator

YOUNG_GENERATION_THRESHOLD = 100_000

_lock = threading.Lock()
_depth = 0
_restore: tuple[tuple[int, int, int], tuple[int, int, int]] | None = None


@contextlib.contextmanager
def large_young_generation() -> Iterator[None]:
    """
    Raise the allocation threshold of the youngest generation of the garbage collector while the block runs.

    The thresholds of the garbage collector are process-wide.
    Nested blocks and blocks in other threads share one raise, and we restore the old thresholds when the last block
    exits.

    We do not change the thresholds when the threshold of the youngest generation is zero or is already larger.
    We do not restore the old thresholds when the thresholds were changed while the block was running.
    """
    global _depth, _restore  # pylint:disable=global-statement
    with _lock:
        _depth += 1
        if _depth == 1:
            old = gc.get_threshold()
            if 0 < old[0] < YOUNG_GENERATION_THRESHOLD:
                new = (YOUNG_GENERATION_THRESHOLD, old[1], old[2])
                gc.set_threshold(*new)
                _restore = (old, new)
    try:
        yield
    finally:
        with _lock:
            _depth -= 1
            if _depth == 0 and _restore is not None:
                old, new = _restore
                _restore = None
                if gc.get_threshold() == new:
                    gc.set_threshold(*old)
