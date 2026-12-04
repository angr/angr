"""
The optimization passes that handle the global context of a devirtualized VM. See `vm_context_globals`.
"""

from __future__ import annotations

from angr.analyses.decompiler.vm_context_globals import spin_lock_words

from .optimization_pass import OptimizationPass, OptimizationPassStage

#: The scratch key of the addresses of the VM lock words.
LOCK_WORDS_KEY = "vm_lock_words"


class VMLockWordCollector(OptimizationPass):
    """
    Record the addresses of the VM lock words. The VM lock identifies the VM context, so we record it before
    simplification removes it.
    """

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.AFTER_SSA_LEVEL0_TRANSFORMATION
    NAME = "Collect the lock words of a VM context"
    DESCRIPTION = __doc__.strip()

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)
        self.analyze()

    def _check(self):
        return True, None

    def _analyze(self, cache=None):
        self._scratch[LOCK_WORDS_KEY] = spin_lock_words(self._graph)
