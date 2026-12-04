from __future__ import annotations

from angr.analyses.decompiler.vm_stack_select import fold_stack_select_loads

from .optimization_pass import OptimizationPass, OptimizationPassStage


class StackSelectLoadFolder(OptimizationPass):
    """
    Rewrite the loads of devirtualized VM bodies that select one of two stack slots into ITE expressions.
    """

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.AFTER_SSA_LEVEL1_TRANSFORMATION
    NAME = "Fold loads that select between two stack slots"
    DESCRIPTION = __doc__.strip()

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)
        self.analyze()

    def _check(self):
        return True, None

    def _analyze(self, cache=None):
        arch = self.project.arch
        bp = None if self._func.info.get("bp_as_gpr", False) else arch.bp_offset
        frame_regs = tuple(off for off in (arch.sp_offset, bp) if off is not None)
        fold_stack_select_loads(self._graph, self.manager, frame_regs)
