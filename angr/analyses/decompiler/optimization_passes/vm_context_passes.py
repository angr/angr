"""
The optimization passes that handle the global context of a devirtualized VM. See `vm_context_globals`.
"""

from __future__ import annotations

from angr.analyses.decompiler.dead_global_stores import CallGlobalReads
from angr.analyses.decompiler.vm_context_globals import (
    find_vm_context_layout,
    forward_vm_context_stores,
    promote_vm_context_slots,
    spin_lock_words,
)

from .optimization_pass import OptimizationPass, OptimizationPassStage

#: The scratch key of the addresses of the VM lock words.
LOCK_WORDS_KEY = "vm_lock_words"
#: The scratch key of the layout of the VM context. Clinic passes this layout to AILSimplifier.
LAYOUT_KEY = "private_global_layout"
#: The scratch key of the IDs of the variables that name the values stored into the VM context.
NAMED_VVARS_KEY = "vm_named_vvars"


def forward_context_globals(
    project, graph, manager, variable_map, scratch, func_addr, new_vvar_id, merge_copies=False
) -> bool:
    """
    Forward the values stored into the global context of a devirtualized VM to the loads that read them.

    :param merge_copies: Whether block copies that were specialized apart may join their predecessors. The
                         Themida flag patterns expect the copies, so we only set it after the VM transforms.
    :return:             True if any load was forwarded. False otherwise.
    """
    layout = scratch.get(LAYOUT_KEY)
    if layout is None:
        # simplification removes the lock operations that identify the VM context, so we only find the layout once
        layout = scratch[LAYOUT_KEY] = find_vm_context_layout(project, graph, scratch.get(LOCK_WORDS_KEY, set()))
    if not layout:
        return False
    call_reads = CallGlobalReads(project, variable_map)
    forwarded = forward_vm_context_stores(
        graph,
        layout,
        manager,
        call_reads,
        func_addr,
        new_vvar_id=new_vvar_id,
        named_vvars=scratch.setdefault(NAMED_VVARS_KEY, set()),
        merge_copies=merge_copies,
    )
    return forwarded > 0


def promote_context_slots(graph, manager, scratch, func_addr, new_vvar_id, stack_addresses_only=False) -> bool:
    """
    Turn the private VM context slots that forwarding cannot resolve into SSA variables.

    :return: True if any slot was promoted. False otherwise.
    """
    layout = scratch.get(LAYOUT_KEY)
    if not layout:
        return False
    promoted = promote_vm_context_slots(
        graph,
        layout,
        manager,
        new_vvar_id,
        func_addr,
        named_vvars=scratch.setdefault(NAMED_VVARS_KEY, set()),
        stack_addresses_only=stack_addresses_only,
    )
    return promoted > 0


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
        self._scratch[NAMED_VVARS_KEY] = set()


class VMContextPass(OptimizationPass):
    """
    Base class of the passes that rewrite accesses to the global context of a devirtualized VM in place.
    """

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.BEFORE_STACK_SSA
    KEEP_VVAR_IDS_WITHOUT_OUT_GRAPH = True

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)
        self._changed = False
        self.analyze()
        # We set the output after `analyze`, which drops the structurability cache of a pass with an output
        if self._changed:
            self.out_graph = self._graph

    def _check(self):
        return True, None

    def _next_vvar_id(self) -> int:
        varid = self.vvar_id_start
        self.vvar_id_start += 1
        return varid


class VMContextGlobalForwarder(VMContextPass):
    """
    Forward the values stored into the global context of a devirtualized VM to the loads that read them.
    """

    NAME = "Forward stores to a VM context"
    DESCRIPTION = __doc__.strip()

    def _analyze(self, cache=None):
        self._changed = forward_context_globals(
            self.project,
            self._graph,
            self.manager,
            self.manager.variable_map,
            self._scratch,
            self._func.addr,
            self._next_vvar_id,
        )


class VMContextStackSlotPromoter(VMContextPass):
    """
    Turn the unresolved VM context slots that hold stack addresses into SSA variables. A VM stack pointer in the VM
    context must become a stack address before we build stack variables.
    """

    NAME = "Promote VM context slots that hold stack addresses"
    DESCRIPTION = __doc__.strip()

    def _analyze(self, cache=None):
        self._changed = promote_context_slots(
            self._graph, self.manager, self._scratch, self._func.addr, self._next_vvar_id, stack_addresses_only=True
        )
