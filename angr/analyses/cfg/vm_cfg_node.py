from __future__ import annotations

from typing import TYPE_CHECKING

from angr.knowledge_plugins.cfg.cfg_node import CFGENode, clone_irsb

if TYPE_CHECKING:
    from angr.block import Block, SootBlock


class VMCFGENode(CFGENode):
    """
    A CFGENode of a VM deobfuscation CFG.

    Each VMCFGENode owns its IRSB because the VM deobfuscation passes rewrite the statements of each node.
    """

    __slots__ = ()

    def __init__(self, addr, size, cfg, *, irsb=None, irsb_owned=False, **kwargs):
        """
        :param irsb_owned: The caller passes an IRSB that nobody else holds, so we do not clone the IRSB.
        """
        super().__init__(addr, size, cfg, irsb=irsb, **kwargs)

        # Some lifters, such as pcode, hold native objects that cannot be copied, so we share the IRSB.
        if irsb_owned:
            self.irsb = irsb
        else:
            try:
                self.irsb = clone_irsb(irsb)
            except (TypeError, ValueError):
                self.irsb = irsb

    @property
    def block(self) -> Block | SootBlock | None:
        # `CFGNode.block` lifts the bytes at `self.addr` again and loses the rewritten IRSB, so we build the block
        # from the IRSB.
        if self.irsb is not None and not (self.is_simprocedure or self.is_syscall):
            project = self._cfg_model.project if self._cfg_model is not None else None
            if project is not None:
                from angr.block import Block as _Block  # pylint:disable=import-outside-toplevel

                return _Block(self.irsb.addr, project=project, vex=self.irsb)
        return super().block

    def __getstate__(self):
        s = super().__getstate__()
        s["irsb"] = self.irsb
        return s

    def __setstate__(self, state):
        self.__init__(
            state["addr"],
            state["size"],
            None,
            simprocedure_name=state["simprocedure_name"],
            no_ret=state["no_ret"],
            function_address=state["function_address"],
            block_id=state["block_id"],
            instruction_addrs=state["instruction_addrs"],
            thumb=state["thumb"],
            byte_string=state["byte_string"],
            is_syscall=state["is_syscall"],
            name=state["_name"],
            syscall_name=state["syscall_name"],
            looping_times=state["looping_times"],
            depth=state["depth"],
            callstack_key=state["_callstack_key"],
            creation_failure_info=state["creation_failure_info"],
            irsb=state["irsb"],
            vm_vpc=state["vm_vpc"],
        )

    def copy(self):
        return type(self)(
            self.addr,
            self.size,
            self._cfg_model,
            simprocedure_name=self.simprocedure_name,
            no_ret=self.no_ret,
            function_address=self.function_address,
            block_id=self.block_id,
            irsb=self.irsb,
            instruction_addrs=self.instruction_addrs,
            thumb=self.thumb,
            byte_string=self.byte_string,
            vm_vpc=self.vm_vpc,
            input_state=self.input_state,
            syscall_name=self.syscall_name,
            looping_times=self.looping_times,
            is_syscall=self.is_syscall,
            depth=self.depth,
            final_states=self.final_states[::],
            callstack_key=self.callstack_key,
        )
