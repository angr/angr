from __future__ import annotations

import copy
from typing import TYPE_CHECKING

import archinfo
from pyvex.enums import VEXObject

from angr.codenode import BlockNode
from angr.engines.successors import SimSuccessors
from angr.knowledge_plugins.cfg.cfg_node import CFGENode

if TYPE_CHECKING:
    from angr.block import Block, SootBlock

_IR_SLOTS: dict[type, tuple[str, ...]] = {}


def _ir_slots(cls: type) -> tuple[str, ...]:
    slots = _IR_SLOTS.get(cls)
    if slots is None:
        names: list[str] = []
        for klass in cls.__mro__:
            for name in getattr(klass, "__slots__", ()):
                if name not in ("__dict__", "__weakref__") and name not in names:
                    names.append(name)
        slots = _IR_SLOTS[cls] = tuple(names)
    return slots


def _clone_ir(obj, memo: dict):
    t = type(obj)
    if t is list:
        return [_clone_ir(x, memo) for x in obj]
    if t is tuple:
        return tuple(_clone_ir(x, memo) for x in obj)
    if isinstance(obj, VEXObject):
        new = memo.get(id(obj))
        if new is not None:
            return new
        new = object.__new__(t)
        memo[id(obj)] = new
        for name in _ir_slots(t):
            try:
                value = getattr(obj, name)
            except AttributeError:
                continue
            setattr(new, name, _clone_ir(value, memo))
        attrs = getattr(obj, "__dict__", None)
        if attrs:
            new.__dict__.update({k: _clone_ir(v, memo) for k, v in attrs.items()})
        return new
    if t in (int, str, bytes, bool, float, type(None)) or isinstance(obj, archinfo.Arch):
        return obj
    return copy.deepcopy(obj, memo)


def clone_irsb(irsb):
    """
    Create a deep copy of a VEX IRSB. The copy shares the arch, and we clone the IR objects
    structurally. We still deep-copy anything that is not VEX IR.
    """
    return _clone_ir(irsb, {})


class VMCFGENode(CFGENode):
    """
    A CFGENode of a VM deobfuscation CFG.

    Each VMCFGENode owns its IRSB because the VM deobfuscation passes rewrite the statements of each node.
    The VM CFGs hold one node for each VM program counter at an address, so `vm_vpc` is a part of the identity of
    a VMCFGENode.
    """

    __slots__ = ("vm_vpc",)

    def __init__(self, addr, size, cfg, *, irsb=None, irsb_owned=False, vm_vpc=None, **kwargs):
        """
        :param irsb_owned: The caller passes an IRSB that nobody else holds, so we do not clone the IRSB.
        :param vm_vpc:     The VM program counter under which this node was reached.
        """
        self.vm_vpc = vm_vpc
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

    def __repr__(self):
        s = "<CFGENode "
        if self.name is not None:
            s += self.name
        s += hex(self.addr) + " "
        if self.callstack_key is not None:
            s += "("
            for frame in self.callstack_key:
                s += (str(hex(frame)) + " ") if frame is not None else str(frame)
            s += ")"
        s += "vm-vpc:" + str(self.vm_vpc) + " "
        if self.size is not None:
            s += f"[{self.size}]"
        if self.looping_times > 0:
            s += f" - {self.looping_times}"
        if self.creation_failure_info is not None:
            s += f" - creation failed: {self.creation_failure_info.long_reason}"
        s += ">"
        return s

    def __eq__(self, other):
        if isinstance(other, SimSuccessors):
            raise TypeError("You do not want to be comparing a SimSuccessors instance to a CFGNode.")
        if not isinstance(other, CFGENode):
            return False
        return (
            self.callstack_key == other.callstack_key
            and self.vm_vpc == getattr(other, "vm_vpc", None)
            and self.addr == other.addr
            and self.size == other.size
            and self.looping_times == other.looping_times
            and self.simprocedure_name == other.simprocedure_name
        )

    def __hash__(self):
        return hash(
            (
                self.callstack_key,
                self.vm_vpc,
                self.addr,
                self.looping_times,
                self.simprocedure_name,
                self.creation_failure_info,
            )
        )

    def to_codenode(self):
        # the block node has the block ID
        if self.is_syscall or self.is_simprocedure:
            return super().to_codenode()
        return BlockNode(self.addr, self.size, thumb=self.thumb, block_id=self.block_id)

    def __getstate__(self):
        s = super().__getstate__()
        s["vm_vpc"] = self.vm_vpc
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
