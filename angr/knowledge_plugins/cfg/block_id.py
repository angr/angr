from __future__ import annotations


class BlockID:
    """
    A context-sensitive key for a SimRun object.
    """

    def __init__(self, addr: int, callsite_tuples: tuple[int, ...] | None, jump_type: str, vm_vpc=None):
        self.addr = addr
        self.callsite_tuples = callsite_tuples
        self.jump_type = jump_type
        # The VM program counter under which this block was reached. It is a part of the context.
        self.vm_vpc = vm_vpc

        self._hash = None

    def callsite_repr(self):
        if self.callsite_tuples is None:
            return "None"

        s = []

        def format_addr(addr):
            return "None" if addr is None else hex(addr)

        for i in range(0, len(self.callsite_tuples), 2):
            s.append("@".join(map(format_addr, self.callsite_tuples[i : i + 2])))  # pylint:disable=bad-builtin
        return " -> ".join(s)

    def __repr__(self):
        if self.vm_vpc is not None:
            return vm_block_id_text(self)
        return f"<BlockID {self.addr:#08x} ({self.callsite_repr()}) % {self.jump_type}>"

    def __hash__(self):
        if self._hash is None:
            self._hash = hash((self.callsite_tuples, self.vm_vpc, self.addr, self.jump_type))
        return self._hash

    def __getstate__(self):
        # we drop the cached hash because it covers `jump_type`, and the hash of a str differs in each process
        state = self.__dict__.copy()
        state["_hash"] = None
        return state

    def __eq__(self, other):
        return (
            isinstance(other, BlockID)
            and self.addr == other.addr
            and self.callsite_tuples == other.callsite_tuples
            and self.vm_vpc == other.vm_vpc
            and self.jump_type == other.jump_type
        )

    def __ne__(self, other):
        return not self == other

    def __copy__(self):
        return self.__class__(self.addr, self.callsite_tuples, self.jump_type, self.vm_vpc)

    @staticmethod
    def new(addr, callstack_suffix, jumpkind, vm_vpc=None):
        if jumpkind.startswith("Ijk_Sys") or jumpkind == "syscall":
            jump_type = "syscall"
        elif jumpkind in ("Ijk_Exit", "exit"):
            jump_type = "exit"
        else:
            jump_type = "normal"
        return BlockID(addr, callstack_suffix, jump_type, vm_vpc)

    @property
    def func_addr(self):
        if self.callsite_tuples:
            return self.callsite_tuples[-1]
        return None


def vm_block_id_text(block_id) -> str:
    """
    The text of a block ID in VM deobfuscation. Names of symbolic variables include this text.
    """
    if not isinstance(block_id, BlockID):
        return str(block_id)
    return (
        f"<BlockID {block_id.addr:#08x} ({block_id.callsite_repr()}) "
        f"VM-VPC:{block_id.vm_vpc} % Jump Type:{block_id.jump_type}>"
    )
