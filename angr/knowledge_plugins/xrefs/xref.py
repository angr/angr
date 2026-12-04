from __future__ import annotations

import angr
from angr.protos import primitives_pb2
from angr.rustylib.xrefs import XRef

from .xref_types import XRefType

__all__ = ("XRef", "XRefType")

# XRef is implemented in Rust. Its protobuf methods call the functions below.


def xref_cmsg():
    return primitives_pb2.CodeReference()


def xref_to_cmessage(xref: XRef):
    # pylint:disable=no-member
    cmsg = xref_cmsg()
    memory_data = xref.memory_data
    if memory_data is not None:
        # determine target_type from memory_data.sort
        if memory_data.sort == angr.knowledge_plugins.cfg.memory_data.MemoryDataSort.CodeReference:
            cmsg.target_type = primitives_pb2.CodeReference.CodeTarget
        else:
            cmsg.target_type = primitives_pb2.CodeReference.DataTarget

        cmsg.location = primitives_pb2.CodeReference.Internal
        cmsg.data_ea = memory_data.addr
    elif xref.dst is not None:
        cmsg.data_ea = xref.dst
    else:
        # Unknown... why?
        cmsg.data_ea = -1
    if xref.insn_op_idx is None:
        cmsg.operand_idx = -1
    else:
        cmsg.operand_idx = xref.insn_op_idx
    cmsg.ea = xref.ins_addr
    cmsg.block_ea = xref.block_addr
    cmsg.stmt_idx = xref.stmt_idx
    cmsg.ref_type = xref.type
    return cmsg


def xref_from_cmessage(cmsg, bits: int | None) -> XRef:
    # Note that we cannot recover memory_data from cmsg

    if not isinstance(bits, int):
        raise TypeError("bits must be provided.")

    if cmsg.target_type == primitives_pb2.CodeReference.StackTarget:  # pylint:disable=no-member
        raise TypeError("XRefs must be pointing to a constant target. Stack targets are not supported.")

    return XRef(
        ins_addr=cmsg.ea,
        block_addr=cmsg.block_ea,
        stmt_idx=cmsg.stmt_idx,
        insn_op_idx=None if cmsg.operand_idx == -1 else cmsg.operand_idx,
        dst=int(cmsg.data_ea),
        xref_type=cmsg.ref_type,
    )
