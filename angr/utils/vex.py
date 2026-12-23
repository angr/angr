from __future__ import annotations

from typing import TYPE_CHECKING, cast

from pyvex import IRSB
from pyvex.stmt import WrTmp

if TYPE_CHECKING:
    from typing import Any, Protocol

    import archinfo
    from pyvex.stmt import Exit

    from angr.engines.pcode.lifter import IRSB as PcodeIRSB
    from angr.engines.pcode.lifter import ExitStatement

    class InsAddrSeq(Protocol):
        """
        The instruction-address containers angr passes around: a plain list of addresses, or the
        packed InsAddrList a CFG node carries. InsAddrList.__getitem__ is unannotated and also
        serves slices, so the element type cannot be pinned to int here.
        """

        def __len__(self) -> int: ...
        def __getitem__(self, idx: int, /) -> Any: ...


def get_tmp_def_stmt(vex_block: IRSB, tmp_idx: int) -> int | None:
    for i, stmt in enumerate(vex_block.statements):
        if isinstance(stmt, WrTmp) and stmt.tmp == tmp_idx:
            return i
    return None


def block_branch_ins_addr(
    ins_addrs: InsAddrSeq, block_addr: int, block_size: int | None, arch: archinfo.Arch
) -> int | None:
    """
    Determine the address of the control-transfer instruction that ends a block.

    On architectures without delay slots, this is the last instruction of the block. On delay-slot
    architectures (MIPS), the block ends with the delay slot and the branch precedes it; depending
    on the lifter, the branch and its delay slot are recorded either as two IMarks (pyvex, pcode) or
    as a single IMark spanning both instructions (upstream libVEX since Valgrind 3.27.1), in which
    case the last recorded instruction address is the branch itself.

    :param ins_addrs:   Instruction addresses of the block (IMark start addresses).
    :param block_addr:  Address of the block.
    :param block_size:  Size of the block in bytes, or None when it is unknown.
    :param arch:        The architecture.
    :return:            The branch instruction address, or None if ins_addrs is empty.
    """
    if not ins_addrs:
        return None
    last_ins_addr = ins_addrs[-1]
    if not arch.branch_delay_slot or len(ins_addrs) == 1:
        # without delay slots the last instruction ends the block; with delay slots, a
        # single-entry block is either a merged branch + delay-slot IMark (whose address is the
        # branch) or a lone instruction -- the only recorded address is correct either way
        return last_ins_addr
    if block_size is not None and block_addr + block_size - last_ins_addr > last_ins_addr - ins_addrs[-2]:
        # the last IMark spans more bytes than a single instruction: the lifter merged the branch
        # and its delay slot into one IMark, whose address is the branch itself
        return last_ins_addr
    # the delay slot has its own IMark; the branch is the previous instruction
    return ins_addrs[-2]


def exit_branch_ins_addr(
    exit_ins_addr: int, ins_addrs: InsAddrSeq, block_addr: int, block_size: int | None, arch: archinfo.Arch
) -> int:
    """
    Determine the address of the branch instruction that an exit statement belongs to.

    On MIPS, the exit statement of a branch is in the delay slot, which is the last instruction of the block. The exit
    statement of a branch-likely instruction is in the branch instruction, because the delay slot only runs when the
    branch is taken. For example, the block at 0x43aefc in mips64/libc.so.6 ends with a `beql` at 0x43af00 and its
    delay slot at 0x43af04, and the exit statement is at 0x43af00.

    :param exit_ins_addr:   Address of the instruction with the exit statement.
    :param ins_addrs:       Instruction addresses of the block.
    :param block_addr:      Address of the block.
    :param block_size:      Size of the block in bytes, or None when it is unknown.
    :param arch:            The architecture.
    :return:                The address of the branch instruction.
    """
    if arch.branch_delay_slot and ins_addrs and exit_ins_addr == ins_addrs[-1]:
        branch_ins_addr = block_branch_ins_addr(ins_addrs, block_addr, block_size, arch)
        if branch_ins_addr is not None:
            return branch_ins_addr
    return exit_ins_addr


def block_ends_with_branch(irsb: IRSB | PcodeIRSB) -> bool:
    """
    Test if a block ends with a branch.

    :param irsb:    The block.
    :return:        True if the block ends with a jump, a call, a return, or a conditional branch. False if the block
                    continues at the next instruction or ends with a trap or a system call.
    """
    return (
        irsb.jumpkind in {"Ijk_Call", "Ijk_Ret"}
        or (irsb.jumpkind == "Ijk_Boring" and irsb.default_exit_target != irsb.addr + irsb.size)
        or any(
            cast("Exit | ExitStatement", exit_stmt).jumpkind == "Ijk_Boring" for _, _, exit_stmt in irsb.exit_statements
        )
    )


def block_is_single_instruction(ins_addrs: InsAddrSeq, block_addr: int, block_size: int, arch: archinfo.Arch) -> bool:
    """
    Determine whether a block holds at most one instruction, i.e. it is too short to carry a branch together with
    its delay slot. Only upstream libVEX (Valgrind 3.27.1+) merges a branch and its delay slot into one IMark; such an IMark
    spans two fixed-width instructions, so on libVEX architectures a lone IMark counts as a single instruction only
    if it is no longer than one instruction.

    :param ins_addrs:   Instruction addresses of the block (IMark start addresses).
    :param block_addr:  Address of the block.
    :param block_size:  Size of the block in bytes.
    :param arch:        The architecture.
    :return:            True if the block holds at most one instruction.
    """
    if len(ins_addrs) > 1:
        return False
    if not ins_addrs:
        return True
    max_inst_bytes = getattr(arch, "max_inst_bytes", None)
    if getattr(arch, "vex_arch", None) is not None and max_inst_bytes:
        return block_addr + block_size - ins_addrs[0] <= max_inst_bytes
    return True
