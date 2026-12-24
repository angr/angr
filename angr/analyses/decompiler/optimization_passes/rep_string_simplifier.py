# pylint:disable=too-many-return-statements
from __future__ import annotations

from dataclasses import dataclass

from angr.ailment import BinaryOpKind, Block, UnaryOpKind
from angr.ailment.expression import (
    BinaryOp,
    Call,
    Const,
    Expression,
    Load,
    Phi,
    StackBaseOffset,
    UnaryOp,
    VirtualVariable,
)
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Label, SideEffectStatement, Statement, Store
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.procedures import SIM_LIBRARIES
from angr.utils.ail import is_phi_assignment

from .optimization_pass import OptimizationPass, OptimizationPassStage


@dataclass
class RepStringLoop:
    """
    A `rep movs` or `rep stos` instruction with a constant count.
    """

    block: Block
    func_name: str
    # the virtual variables that hold the count, the destination pointer and the source pointer inside the loop
    count_var: VirtualVariable
    dst_var: VirtualVariable
    src_var: VirtualVariable | None
    dst: VirtualVariable
    # the source pointer of `rep movs` or the byte that `rep stos` stores
    src: Expression
    size: int
    exit_target: Const
    exit_target_idx: int | None


class RepStringSimplifier(OptimizationPass):
    """
    Rewrite `rep movs` and `rep stos` instructions with constant counts into calls to memcpy and memset. These
    instructions are lifted into single-block loops.
    """

    ARCHES = ["X86", "AMD64"]
    PLATFORMS = None
    STAGE = OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION
    NAME = "Simplify rep movs and rep stos"
    DESCRIPTION = "Rewrite rep movs and rep stos instructions with constant counts into memcpy and memset calls"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.analyze()

    def _check(self):
        loops = []
        for block in self._graph:
            if self._graph.has_edge(block, block):
                loop = self._match_loop(block)
                if loop is not None:
                    loops.append(loop)
        return bool(loops), {"loops": loops}

    def _analyze(self, cache=None):
        if not cache:
            return
        for loop in cache["loops"]:
            self._rewrite_loop(loop)

    def _rewrite_loop(self, loop: RepStringLoop) -> None:
        block = loop.block
        bits = self.project.arch.bits
        tags = {"ins_addr": block.addr}
        nbytes = Const(self.manager.next_atom(), loop.size, bits, **tags)
        call = Call(self.manager.next_atom(), loop.func_name, args=[loop.dst, loop.src, nbytes], **tags)
        variable_map_of(self.manager).set_prototype(
            call, SIM_LIBRARIES["libc.so"][0].get_prototype(loop.func_name, arch=self.project.arch)
        )

        stmts: list[Statement] = [stmt for stmt in block.statements if isinstance(stmt, Label)]
        stmts.append(SideEffectStatement(self.manager.next_atom(), call, **tags))
        # the registers hold these values after the instruction
        zero = Const(self.manager.next_atom(), 0, loop.count_var.bits, **tags)
        stmts.append(Assignment(self.manager.next_atom(), loop.count_var, zero, **tags))
        stmts.append(Assignment(self.manager.next_atom(), loop.dst_var, self._advanced(loop.dst, loop.size), **tags))
        if loop.src_var is not None:
            stmts.append(
                Assignment(self.manager.next_atom(), loop.src_var, self._advanced(loop.src, loop.size), **tags)
            )
        stmts.append(Jump(self.manager.next_atom(), loop.exit_target, target_idx=loop.exit_target_idx, **tags))

        new_block = Block(block.addr, block.original_size, statements=stmts, idx=block.idx)
        self._update_block(block, new_block)
        assert self.out_graph is not None
        if self.out_graph.has_edge(new_block, new_block):
            self.out_graph.remove_edge(new_block, new_block)

    def _advanced(self, ptr: Expression, size: int) -> BinaryOp:
        offset = Const(self.manager.next_atom(), size, ptr.bits)
        return BinaryOp(self.manager.next_atom(), BinaryOpKind.Add, [ptr, offset], bits=ptr.bits, **ptr.tags)

    def _match_loop(self, block: Block) -> RepStringLoop | None:
        """
        Match the block that a `rep movs` instruction is lifted into.

            count = Phi(count_0, count_1)
            dst = Phi(dst_0, dst_1)
            src = Phi(src_0, src_1)
            if (count == 0) goto exit
            count_1 = count - 1
            *dst = *src
            dst_1 = dst + size
            src_1 = src + size

        The block of a `rep stos` instruction does not have `src` and stores a value from outside the block.
        """
        block_key = block.addr, block.idx
        # the virtual variable of each phi statement -> the virtual variables from outside and inside the loop
        phis: dict[int, tuple[VirtualVariable, VirtualVariable, VirtualVariable]] = {}
        cond_jump: ConditionalJump | None = None
        store: Store | None = None
        # the source virtual variable of each `a = b + N` statement -> the virtual variable `a` and `N`
        steps: dict[int, tuple[VirtualVariable, int]] = {}

        for stmt in block.statements:
            if isinstance(stmt, Label):
                continue
            if is_phi_assignment(stmt):
                assert isinstance(stmt, Assignment) and isinstance(stmt.src, Phi)
                assert isinstance(stmt.dst, VirtualVariable)
                srcs = dict(stmt.src.src_and_vvars)
                if len(srcs) != 2 or block_key not in srcs:
                    return None
                inner = srcs.pop(block_key)
                outer = next(iter(srcs.values()))
                if inner is None or outer is None:
                    return None
                phis[stmt.dst.varid] = stmt.dst, outer, inner
            elif isinstance(stmt, ConditionalJump) and cond_jump is None and store is None and not steps:
                cond_jump = stmt
            elif isinstance(stmt, Store) and store is None and cond_jump is not None:
                store = stmt
            elif (
                isinstance(stmt, Assignment)
                and cond_jump is not None
                and isinstance(stmt.dst, VirtualVariable)
                and isinstance(stmt.src, BinaryOp)
                and stmt.src.op in {BinaryOpKind.Add, BinaryOpKind.Sub}
                and isinstance(stmt.src.operands[0], VirtualVariable)
                and isinstance(stmt.src.operands[1], Const)
                and isinstance(stmt.src.operands[1].value, int)
                and stmt.src.operands[0].varid not in steps
            ):
                step = stmt.src.operands[1].value
                steps[stmt.src.operands[0].varid] = stmt.dst, step if stmt.src.op == BinaryOpKind.Add else -step
            else:
                return None

        if cond_jump is None or store is None:
            return None

        # if (count == 0) goto exit
        cond = cond_jump.condition
        if not (
            isinstance(cond, BinaryOp)
            and cond.op == BinaryOpKind.CmpEQ
            and isinstance(cond.operands[0], VirtualVariable)
            and isinstance(cond.operands[1], Const)
            and cond.operands[1].value == 0
            and isinstance(cond_jump.true_target, Const)
            and isinstance(cond_jump.false_target, Const)
            and (cond_jump.false_target.value, cond_jump.false_target_idx) == block_key
            and (cond_jump.true_target.value, cond_jump.true_target_idx) != block_key
        ):
            return None
        count_varid = cond.operands[0].varid

        size = store.size
        if not isinstance(store.addr, VirtualVariable):
            return None
        dst_varid = store.addr.varid
        src_varid = None
        if isinstance(store.data, Load):
            if not (isinstance(store.data.addr, VirtualVariable) and store.data.size == size):
                return None
            src_varid = store.data.addr.varid

        # every phi variable is one of the three registers, and the loop steps each one of them
        expected_steps = {count_varid: -1, dst_varid: size}
        if src_varid is not None:
            expected_steps[src_varid] = size
        if len(expected_steps) != len(phis) or len(expected_steps) != len(steps):
            return None
        for varid, expected_step in expected_steps.items():
            if varid not in phis or varid not in steps:
                return None
            stepped_var, step = steps[varid]
            if step != expected_step or not stepped_var.likes(phis[varid][2]):
                return None

        count = self._outer_definition(block, phis[count_varid][1])
        if not (isinstance(count, Const) and isinstance(count.value, int) and count.value > 0):
            return None

        dst_var, dst, _ = phis[dst_varid]
        src_var = None
        if src_varid is not None:
            func_name = "memcpy"
            src_var, src, _ = phis[src_varid]
            if self._buffers_overlap(block, dst, src, count.value * size):
                return None
        else:
            func_name = "memset"
            value = store.data
            if isinstance(value, VirtualVariable):
                value = self._outer_definition(block, value)
            if not (isinstance(value, Const) and isinstance(value.value, int)):
                return None
            # memset only stores one byte value
            byte = value.value & 0xFF
            if value.value != int.from_bytes(bytes([byte]) * size, "little"):
                return None
            src = Const(self.manager.next_atom(), byte, 32, **store.tags)

        return RepStringLoop(
            block,
            func_name,
            phis[count_varid][0],
            dst_var,
            src_var,
            dst,
            src,
            count.value * size,
            cond_jump.true_target,
            cond_jump.true_target_idx,
        )

    def _buffers_overlap(self, block: Block, dst: VirtualVariable, src: VirtualVariable, size: int) -> bool:
        """
        Check if the two buffers of a `rep movs` instruction are known to overlap. Such an instruction may read the bytes
        that it has just stored, and memcpy does not support overlapping buffers.
        """
        dst_base, dst_offset = self._split_pointer(block, dst)
        src_base, src_offset = self._split_pointer(block, src)
        if dst_base != src_base:
            return False
        modulus = 1 << dst.bits
        distance = (dst_offset - src_offset) % modulus
        return min(distance, modulus - distance) < size

    def _split_pointer(self, block: Block, ptr: VirtualVariable) -> tuple[int | str, int]:
        """
        Split a pointer from outside the loop into its base and a constant offset.

        :return: The base and the offset. The base is "stack", "constant", or the ID of a virtual variable.
        """
        expr = self._outer_definition(block, ptr)
        offset = 0
        while (
            isinstance(expr, BinaryOp)
            and expr.op in {BinaryOpKind.Add, BinaryOpKind.Sub}
            and isinstance(expr.operands[1], Const)
        ):
            value = expr.operands[1].value_int
            offset += value if expr.op == BinaryOpKind.Add else -value
            expr = expr.operands[0]
        if isinstance(expr, VirtualVariable):
            return expr.varid, offset
        if isinstance(expr, Const):
            return "constant", offset + expr.value_int
        if isinstance(expr, StackBaseOffset):
            return "stack", offset + expr.offset
        if (
            isinstance(expr, UnaryOp)
            and expr.op == UnaryOpKind.Reference
            and isinstance(expr.operand, VirtualVariable)
            and expr.operand.was_stack
        ):
            return "stack", offset + expr.operand.stack_offset
        return ptr.varid, 0

    def _outer_definition(self, block: Block, vvar: VirtualVariable) -> Expression | None:
        """
        Find the definition of a virtual variable in the predecessors of a block.
        """
        for pred in self._graph.predecessors(block):
            if pred is block:
                continue
            for stmt in pred.statements:
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.likes(vvar):
                    return stmt.src
        return None
