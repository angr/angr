from __future__ import annotations

from dataclasses import dataclass

from angr.ailment import BinaryOpKind, Block
from angr.ailment.expression import BinaryOp, Call, Const, Convert, Expression, Load, Phi, Symbol, VirtualVariable
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Label, SideEffectStatement, Statement, Store
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.procedures import SIM_LIBRARIES
from angr.utils.ail import is_phi_assignment

from .optimization_pass import OptimizationPass, OptimizationPassStage


@dataclass
class MemsetLoop:
    """
    A single-block loop that stores one byte value into `count` consecutive bytes starting at `base`.
    """

    block: Block
    # the counter at the loop head and after the increment
    index_var: VirtualVariable
    next_index_var: VirtualVariable
    base: Expression
    value: Expression
    count: Expression
    exit_target: Const
    exit_target_idx: int | None
    # the block that skips the loop when the count is zero, and the arm of it that leads to the loop
    guard_key: tuple[int, int | None] | None
    guarded_key: tuple[int, int | None] | None


class MemsetLoopSimplifier(OptimizationPass):
    """
    Rewrite byte-filling loops with a variable count into calls to memset. Compilers expand memset calls with small
    bounded sizes into such loops.
    """

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION
    NAME = "Simplify byte-filling loops"
    DESCRIPTION = "Rewrite byte-filling loops into memset calls"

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

    def _rewrite_loop(self, loop: MemsetLoop) -> None:
        block = loop.block
        bits = self.project.arch.bits
        tags = {"ins_addr": block.addr}

        value = loop.value
        if isinstance(value, Const):
            value = Const(self.manager.next_atom(), value.value_int & 0xFF, 32, **tags)
        else:
            value = Convert(self.manager.next_atom(), value.bits, 32, False, value, **tags)
        count = loop.count
        if count.bits < bits:
            if isinstance(count, Const):
                count = Const(self.manager.next_atom(), count.value_int, bits, **tags)
            else:
                count = Convert(self.manager.next_atom(), count.bits, bits, False, count, **tags)
        call = Call(self.manager.next_atom(), Symbol(None, "memset"), args=[loop.base, value, count], **tags)
        variable_map_of(self.manager).set_prototype(
            call, SIM_LIBRARIES["libc.so"][0].get_prototype("memset", arch=self.project.arch)
        )

        stmts: list[Statement] = [stmt for stmt in block.statements if isinstance(stmt, Label)]
        stmts.append(SideEffectStatement(self.manager.next_atom(), call, **tags))
        # the counters hold these values after the loop
        one = Const(self.manager.next_atom(), 1, loop.count.bits, **tags)
        last = BinaryOp(self.manager.next_atom(), BinaryOpKind.Sub, [loop.count, one], bits=loop.count.bits, **tags)
        stmts.append(Assignment(self.manager.next_atom(), loop.index_var, last, **tags))
        stmts.append(Assignment(self.manager.next_atom(), loop.next_index_var, loop.count, **tags))
        stmts.append(Jump(self.manager.next_atom(), loop.exit_target, target_idx=loop.exit_target_idx, **tags))

        new_block = Block(block.addr, block.original_size, statements=stmts, idx=block.idx)
        self._update_block(block, new_block)
        assert self.out_graph is not None
        if self.out_graph.has_edge(new_block, new_block):
            self.out_graph.remove_edge(new_block, new_block)
        self._remove_guard(loop)

    def _remove_guard(self, loop: MemsetLoop) -> None:
        """
        Remove the test for a zero count in front of the loop; memset does nothing when the count is zero.
        """
        if loop.guard_key is None or loop.guarded_key is None:
            return
        guard = self._get_block(loop.guard_key[0], idx=loop.guard_key[1])
        exit_block = self._get_block(loop.exit_target.value_int, idx=loop.exit_target_idx)
        if guard is None or exit_block is None or guard is exit_block:
            return
        # the exit block must not tell the two paths apart
        if any(is_phi_assignment(stmt) for stmt in exit_block.statements):
            return
        last = guard.statements[-1]
        target = Const(self.manager.next_atom(), loop.guarded_key[0], self.project.arch.bits, **last.tags)
        jump = Jump(self.manager.next_atom(), target, target_idx=loop.guarded_key[1], **last.tags)
        new_guard = guard.copy(statements=[*guard.statements[:-1], jump])
        self._update_block(guard, new_guard)
        assert self.out_graph is not None
        if self.out_graph.has_edge(new_guard, exit_block):
            self.out_graph.remove_edge(new_guard, exit_block)

    def _match_loop(self, block: Block) -> MemsetLoop | None:
        """
        Match a loop that runs `count` times because a test before it rules out a zero count.

            i = Phi(0, i_1)
            i_1 = i + 1
            *(base + i) = value
            if (i_1 < count) goto loop
        """
        block_key = block.addr, block.idx
        phi: Assignment | None = None
        step: Assignment | None = None
        store: Store | None = None
        for stmt in block.statements[:-1]:
            if isinstance(stmt, Label):
                continue
            if is_phi_assignment(stmt) and phi is None:
                assert isinstance(stmt, Assignment)
                phi = stmt
            elif isinstance(stmt, Assignment) and step is None:
                step = stmt
            elif isinstance(stmt, Store) and store is None:
                store = stmt
            else:
                return None
        cond_jump = block.statements[-1] if block.statements else None
        if phi is None or step is None or store is None or not isinstance(cond_jump, ConditionalJump):
            return None

        index_var = phi.dst
        assert isinstance(phi.src, Phi)
        srcs = dict(phi.src.src_and_vvars)
        if not isinstance(index_var, VirtualVariable) or len(srcs) != 2 or block_key not in srcs:
            return None
        next_index_var = step.dst
        inner = srcs.pop(block_key)
        init_var = next(iter(srcs.values()))
        if (
            not isinstance(next_index_var, VirtualVariable)
            or inner is None
            or init_var is None
            or not inner.likes(next_index_var)
        ):
            return None
        # i_1 = i + 1
        if not (
            isinstance(step.src, BinaryOp)
            and step.src.op == BinaryOpKind.Add
            and step.src.operands[0].likes(index_var)
            and isinstance(step.src.operands[1], Const)
            and step.src.operands[1].value == 1
        ):
            return None
        loop_varids = {index_var.varid, next_index_var.varid}

        # if (i_1 < count) goto loop
        cond = cond_jump.condition
        if not (
            isinstance(cond, BinaryOp)
            and isinstance(cond_jump.true_target, Const)
            and isinstance(cond_jump.false_target, Const)
        ):
            return None
        targets = {
            True: (cond_jump.true_target, cond_jump.true_target_idx),
            False: (cond_jump.false_target, cond_jump.false_target_idx),
        }
        continues_when = (targets[True][0].value, targets[True][1]) == block_key
        exit_target, exit_target_idx = targets[not continues_when]
        if (exit_target.value, exit_target_idx) == block_key:
            return None
        op0, op1 = cond.operands
        continue_ops = {BinaryOpKind.CmpLT: (0, 1), BinaryOpKind.CmpGT: (1, 0), BinaryOpKind.CmpNE: (0, 1)}
        exit_ops = {BinaryOpKind.CmpGE: (0, 1), BinaryOpKind.CmpLE: (1, 0), BinaryOpKind.CmpEQ: (0, 1)}
        order = (continue_ops if continues_when else exit_ops).get(cond.op)
        if order is None:
            return None
        counter, count = cond.operands[order[0]], cond.operands[order[1]]
        if not counter.likes(next_index_var):
            counter, count = op1, op0
            if cond.op not in {BinaryOpKind.CmpNE, BinaryOpKind.CmpEQ} or not counter.likes(next_index_var):
                return None
        if count.bits != index_var.bits:
            return None
        if isinstance(count, Const):
            if count.value_int == 0:
                return None
        elif not (isinstance(count, VirtualVariable) and count.varid not in loop_varids):
            return None

        # *(base + i) = value
        if store.size != 1 or store.guard is not None:
            return None
        value = store.data
        if not (isinstance(value, Const) and value.is_int) and not (
            isinstance(value, VirtualVariable) and value.varid not in loop_varids
        ):
            return None
        base = self._strip_index(store.addr, index_var)
        if base is None or not self._is_invariant(base, loop_varids, block):
            return None

        preds = [pred for pred in self._graph.predecessors(block) if pred is not block]
        if len(preds) != 1:
            return None
        init = self._definition_in(preds[0], init_var)
        if not (isinstance(init, Const) and init.value == 0):
            return None
        guard = None
        if isinstance(count, VirtualVariable):
            guard = self._find_guard(preds[0], block, count, (exit_target.value_int, exit_target_idx))
            if guard is None:
                return None

        return MemsetLoop(
            block,
            index_var,
            next_index_var,
            base,
            value,
            count,
            exit_target,
            exit_target_idx,
            (guard[0].addr, guard[0].idx) if guard is not None and guard[2] else None,
            (guard[1].addr, guard[1].idx) if guard is not None and guard[2] else None,
        )

    def _strip_index(self, addr: Expression, index_var: VirtualVariable) -> Expression | None:
        """
        Remove the zero-extended counter from a sum.
        """
        if not (isinstance(addr, BinaryOp) and addr.op == BinaryOpKind.Add):
            return None
        for operand, other in (addr.operands[1], addr.operands[0]), (addr.operands[0], addr.operands[1]):
            if isinstance(operand, Convert) and not operand.is_signed and operand.to_bits > operand.from_bits:
                operand = operand.operand
            if operand.likes(index_var):
                return other
        for i in (0, 1):
            stripped = self._strip_index(addr.operands[i], index_var)
            if stripped is not None:
                operands = [stripped, addr.operands[1]] if i == 0 else [addr.operands[0], stripped]
                return BinaryOp(self.manager.next_atom(), BinaryOpKind.Add, operands, bits=addr.bits, **addr.tags)
        return None

    def _is_invariant(self, expr: Expression, loop_varids: set[int], block: Block) -> bool:
        if isinstance(expr, Const):
            return True
        if isinstance(expr, VirtualVariable):
            return expr.varid not in loop_varids
        if isinstance(expr, Convert):
            return self._is_invariant(expr.operand, loop_varids, block)
        if isinstance(expr, BinaryOp):
            return expr.op in {BinaryOpKind.Add, BinaryOpKind.Sub, BinaryOpKind.Mul, BinaryOpKind.Shl} and all(
                self._is_invariant(operand, loop_varids, block) for operand in expr.operands
            )
        if isinstance(expr, Load):
            # only a load that was propagated into the loop; the loop's own loads may read what it stores
            ins_addr = expr.tags.get("ins_addr")
            return (
                isinstance(ins_addr, int)
                and not block.addr <= ins_addr < block.addr + block.original_size
                and self._is_invariant(expr.addr, loop_varids, block)
            )
        return False

    @staticmethod
    def _definition_in(block: Block, vvar: VirtualVariable) -> Expression | None:
        for stmt in block.statements:
            if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.likes(vvar):
                return stmt.src
        return None

    def _find_guard(
        self, pred: Block, loop_block: Block, count: VirtualVariable, exit_key: tuple[int, int | None]
    ) -> tuple[Block, Block, bool] | None:
        """
        Find the `if (count == 0)` whose false arm is the only way into the loop.

        :return: The block of the test, its successor that leads to the loop, and whether the test only skips the
                 loop.
        """
        guard, guarded = pred, loop_block
        last = guard.statements[-1] if guard.statements else None
        removable = True
        if not isinstance(last, ConditionalJump):
            guard_preds = list(self._graph.predecessors(guard))
            if len(guard_preds) != 1 or guard_preds[0] is guard:
                return None
            # besides the counter's initial value, the block between the test and the loop must be empty
            removable = sum(1 for stmt in guard.statements if not isinstance(stmt, (Label, Jump))) == 1
            guard, guarded = guard_preds[0], guard
            last = guard.statements[-1] if guard.statements else None
        if not (
            isinstance(last, ConditionalJump)
            and isinstance(last.true_target, Const)
            and isinstance(last.false_target, Const)
            and isinstance(last.condition, BinaryOp)
            and last.condition.operands[0].likes(count)
            and isinstance(last.condition.operands[1], Const)
            and last.condition.operands[1].value == 0
        ):
            return None
        guarded_key = guarded.addr, guarded.idx
        true_key = last.true_target.value_int, last.true_target_idx
        false_key = last.false_target.value_int, last.false_target_idx
        if true_key == false_key:
            return None
        if last.condition.op == BinaryOpKind.CmpEQ:
            loop_key, skip_key = false_key, true_key
        elif last.condition.op == BinaryOpKind.CmpNE:
            loop_key, skip_key = true_key, false_key
        else:
            return None
        if loop_key != guarded_key:
            return None
        return guard, guarded, removable and skip_key == exit_key
